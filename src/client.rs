//! HTTP client for one L2 node.
//!
//! [`OgmaraClient::connect`] picks a node from the smart contract. The client
//! then stays with it; [`OgmaraClient::switch_node`] moves to another one.
//!
//! Channels, posts and account functions are in their own modules.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::StreamExt;
use reqwest::header::HeaderValue;
use tracing::{debug, warn};

use crate::auth::{NodeBinding, WalletSigner};
use crate::discovery::Registry;
use crate::error::{clean_text, SdkError};
use crate::news::{validate_news_post, validate_upload, SignedEnvelope};
use crate::pow::{PowChallenge, PowSolution};
use crate::types::*;

/// Maximum HTTP response body the SDK will buffer (audit 2026-06-07 W3).
/// Nodes are discovered from untrusted SC/gossip; an oversized body would
/// otherwise OOM the client. Bodies past this cap are rejected before
/// deserialization. 32 MiB comfortably covers paginated API responses.
const MAX_RESPONSE_BODY: usize = 32 * 1024 * 1024;

/// The same for answers read into a `serde_json::Value`, which can take about
/// 100 times the memory of the text. Those are single records and short
/// confirmations; answers with messages are read into types instead.
const MAX_VALUE_BODY: usize = 4 * 1024 * 1024;

/// How much of an error or proof-of-work answer is read. Real ones are far
/// smaller, and the rest of an oversized one is of no use to anybody.
const MAX_SMALL_BODY: usize = 64 * 1024;

/// Longest time a request spends on proof of work, including the wait for
/// another request's turn. The node default takes well under a second.
const MAX_POW_TIME: Duration = Duration::from_secs(60);

/// Shortest time limit for a file transfer.
const MEDIA_TIMEOUT: Duration = Duration::from_secs(120);

/// How long [`OgmaraClient::connect`] waits for one node, and how many it asks
/// at the same time.
const PROBE_TIMEOUT: Duration = Duration::from_secs(8);
const PARALLEL_PROBES: usize = 16;

/// Longest time for all of [`OgmaraClient::connect`].
const MAX_CONNECT_TIME: Duration = Duration::from_secs(60);

/// Nodes whose last anchor is older than 7 days are tried last (spec 05,
/// "Older registry nodes").
/// New nodes that never anchored are not.
const RECENT_ANCHOR_SECS: u64 = 7 * 24 * 60 * 60;

/// Configuration for the Ogmara SDK client.
#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// Node URL (e.g. `https://node.example.org`). Leave it empty to let
    /// [`OgmaraClient::connect`] choose a node from the smart contract.
    pub node_url: String,
    /// Request timeout.
    pub timeout: Duration,
    /// The Klever network this client is configured for ("testnet" /
    /// "mainnet"; sdk-rust 0.18.0). When set, a node whose `/health` reports
    /// another network is refused before anything is signed for it (protocol
    /// §8.1.6). Use the same configured value for every `network` argument —
    /// never the network a node reports. Required for everything that is signed.
    pub expected_network: Option<String>,
    /// The ID the node must have. Required for everything that is signed: a
    /// login is valid only at the node it names, so a node that could name
    /// another one could log in there as you. [`OgmaraClient::connect`] fills it
    /// in from the smart contract. Set it yourself only for a node that is not
    /// registered, for example your own test node, and take it from the node's
    /// operator, not from the node's answer over the network.
    pub expected_node_id: Option<String>,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            node_url: String::new(),
            timeout: Duration::from_secs(30),
            expected_network: None,
            expected_node_id: None,
        }
    }
}

/// The full set of headers for one authenticated request attempt: the
/// primary host-bound auth signature plus (audit W5) the wallet's optional
/// dm-sync backfill authorization for the target node. Replaces a 4-tuple
/// return from `sign_auth` — growing that tuple to 6 elements and repeating
/// the optional-header logic at every call site would duplicate more than
/// this struct + `.apply()` does.
struct AuthAttempt {
    auth: HeaderValue,
    address: String,
    timestamp: String,
    nonce: String,
    dm_sync: Option<(String, HeaderValue)>,
}

impl AuthAttempt {
    fn apply(&self, builder: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        let builder = builder
            .header("x-ogmara-auth", &self.auth)
            .header("x-ogmara-address", &self.address)
            .header("x-ogmara-timestamp", &self.timestamp)
            .header("x-ogmara-nonce", &self.nonce);
        match &self.dm_sync {
            Some((timestamp, signature)) => builder
                .header("x-ogmara-dmsync-auth-timestamp", timestamp)
                .header("x-ogmara-dmsync-auth", signature),
            None => builder,
        }
    }
}

/// The main Ogmara SDK client.
///
/// Provides access to all L2 node API endpoints.
///
/// ```rust,no_run
/// use ogmara_sdk::{OgmaraClient, ClientConfig};
///
/// # async fn example() -> Result<(), ogmara_sdk::SdkError> {
/// let client = OgmaraClient::new(ClientConfig {
///     node_url: "http://localhost:41721".into(),
///     ..Default::default()
/// })?;
///
/// let health = client.health().await?;
/// println!("Node version: {}", health.version);
///
/// let channels = client.list_channels(1, 20).await?;
/// for ch in &channels.channels {
///     println!("#{}: {}", ch.channel_id, ch.slug);
/// }
/// # Ok(())
/// # }
/// ```
pub struct OgmaraClient {
    config: ClientConfig,
    http: reqwest::Client,
    /// Optional wallet signer for authenticated endpoints.
    signer: Option<WalletSigner>,
    /// Cached node identity the auth signatures bind to (audit 2026-06-07
    /// host-binding). Fetched from `/api/v1/health` on the first authenticated
    /// request, and again when the node refuses a signature.
    binding: Mutex<Option<Arc<NodeBinding>>>,
    /// Counts solved proofs of work. A request that sees the count change while
    /// it waits for `pow_turn` knows that another one solved it for the wallet.
    pow_solved: AtomicU64,
    /// Held while solving, so that parallel requests don't all burn a CPU core.
    pow_turn: tokio::sync::Mutex<()>,
}

/// Tells a running proof of work to stop when the request waiting for it ends.
struct StopOnDrop(Arc<AtomicBool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

impl OgmaraClient {
    /// Create a new client with the given configuration.
    ///
    /// `node_url` must be an `http(s)://` address without user name, query or
    /// fragment. Redirects are never followed: they would hand signed requests
    /// to a host the caller did not choose. They surface as `SdkError::Api`.
    ///
    /// Contacts nobody. For a client that finds its node use [`Self::connect`].
    pub fn new(mut config: ClientConfig) -> Result<Self, SdkError> {
        config.node_url = normalize_node_url(&config.node_url)?;
        let http = reqwest::Client::builder()
            .timeout(config.timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()?;

        Ok(Self {
            config,
            http,
            signer: None,
            binding: Mutex::new(None),
            pow_solved: AtomicU64::new(0),
            pow_turn: tokio::sync::Mutex::new(()),
        })
    }

    /// Create a client for a node of `config.expected_network` whose ID is
    /// proven by the smart contract.
    ///
    /// - `node_url` empty: takes the registered node that answers first. Nodes
    ///   whose last anchor is older than 7 days are only tried after the others.
    /// - `node_url` set: uses that node. Without an `expected_node_id` it must be
    ///   registered at exactly this address, `https` and without a port.
    ///
    /// **For private channels set `node_url`** and always use the same node: each is
    /// only on nodes that a member uses it on. Others answer 404, see
    /// [`Self::fetch_private_channel`].
    ///
    /// Takes at most a minute. Fails with `AllNodesDown` if no registered node is
    /// usable. See [`crate::discovery`] for nodes this cannot verify.
    pub async fn connect(config: ClientConfig) -> Result<Self, SdkError> {
        let network = config.expected_network.as_deref().ok_or_else(network_required)?;
        let registry = Registry::for_network(network)?;
        Self::connect_with_registry(config, &registry).await
    }

    /// [`Self::connect`] with another RPC server or contract.
    pub async fn connect_with_registry(
        config: ClientConfig,
        registry: &Registry,
    ) -> Result<Self, SdkError> {
        if config.expected_network.is_none() {
            return Err(network_required());
        }
        Self::in_time(Self::connect_unbounded(config, registry, None)).await
    }

    async fn in_time(search: impl std::future::Future<Output = Result<Self, SdkError>>) -> Result<Self, SdkError> {
        tokio::time::timeout(MAX_CONNECT_TIME, search)
            .await
            .map_err(|_| SdkError::NodeUnreachable("no node found in time".into()))?
    }

    /// A client for another registered node of the same network, with the same
    /// signer and settings, for when this client's node fails. This client stays
    /// as it is.
    ///
    /// An envelope whose sending failed can be sent through the new client within 5
    /// minutes after signing: its signature is not tied to a node and its ID stays
    /// the same, so it cannot appear twice. The new node may not have the latest
    /// messages yet. Open the live connection anew with [`Self::subscribe`]. Only
    /// this client's node is left out, so switching twice can lead back to the first
    /// one.
    ///
    /// With a device key, check [`Self::list_devices`] first: if it is empty, the new
    /// node does not know the link yet, and messages would not belong to the wallet.
    ///
    /// Fails like [`Self::connect`], also if there is no other node.
    pub async fn switch_node(&self) -> Result<Self, SdkError> {
        let network = self.config.expected_network.as_deref().ok_or_else(network_required)?;
        self.switch_node_with_registry(&Registry::for_network(network)?).await
    }

    /// [`Self::switch_node`] with another RPC server or contract.
    pub async fn switch_node_with_registry(&self, registry: &Registry) -> Result<Self, SdkError> {
        if self.config.expected_network.is_none() {
            return Err(network_required());
        }
        let config = ClientConfig { node_url: String::new(), expected_node_id: None, ..self.config.clone() };
        let mut client = Self::in_time(Self::connect_unbounded(config, registry, Some(&self.config))).await?;
        client.signer = self.signer.clone();
        Ok(client)
    }

    /// `avoid`: the node not to choose, by ID and by address.
    async fn connect_unbounded(
        config: ClientConfig,
        registry: &Registry,
        avoid: Option<&ClientConfig>,
    ) -> Result<Self, SdkError> {
        if config.node_url.trim().is_empty() {
            let (nodes, failed) = registry.read().await?;
            let week_ago = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
                .saturating_sub(RECENT_ANCHOR_SECS);
            // A wanted ID without a URL: look up where that node is.
            let wanted = config.expected_node_id.clone();
            let located = nodes.iter().any(|n| Some(&n.node_id) == wanted.as_ref() && n.endpoint.is_some());
            let (recent, older): (Vec<_>, Vec<_>) = nodes
                .into_iter()
                .filter(|n| wanted.as_ref().is_none_or(|id| *id == n.node_id))
                .filter(|n| avoid.is_none_or(|a| {
                    a.expected_node_id.as_ref() != Some(&n.node_id) && n.endpoint.as_ref() != Some(&a.node_url)
                }))
                .partition(|n| n.last_anchor_at == 0 || n.last_anchor_at >= week_ago);
            for group in [recent, older] {
                let candidates = group.into_iter().filter_map(|n| Some((n.endpoint?, n.node_id))).collect();
                if let Some(client) = Self::first_usable(&config, candidates).await {
                    return Ok(client);
                }
            }
            // Other nodes' missing addresses don't matter if the wanted one is known.
            return Err(failed.filter(|_| !located).unwrap_or(SdkError::AllNodesDown));
        }

        let mut client = Self::new(config)?;
        if client.config.expected_node_id.is_none() {
            let (nodes, failed) = registry.read().await?;
            // The whole origin: on another port or without TLS somebody else can
            // answer. Anybody can register somebody else's address, so there may
            // be several IDs. Only the one the node really has fits.
            let ids: Vec<String> = nodes
                .into_iter()
                .filter(|n| n.endpoint.as_ref().is_some_and(|e| *e == client.config.node_url))
                .map(|n| n.node_id)
                .collect();
            if ids.is_empty() {
                return Err(failed.unwrap_or_else(|| SdkError::InvalidInput(
                    "no node is registered at this address: use its https address without a port, or set \
                     ClientConfig::expected_node_id to the ID you got from its operator".into(),
                )));
            }
            let reported = client.health().await?.node_id.unwrap_or_default();
            if !ids.contains(&reported) {
                // The right entry may be the one that could not be read.
                return Err(failed.unwrap_or_else(|| SdkError::NodeMismatch {
                    node: clean_text(&reported),
                    expected: ids.join(" or "),
                }));
            }
            client.config.expected_node_id = Some(reported);
        }
        client.node_binding().await?;
        Ok(client)
    }

    /// A client for the first of the `(url, node_id)` pairs whose node answers
    /// and is the one it should be.
    async fn first_usable(
        config: &ClientConfig,
        candidates: Vec<(String, String)>,
    ) -> Option<Self> {
        let probes = futures_util::stream::iter(candidates).map(|(node_url, node_id)| async move {
            let probed = tokio::time::timeout(PROBE_TIMEOUT, async {
                let client = Self::new(ClientConfig {
                    node_url: node_url.clone(),
                    expected_node_id: Some(node_id),
                    ..config.clone()
                })?;
                client.node_binding().await?;
                Ok::<_, SdkError>(client)
            });
            match probed.await {
                Ok(Ok(client)) => Some(client),
                Ok(Err(error)) => {
                    debug!(node_url, %error, "Skipped a registered node");
                    None
                }
                Err(_) => {
                    debug!(node_url, "Skipped a registered node: too slow");
                    None
                }
            }
        });
        let mut usable = std::pin::pin!(probes.buffer_unordered(PARALLEL_PROBES).filter_map(|c| async { c }));
        usable.next().await
    }

    /// Set the wallet signer for authenticated endpoints.
    pub fn with_signer(mut self, signer: WalletSigner) -> Self {
        self.signer = Some(signer);
        self
    }

    /// Get the configured node URL.
    pub fn node_url(&self) -> &str {
        &self.config.node_url
    }

    /// The configured node ID, which [`Self::connect`] takes from the contract.
    pub fn node_id(&self) -> Option<&str> {
        self.config.expected_node_id.as_deref()
    }

    /// Open the live connection to this client's node, with its signer. See
    /// [`crate::ws::connect`].
    pub async fn subscribe(&self, channels: Vec<String>) -> Result<crate::ws::WsSubscription, SdkError> {
        let signer = self.signer.as_ref().ok_or(SdkError::AuthRequired)?;
        crate::ws::connect(&self.config, signer, channels).await
    }

    /// The wallet this client acts for (if a signer is configured). Compare it with
    /// `Envelope::author` to recognise your own messages, also with a device key.
    pub fn address(&self) -> Option<&str> {
        self.signer.as_ref().map(|s| s.wallet_address())
    }

    // --- Public endpoints ---

    /// GET /api/v1/health
    pub async fn health(&self) -> Result<Health, SdkError> {
        self.get("/api/v1/health").await
    }

    /// GET /api/v1/network/stats
    pub async fn network_stats(&self) -> Result<NetworkStats, SdkError> {
        self.get("/api/v1/network/stats").await
    }

    /// GET /api/v1/channels
    ///
    /// Nodes ignore `page` so far and return the first `limit` (at most 100)
    /// channels.
    pub async fn list_channels(
        &self,
        page: u32,
        limit: u32,
    ) -> Result<ChannelsResponse, SdkError> {
        self.get(&format!(
            "/api/v1/channels?page={}&limit={}",
            page, limit
        ))
        .await
    }

    /// GET /api/v1/channels/{channel_id}
    pub async fn get_channel(&self, channel_id: u64) -> Result<serde_json::Value, SdkError> {
        self.get_in_channel(channel_id, "").await
    }

    /// GET /api/v1/channels/{channel_id}/messages
    ///
    /// `after` returns messages newer than the given msg_id (incremental fetch).
    /// `before` and `after` are mutually exclusive; `after` takes precedence.
    pub async fn get_channel_messages(
        &self,
        channel_id: u64,
        limit: u32,
        before: Option<&str>,
        after: Option<&str>,
    ) -> Result<MessagesResponse, SdkError> {
        let mut path = format!("/messages?limit={limit}");
        if let Some(after_id) = after {
            path.push_str(&format!("&after={}", encode_query(after_id)));
        } else if let Some(before_id) = before {
            path.push_str(&format!("&before={}", encode_query(before_id)));
        }
        self.get_in_channel(channel_id, &path).await
    }

    /// GET /api/v1/users/{address}
    pub async fn get_user(&self, address: &str) -> Result<serde_json::Value, SdkError> {
        self.get(&format!("/api/v1/users/{}", encode_path(address))).await
    }

    /// GET /api/v1/users/search — `@`-mention autocomplete.
    ///
    /// Case-insensitive prefix search on `display_name`. When `q` looks
    /// like a `klv1...` prefix the L2 node also matches addresses, so
    /// callers can complete `@klv1abc` even if no display name is set.
    ///
    /// `limit` is clamped server-side to 1..=50 (default 20). `q` is
    /// required and capped at 64 chars after trim — empty/whitespace
    /// returns 400.
    ///
    /// No authentication required. Pairs with `l2-node` v0.32.0+; older
    /// nodes return 404.
    pub async fn search_users(
        &self,
        q: &str,
        limit: u32,
    ) -> Result<UserSearchResponse, SdkError> {
        // Use query-string encoding (stricter than path encoding) so '@', '+',
        // '&' etc. round-trip correctly. `+` is the silent failure here:
        // path encoding leaves it alone, but query strings decode it as
        // space — searching for "a+b" would corrupt to "a b" server-side.
        self.get(&format!(
            "/api/v1/users/search?q={}&limit={}",
            encode_query(q),
            limit,
        ))
        .await
    }

    /// GET /api/v1/news
    ///
    /// Nodes ignore `page`: this always returns the newest `limit` posts. Use
    /// [`Self::query_news`] for older ones and for tags.
    pub async fn list_news(
        &self,
        page: u32,
        limit: u32,
    ) -> Result<NewsResponse, SdkError> {
        self.get(&format!("/api/v1/news?page={}&limit={}", page, limit))
            .await
    }

    /// GET /api/v1/network/nodes
    pub async fn list_nodes(&self) -> Result<NodesResponse, SdkError> {
        self.get("/api/v1/network/nodes").await
    }

    /// GET /api/v1/network/identity (spec 03 §4.1, l2-node 0.48.0+).
    ///
    /// Lightweight self-description used by the Reachable probe in
    /// spec 13 §10.9. When `url` is `Some`, queries that node
    /// instead of the configured home — useful when verifying that
    /// a presence-gossip claim resolves to the same PeerId.
    pub async fn get_network_identity(
        &self,
        url: Option<&str>,
    ) -> Result<NetworkIdentity, SdkError> {
        match url {
            Some(base) => {
                let stripped = base.trim_end_matches('/');
                self.get_absolute(&format!("{}/api/v1/network/identity", stripped))
                    .await
            }
            None => self.get("/api/v1/network/identity").await,
        }
    }

    /// GET /api/v1/network/presence (spec 13 §10.6, l2-node 0.48.0+).
    ///
    /// Returns the home node's cached presence-gossip records.
    /// Each row is enriched server-side with `verified_on_chain` /
    /// `anchored` / `last_anchor_at`. Returns an empty `records`
    /// array on nodes with presence disabled.
    pub async fn get_presence_records(&self) -> Result<PresenceResponse, SdkError> {
        self.get("/api/v1/network/presence").await
    }

    /// GET /api/v1/network/presence/:peer_id (l2-node 0.48.0+).
    ///
    /// Returns the single cached record for `peer_id`, or `Ok(None)`
    /// if the node hasn't cached one (TTL-evicted / not received /
    /// presence disabled).
    pub async fn get_presence_record(
        &self,
        peer_id: &str,
    ) -> Result<Option<PresenceRecord>, SdkError> {
        let path = format!("/api/v1/network/presence/{}", encode_path(peer_id));
        match self.get::<PresenceRecord>(&path).await {
            Ok(rec) => Ok(Some(rec)),
            Err(SdkError::Api { status: 404, .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Spec 5 §1.1 — merged client-side view of all known nodes.
    ///
    /// Joins the SC-derived `/network/nodes` response with the
    /// off-chain `/network/presence` cache by libp2p PeerId. Each
    /// result carries `attestation` (`OnChain` / `Gossip` / `Both`),
    /// `anchoring`, and `trust_score` (0..=100, locked formula in
    /// [`compute_trust_score`]).
    ///
    /// Results are sorted by `trust_score` descending — the sensible
    /// default for failover selection. A node without any on-chain evidence,
    /// also a registered one that never anchored, counts as `Gossip`. Apps building their own UI
    /// may resort by latency, version, or any other field.
    ///
    /// `probe_cache` is an optional `peer_id -> unix_ms` map for the
    /// +10 reachability contribution. Apps that maintain their own
    /// probe state pass it here; otherwise scores top out at 90.
    pub async fn get_known_nodes(
        &self,
        probe_cache: Option<&std::collections::HashMap<String, u64>>,
    ) -> Result<Vec<KnownNode>, SdkError> {
        let sc_resp = self
            .list_nodes()
            .await
            .unwrap_or_else(|_| NodesResponse {
                nodes: Vec::new(),
                total: 0,
                page: 0,
            });
        let presence_resp = self
            .get_presence_records()
            .await
            .unwrap_or_else(|_| PresenceResponse {
                self_peer_id: String::new(),
                broadcasting: false,
                cache_size: 0,
                cache_cap: 4096,
                records: Vec::new(),
            });

        let mut merged: std::collections::HashMap<String, KnownNode> =
            std::collections::HashMap::new();

        // Seed with SC view first — SC URL wins on conflict per
        // spec 9 §3.2.2.
        for n in sc_resp.nodes.iter() {
            if n.node_id.is_empty() {
                continue;
            }
            let anchoring = n
                .anchor_status
                .as_ref()
                .map(|s| s.level == "active" || s.level == "verified")
                .unwrap_or(false);
            let age = n
                .anchor_status
                .as_ref()
                .and_then(|s| s.last_anchor_age_seconds);
            // Presence records are keyed by PeerId, never by node ID.
            let key = n.peer_id.as_ref().unwrap_or(&n.node_id);
            // `/network/nodes` also lists peers that are merely connected.
            // Only an anchor proves a registration here.
            let registered = anchoring || n.anchor_status.as_ref().is_some_and(|s| s.total_anchors > 0);
            merged.insert(
                key.clone(),
                KnownNode {
                    peer_id: key.clone(),
                    url: n.api_endpoint.clone(),
                    attestation: if registered { Attestation::OnChain } else { Attestation::Gossip },
                    anchoring,
                    anchor_age_seconds: age,
                    presence_timestamp_ms: None,
                    reachable_probe_at_ms: probe_cache
                        .and_then(|m| m.get(key).copied()),
                    trust_score: 0,
                },
            );
        }

        // Layer presence records on top.
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        for rec in presence_resp.records.iter() {
            if rec.peer_id.is_empty() {
                continue;
            }
            if let Some(existing) = merged.get_mut(&rec.peer_id) {
                if rec.verified_on_chain || existing.attestation.includes_on_chain() {
                    existing.attestation = Attestation::Both;
                }
                existing.presence_timestamp_ms = Some(rec.timestamp.saturating_mul(1000));
                if existing.url.is_none() && rec.public_url.is_some() {
                    existing.url = rec.public_url.clone();
                }
            } else {
                let age = rec.last_anchor_at.map(|t| now_secs.saturating_sub(t));
                merged.insert(
                    rec.peer_id.clone(),
                    KnownNode {
                        peer_id: rec.peer_id.clone(),
                        url: rec.public_url.clone(),
                        attestation: if rec.verified_on_chain {
                            Attestation::Both
                        } else {
                            Attestation::Gossip
                        },
                        anchoring: rec.anchored,
                        anchor_age_seconds: age,
                        presence_timestamp_ms: Some(rec.timestamp.saturating_mul(1000)),
                        reachable_probe_at_ms: probe_cache
                            .and_then(|m| m.get(&rec.peer_id).copied()),
                        trust_score: 0,
                    },
                );
            }
        }

        // Score and sort desc.
        let mut out: Vec<KnownNode> = merged.into_values().collect();
        for node in out.iter_mut() {
            node.trust_score = compute_trust_score(node);
        }
        out.sort_by_key(|node| std::cmp::Reverse(node.trust_score));
        Ok(out)
    }

    /// GET /api/v1/users/:address/followers
    pub async fn get_followers(
        &self,
        address: &str,
        page: u32,
        limit: u32,
    ) -> Result<FollowerListResponse, SdkError> {
        self.get(&format!(
            "/api/v1/users/{}/followers?page={}&limit={}",
            encode_path(address), page, limit
        ))
        .await
    }

    /// GET /api/v1/users/:address/following
    pub async fn get_following(
        &self,
        address: &str,
        page: u32,
        limit: u32,
    ) -> Result<FollowerListResponse, SdkError> {
        self.get(&format!(
            "/api/v1/users/{}/following?page={}&limit={}",
            encode_path(address), page, limit
        ))
        .await
    }

    /// GET /api/v1/news/:msg_id/reactions
    pub async fn get_news_reactions(
        &self,
        msg_id: &str,
    ) -> Result<NewsReactionsResponse, SdkError> {
        self.get(&format!("/api/v1/news/{}/reactions", encode_path(msg_id)))
            .await
    }

    /// GET /api/v1/news/:msg_id/reposts
    pub async fn get_news_reposts(
        &self,
        msg_id: &str,
        page: u32,
        limit: u32,
    ) -> Result<RepostsResponse, SdkError> {
        self.get(&format!(
            "/api/v1/news/{}/reposts?page={}&limit={}",
            encode_path(msg_id), page, limit
        ))
        .await
    }

    /// GET /api/v1/channels/:channel_id/members
    pub async fn get_channel_members(
        &self,
        channel_id: u64,
        page: u32,
        limit: u32,
    ) -> Result<ChannelMembersResponse, SdkError> {
        self.get_in_channel(channel_id, &format!("/members?page={page}&limit={limit}")).await
    }

    /// GET /api/v1/channels/:channel_id/pins
    pub async fn get_channel_pins(
        &self,
        channel_id: u64,
    ) -> Result<ChannelPinsResponse, SdkError> {
        self.get_in_channel(channel_id, "/pins")
            .await
    }

    /// GET /api/v1/channels/:channel_id/bots — bots in a channel and the
    /// commands they answer to (l2-node 0.127.0+).
    ///
    /// The data source for a `/`-command picker. Same access rule as
    /// `/members`, so a non-member of a private channel gets a 404. Banned and
    /// muted bots are filtered out by the node.
    ///
    /// Check `scan_capped` and `result_capped` — the node bounds both the member
    /// scan and the response, and a capped list is not the whole picture.
    pub async fn get_channel_bots(
        &self,
        channel_id: u64,
    ) -> Result<ChannelBotsResponse, SdkError> {
        self.get_in_channel(channel_id, "/bots")
            .await
    }

    /// GET /api/v1/news/:msg_id — a single news post with its comments.
    pub async fn get_news_post(&self, msg_id: &str) -> Result<NewsPostResponse, SdkError> {
        self.get(&format!("/api/v1/news/{}", encode_path(msg_id))).await
    }

    // --- Authenticated endpoints ---

    /// POST /api/v1/messages — send a signed chat message.
    pub async fn send_message(
        &self,
        channel_id: u64,
        content: &str,
    ) -> Result<serde_json::Value, SdkError> {
        self.send_message_with_buttons(channel_id, content, Vec::new()).await
    }

    /// POST /api/v1/messages — send a signed chat message with a row/grid of
    /// interactive buttons attached (protocol §3.3).
    ///
    /// Any wallet may attach buttons, not only wallets whose profile declares
    /// `is_bot`. Each button carries a `label` and a literal `command` string
    /// that gets sent VERBATIM as the pressed message's `content` — see
    /// `press_button`. Validated locally against the node's caps before
    /// signing, so a bad button produces a local error instead of an opaque
    /// HTTP rejection.
    pub async fn send_message_with_buttons(
        &self,
        channel_id: u64,
        content: &str,
        buttons: Vec<ButtonRow>,
    ) -> Result<serde_json::Value, SdkError> {
        self.send_chat_message(&ChatMessage {
            channel_id,
            content: content.to_string(),
            content_rating: ContentRating::default(),
            reply_to: None,
            mentions: extract_mentions(content),
            attachments: Vec::new(),
            enc_content: None,
            enc_nonce: None,
            key_epoch: None,
            buttons,
            via_button: false,
        })
        .await
    }

    /// POST /api/v1/messages — send a chat message with everything it can
    /// carry: attachments (see [`Self::upload_media`]), a reply, mentions and
    /// buttons. `mentions` is sent as given, not taken from `content`.
    ///
    /// Not for private and other encrypted channels
    /// (`Channel::encryption_enabled`), where the node refuses it: use
    /// [`crate::EncryptedChannels`] there.
    pub async fn send_chat_message(&self, message: &ChatMessage) -> Result<serde_json::Value, SdkError> {
        let signer = self.signer.as_ref().ok_or(SdkError::AuthRequired)?;
        validate_buttons(&message.buttons).map_err(SdkError::InvalidInput)?;
        if message.attachments.len() > crate::news::MAX_ATTACHMENTS {
            return Err(SdkError::InvalidInput("too many attachments".into()));
        }
        let envelope = self.build_envelope(signer, MessageType::CHAT_MESSAGE, message).await?;
        self.post_authenticated("/api/v1/messages", &envelope).await
    }

    /// POST /api/v1/messages — press a button attached to another message.
    ///
    /// Sends an ORDINARY signed `ChatMessage` — deliberately not a new
    /// message type (protocol §3.3) — whose `content` is the button's
    /// literal `command`, `mentions` addresses the origin message's author,
    /// and `reply_to` points back at the origin message. Sets
    /// `via_button: true`, which compliant clients use to suppress this
    /// message from the default chat feed; it carries no server-side
    /// authority — **the message still exists, is stored/relayed like any
    /// other, and still fires a mention notification at `origin_author`.**
    /// It is invisible in a compliant feed, not invisible to the network or
    /// to moderation tooling, which MUST NOT rely on the default feed view.
    ///
    /// **The caller MUST supply `origin_msg_id`/`origin_author` fresh from
    /// the message it is currently rendering, never a cached copy** — this
    /// is what stops a stale/deleted origin from producing an orphaned send.
    /// There is no confirmation step: sends immediately, the same as a typed
    /// command needs none.
    ///
    /// **`command` and a button's displayed `label` are independent,
    /// attacker-chosen strings — a button reading "Show chart" may carry
    /// `command: "/ban alice"`, and this method signs+sends `command`
    /// verbatim under the CALLER's own wallet with no way for this SDK to
    /// know what the human saw.** Any wallet may attach buttons (protocol
    /// §3.3 — not gated on `is_bot`). Any interactive caller (a TUI, a
    /// bot-management console, anything presenting buttons to a human) MUST
    /// display `command` — or require an explicit confirmation — before
    /// invoking this method; treat a press exactly like the user typing
    /// `command` themselves, because that is the authority it carries.
    ///
    /// `command`/`origin_author` are validated locally (length, charset,
    /// address shape) before signing, so a malformed press produces a local
    /// error instead of an opaque HTTP rejection — same rationale as
    /// `send_message_with_buttons`.
    pub async fn press_button(
        &self,
        channel_id: u64,
        origin_msg_id: &[u8; 32],
        origin_author: &str,
        command: &str,
    ) -> Result<serde_json::Value, SdkError> {
        let signer = self.signer.as_ref().ok_or(SdkError::AuthRequired)?;
        let payload = press_button_payload(channel_id, origin_msg_id, origin_author, command)
            .map_err(SdkError::InvalidInput)?;

        let envelope = self.build_envelope(signer, MessageType::CHAT_MESSAGE, &payload).await?;
        self.post_authenticated("/api/v1/messages", &envelope).await
    }

    /// POST /api/v1/messages — edit a chat message (own, within 30 min).
    ///
    /// `buttons` is the button lifecycle mechanism (protocol §3.7): `None`
    /// leaves the stored row UNCHANGED, `Some(vec![])` explicitly CLEARS it,
    /// `Some(vec![...])` REPLACES it wholesale — e.g. a bot swapping in a
    /// sub-menu in place, or disabling a row after it's been used. There is
    /// no protocol-level expiry.
    pub async fn edit_message(
        &self,
        channel_id: u64,
        target_id: &[u8; 32],
        content: &str,
        buttons: Option<Vec<ButtonRow>>,
    ) -> Result<serde_json::Value, SdkError> {
        let signer = self.signer.as_ref().ok_or(SdkError::AuthRequired)?;
        // Mirrors the node's `validate_chat_edit` (l2-node's own edit path
        // permits empty content only when replacing it with a non-empty
        // attachment list — this SDK never sends attachments on edit, so
        // empty content is always rejected here).
        if content.is_empty() {
            return Err(SdkError::InvalidInput("content must not be empty".into()));
        }
        if content.len() > MAX_CHAT_CONTENT {
            return Err(SdkError::InvalidInput(format!(
                "content too long: {} > {MAX_CHAT_CONTENT}",
                content.len()
            )));
        }
        if let Some(rows) = &buttons {
            validate_buttons(rows).map_err(SdkError::InvalidInput)?;
        }

        let payload = ChatEdit {
            target_id: *target_id,
            channel_id: Some(channel_id),
            content: content.to_string(),
            edited_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64,
            title: None,
            tags: None,
            attachments: None,
            buttons,
            enc_content: None,
            enc_nonce: None,
            key_epoch: None,
        };

        let envelope = self.build_envelope(signer, MessageType::CHAT_EDIT, &payload).await?;
        self.post_authenticated("/api/v1/messages", &envelope).await
    }

    /// Validate and sign a news post without sending it.
    ///
    /// Like everything that is signed it needs `ClientConfig::expected_network`
    /// and `expected_node_id`, which [`Self::connect`] sets.
    pub async fn build_news_post(&self, post: &NewsPost) -> Result<SignedEnvelope, SdkError> {
        let signer = self.signer.as_ref().ok_or(SdkError::AuthRequired)?;
        validate_news_post(post).map_err(SdkError::InvalidInput)?;
        let payload = encode_payload(post)?;
        self.sign_raw_envelope(signer, MessageType::NEWS_POST, &payload).await
    }

    /// POST /api/v1/messages — send an envelope signed earlier, unchanged.
    ///
    /// **After an error the post may still be stored:** the answer can get lost
    /// (`Http`), come from a proxy (`Api` with 502 or 504) or be unreadable
    /// (`Json`, `Protocol`). Send the same bytes to the SAME node again:
    /// - `Api { status: 409, .. }`: it is stored there. Success for a retry.
    /// - `Api { status: 400, .. }` naming the timestamp: it is not stored there
    ///   and is now too old (5 minutes), so a new envelope is needed. The node
    ///   checks for a duplicate first, which makes this answer reliable at any
    ///   age.
    ///
    /// Another node may simply not have received the post yet, so its answer
    /// does not prove that nothing was posted.
    ///
    /// Worth retrying later with the same bytes: 429, 5xx, and 400 with
    /// `rate limited (...)`, which is how the node reports its posting limits.
    pub async fn send_envelope(&self, envelope: &[u8]) -> Result<serde_json::Value, SdkError> {
        self.post_authenticated("/api/v1/messages", envelope).await
    }

    /// Sign and send a news post in one step.
    ///
    /// Calling this again after an error can post twice. Callers that retry
    /// should use [`Self::build_news_post`] and [`Self::send_envelope`].
    pub async fn post_news(&self, post: &NewsPost) -> Result<serde_json::Value, SdkError> {
        let envelope = self.build_news_post(post).await?;
        self.send_envelope(&envelope.bytes).await
    }

    /// POST /api/v1/media/upload — store a public file on IPFS via the node.
    ///
    /// The file is NOT encrypted. Type, size and name are checked locally first
    /// (see [`crate::news::validate_upload`]).
    ///
    /// Private metadata (place, time, device) is removed from photos and videos
    /// before they are sent, see [`crate::strip_media_metadata`]. Sign the size in
    /// [`UploadResult::size`] into a post, not the size of your file. A photo or video
    /// that cannot be cleaned is not sent: [`SdkError::MediaMetadata`].
    ///
    /// Uploading the same bytes to the
    /// same node again yields the same CID, so a retry is harmless. The SDK does
    /// not verify that the CID belongs to the file: use a node you trust.
    ///
    /// Waits at least two minutes, whatever `ClientConfig::timeout` says: the
    /// default would cut off a large file on a slow line.
    pub async fn upload_media(
        &self,
        data: Vec<u8>,
        filename: &str,
        mime_type: &str,
    ) -> Result<UploadResult, SdkError> {
        validate_upload(data.len(), filename, mime_type).map_err(SdkError::InvalidInput)?;
        // First, so that a missing signer is not reported as a problem of the file.
        self.check_upload(mime_type)?;
        // Not on the async threads: a large file takes a moment.
        let cleaned = tokio::task::spawn_blocking(move || {
            let changed = match crate::strip_media_metadata(&data)? {
                std::borrow::Cow::Owned(cleaned) => Some(cleaned),
                std::borrow::Cow::Borrowed(_) => None,
            };
            Ok::<_, SdkError>(changed.unwrap_or(data))
        });
        let cleaned = cleaned.await.map_err(|_| SdkError::MediaMetadata("cleaning stopped".into()))??;
        self.upload(cleaned, filename, mime_type, false).await
    }

    /// POST /api/v1/media/upload — store a file that is already encrypted, with
    /// [`crate::media::encrypt_file`].
    ///
    /// The node stores the bytes as they are and cannot tell whether they really
    /// are encrypted. Name and type of the original are not sent. Private metadata
    /// must be gone before the encryption, nobody can remove it afterwards: call
    /// [`crate::strip_media_metadata`] first. Otherwise like
    /// [`Self::upload_media`].
    pub async fn upload_encrypted_media(&self, ciphertext: Vec<u8>) -> Result<UploadResult, SdkError> {
        if ciphertext.is_empty() || ciphertext.len() > crate::news::MAX_UPLOAD_BYTES {
            return Err(SdkError::InvalidInput("file is empty or too large".into()));
        }
        self.upload(ciphertext, "blob", "application/octet-stream", true).await
    }

    /// Address of a file on this client's node, e.g. for an `<img>`.
    pub fn media_url(&self, cid: &str) -> Result<String, SdkError> {
        if !is_cid(cid) {
            return Err(SdkError::InvalidInput("malformed CID".into()));
        }
        Ok(format!("{}/api/v1/media/{cid}", self.config.node_url))
    }

    /// GET /api/v1/media/{cid} — download a file from IPFS via the node.
    ///
    /// The SDK does not verify that the bytes belong to the CID. For an encrypted
    /// file [`crate::media::decrypt_media`] detects any change.
    ///
    /// Waits at least two minutes, like [`Self::upload_media`].
    pub async fn download_media(&self, cid: &str) -> Result<Vec<u8>, SdkError> {
        let request = self.http.get(self.media_url(cid)?).timeout(self.config.timeout.max(MEDIA_TIMEOUT));
        let resp = request.send().await?;
        let status = resp.status().as_u16();
        if status != 200 {
            return Err(api_error(status, &read_small_body(resp).await));
        }
        read_bounded_body(resp, MAX_RESPONSE_BODY).await
    }

    /// What can be checked without the file: there is a signer, and the type is one.
    fn check_upload(&self, mime_type: &str) -> Result<HeaderValue, SdkError> {
        self.signer.as_ref().ok_or(SdkError::AuthRequired)?;
        let invalid = || SdkError::InvalidInput("invalid MIME type".into());
        reqwest::multipart::Part::bytes(Vec::new()).mime_str(mime_type).map_err(|_| invalid())?;
        HeaderValue::from_str(mime_type).map_err(|_| invalid())
    }

    async fn upload(
        &self,
        data: Vec<u8>,
        filename: &str,
        mime_type: &str,
        encrypted: bool,
    ) -> Result<UploadResult, SdkError> {
        let content_type = self.check_upload(mime_type)?;
        let size = data.len() as u64;
        let timeout = self.config.timeout.max(MEDIA_TIMEOUT);
        let result: UploadResult = self
            .send_authenticated(reqwest::Method::POST, "/api/v1/media/upload", |request| {
            let mut headers = reqwest::header::HeaderMap::new();
            headers.insert(reqwest::header::CONTENT_TYPE, content_type.clone());
            let part = reqwest::multipart::Part::bytes(data.clone())
                .file_name(filename.to_string())
                .headers(headers);
            let mut form = reqwest::multipart::Form::new().part("file", part);
            if encrypted {
                form = form.text("encrypted", "1");
            }
            request.timeout(timeout).multipart(form)
        })
        .await?;
        // The caller will sign this into a post.
        if result.size != size {
            return Err(SdkError::Protocol("node stored a different file size".into()));
        }
        if !is_cid(&result.cid) {
            return Err(SdkError::Protocol("node returned a malformed CID".into()));
        }
        Ok(result)
    }

    /// POST /api/v1/dm/{address} — send a DM that you encrypted yourself. Normally
    /// use [`crate::DirectMessages`] instead.
    ///
    /// `encrypted_payload` is the complete MessagePack `DirectMessagePayload`
    /// with field names (protocol §3.4: `recipient`, `conversation_id`, `content`,
    /// `nonce`, `key_epoch`, `reply_to`, `attachments`), not just the ciphertext.
    /// Byte fields are MessagePack `bin`; see [`encode_payload`] for the names. The
    /// caller manages the conversation key and seals `content` with
    /// XChaCha20-Poly1305 (§8.2).
    pub async fn send_dm(
        &self,
        recipient: &str,
        encrypted_payload: Vec<u8>,
    ) -> Result<serde_json::Value, SdkError> {
        let signer = self.signer.as_ref().ok_or(SdkError::AuthRequired)?;
        let envelope_bytes = self.build_raw_envelope(signer, 0x05, &encrypted_payload).await?;
        self.post_authenticated_raw(
            &format!("/api/v1/dm/{}", encode_path(recipient)),
            envelope_bytes,
        )
        .await
    }

    /// POST /api/v1/users/:address/follow — follow a user.
    pub async fn follow(&self, target: &str) -> Result<serde_json::Value, SdkError> {
        let signer = self.signer.as_ref().ok_or(SdkError::AuthRequired)?;

        #[derive(serde::Serialize)]
        struct FollowPayload { target: String }

        let envelope = self.build_envelope(signer, 0x34, &FollowPayload {
            target: target.to_string(),
        }).await?;
        self.post_authenticated(&format!("/api/v1/users/{}/follow", encode_path(target)), &envelope)
            .await
    }

    /// DELETE /api/v1/users/:address/follow — unfollow a user.
    pub async fn unfollow(&self, target: &str) -> Result<serde_json::Value, SdkError> {
        let signer = self.signer.as_ref().ok_or(SdkError::AuthRequired)?;

        #[derive(serde::Serialize)]
        struct UnfollowPayload { target: String }

        let envelope = self.build_envelope(signer, 0x35, &UnfollowPayload {
            target: target.to_string(),
        }).await?;
        // Send as DELETE with body
        let path = format!("/api/v1/users/{}/follow", encode_path(target));
        self.send_authenticated(reqwest::Method::DELETE, &path, |request| {
            request.header("content-type", "application/octet-stream").body(envelope.clone())
        })
        .await
    }

    /// PUT /api/v1/profile — update this wallet's profile.
    ///
    /// Every field is optional and **absent means UNCHANGED, never "clear"** —
    /// so updating a display name cannot wipe a bot's command list.
    pub async fn update_profile(
        &self,
        display_name: Option<&str>,
        avatar_cid: Option<&str>,
        bio: Option<&str>,
        bot: Option<&BotDescriptor>,
    ) -> Result<serde_json::Value, SdkError> {
        let signer = self.signer.as_ref().ok_or(SdkError::AuthRequired)?;
        if let Some(b) = bot {
            validate_bot_descriptor(b).map_err(SdkError::InvalidInput)?;
        }

        #[derive(serde::Serialize)]
        struct ProfileUpdatePayload<'a> {
            display_name: Option<&'a str>,
            avatar_cid: Option<&'a str>,
            bio: Option<&'a str>,
            bot: Option<&'a BotDescriptor>,
        }

        let envelope = self
            .build_envelope(
                signer,
                0x30,
                &ProfileUpdatePayload { display_name, avatar_cid, bio, bot },
            )
            .await?;
        self.put_authenticated("/api/v1/profile", &envelope).await
    }

    /// Declare this wallet a bot and publish the commands it answers to
    /// (protocol §3.11).
    ///
    /// Self-declared and permissionless: no registration, no fee, no allowlist.
    /// It is a hint for clients and grants no capability.
    ///
    /// **Call this unconditionally on every start, and do not track what you
    /// last published.** That local state desyncs from what a node actually
    /// holds — after a node wipe, on a fresh node, or on a dropped gossip
    /// message — and leaves your commands invisible because the bot believes it
    /// already advertised them. The node compares content and suppresses its
    /// broadcast when nothing changed, so republishing costs nothing.
    pub async fn set_bot_commands(
        &self,
        handle: Option<&str>,
        commands: Vec<BotCommand>,
    ) -> Result<serde_json::Value, SdkError> {
        let descriptor = BotDescriptor {
            is_bot: true,
            handle: handle.map(str::to_string),
            commands: Some(commands),
        };
        self.update_profile(None, None, None, Some(&descriptor)).await
    }

    /// Un-declare this wallet as a bot, clearing its handle and command list.
    ///
    /// This is the explicit clear. Omitting `bot` from a profile update means
    /// "unchanged", which is why an ordinary display-name edit cannot wipe a
    /// bot's commands by accident.
    pub async fn clear_bot_identity(&self) -> Result<serde_json::Value, SdkError> {
        let descriptor = BotDescriptor {
            is_bot: false,
            handle: None,
            commands: Some(vec![]),
        };
        self.update_profile(None, None, None, Some(&descriptor)).await
    }

    /// POST /api/v1/news/:msg_id/react — react to a news post.
    pub async fn react_to_news(
        &self,
        msg_id: &[u8; 32],
        emoji: &str,
        remove: bool,
    ) -> Result<serde_json::Value, SdkError> {
        let signer = self.signer.as_ref().ok_or(SdkError::AuthRequired)?;
        crate::posts::validate_emoji(emoji).map_err(SdkError::InvalidInput)?;
        let payload = ReactionPayload {
            target_id: *msg_id,
            channel_id: None,
            emoji: emoji.to_string(),
            remove,
        };
        let envelope = self.build_envelope(signer, MessageType::NEWS_REACTION, &payload).await?;
        self.post_authenticated(
            &format!("/api/v1/news/{}/react", hex::encode(msg_id)),
            &envelope,
        )
        .await
    }

    /// POST /api/v1/news/:msg_id/repost — repost a news post.
    pub async fn repost_news(
        &self,
        original_id: &[u8; 32],
        original_author: &str,
        comment: Option<&str>,
    ) -> Result<serde_json::Value, SdkError> {
        let signer = self.signer.as_ref().ok_or(SdkError::AuthRequired)?;
        let payload = NewsRepostPayload {
            original_id: *original_id,
            original_author: original_author.to_string(),
            comment: comment.map(|s| s.to_string()),
        };
        let envelope = self.build_envelope(signer, MessageType::NEWS_REPOST, &payload).await?;
        self.post_authenticated(
            &format!("/api/v1/news/{}/repost", hex::encode(original_id)),
            &envelope,
        )
        .await
    }

    /// POST /api/v1/channels/:channel_id/mute/:address — mute a user in a
    /// channel (moderator action). `duration_secs` 0 means permanent.
    pub async fn mute_user(
        &self,
        channel_id: u64,
        target_user: &str,
        duration_secs: u64,
        reason: Option<&str>,
    ) -> Result<serde_json::Value, SdkError> {
        let signer = self.signer.as_ref().ok_or(SdkError::AuthRequired)?;
        let payload = ChannelMutePayload {
            channel_id,
            target_user: target_user.to_string(),
            duration_secs,
            reason: reason.map(|s| s.to_string()),
        };
        let envelope = self.build_envelope(signer, MessageType::CHANNEL_MUTE, &payload).await?;
        self.post_authenticated(
            &format!("/api/v1/channels/{}/mute/{}", channel_id, encode_path(target_user)),
            &envelope,
        )
        .await
    }

    /// DELETE /api/v1/channels/:channel_id/mute/:address — unmute a user in
    /// a channel. Reverses `mute_user` (l2-node 0.93.0+, audit W30) — a
    /// permanent mute (`duration_secs: 0`) had no way back before this.
    pub async fn unmute_user(
        &self,
        channel_id: u64,
        target_user: &str,
    ) -> Result<serde_json::Value, SdkError> {
        let signer = self.signer.as_ref().ok_or(SdkError::AuthRequired)?;
        let payload = ChannelUnmutePayload {
            channel_id,
            target_user: target_user.to_string(),
        };
        let envelope = self.build_envelope(signer, MessageType::CHANNEL_UNMUTE, &payload).await?;
        let path = format!("/api/v1/channels/{}/mute/{}", channel_id, encode_path(target_user));
        self.send_authenticated(reqwest::Method::DELETE, &path, |request| {
            request.header("content-type", "application/octet-stream").body(envelope.clone())
        })
        .await
    }

    /// GET /api/v1/bookmarks — list bookmarked posts.
    pub async fn list_bookmarks(
        &self,
        page: u32,
        limit: u32,
    ) -> Result<BookmarksResponse, SdkError> {
        let path = format!("/api/v1/bookmarks?page={page}&limit={limit}");
        self.send_authenticated(reqwest::Method::GET, &path, |request| request).await
    }

    /// POST /api/v1/bookmarks/:msg_id — save a post.
    pub async fn save_bookmark(&self, msg_id: &str) -> Result<serde_json::Value, SdkError> {
        self.post_authenticated_raw(
            &format!("/api/v1/bookmarks/{}", encode_path(msg_id)),
            Vec::new(),
        )
        .await
    }

    /// DELETE /api/v1/bookmarks/:msg_id — unsave a post.
    pub async fn remove_bookmark(&self, msg_id: &str) -> Result<serde_json::Value, SdkError> {
        let path = format!("/api/v1/bookmarks/{}", encode_path(msg_id));
        self.send_authenticated(reqwest::Method::DELETE, &path, |request| request).await
    }

    /// GET /api/v1/feed — personal news feed (posts from followed users).
    pub async fn get_feed(
        &self,
        page: u32,
        limit: u32,
    ) -> Result<FeedResponse, SdkError> {
        let path = format!("/api/v1/feed?page={page}&limit={limit}");
        self.send_authenticated(reqwest::Method::GET, &path, |request| request).await
    }

    // --- Internal helpers ---

    /// Make a GET request to the node. Public reads; goes through the
    /// PoW-aware sender (audit 2026-06-07 W4) since unknown wallets can be
    /// challenged even on reads when a signer is attached.
    pub(crate) async fn get<T: serde::de::DeserializeOwned + 'static>(&self, path: &str) -> Result<T, SdkError> {
        let url = format!("{}{}", self.config.node_url, path);
        self.send(|| self.http.get(&url)).await
    }

    /// Like [`Self::get`] but takes a fully-qualified URL — used to
    /// target a node other than `self.config.node_url`. Currently
    /// only [`Self::get_network_identity`] (spec 13 §10.9 Reachable
    /// probe). No auth headers, no PoW retry: a probe shouldn't
    /// burn the caller's PoW budget on the target.
    async fn get_absolute<T: serde::de::DeserializeOwned + 'static>(
        &self,
        url: &str,
    ) -> Result<T, SdkError> {
        let resp = self.http.get(url).send().await?;
        handle_response(resp).await
    }

    /// Ask the node for the identity that auth signatures bind to (audit
    /// 2026-06-07 host-binding). Must NOT route through the auth path, which
    /// itself depends on this binding.
    ///
    /// Everything that is signed passes here. Network and node ID are the
    /// caller's: a node that names others would get a message or a login that it
    /// can use elsewhere under the caller's wallet.
    pub(crate) async fn fetch_binding(&self) -> Result<NodeBinding, SdkError> {
        let network = self.config.expected_network.as_deref().ok_or_else(network_required)?;
        let node_id = self.config.expected_node_id.as_deref().ok_or_else(|| {
            SdkError::InvalidInput(
                "node ID not verified: use OgmaraClient::connect or set ClientConfig::expected_node_id".into(),
            )
        })?;
        let health: Health = self.get("/api/v1/health").await?;
        crate::ws::binding_from_health(health, network, node_id)
    }

    /// The node identity, from the cache if possible.
    pub(crate) async fn node_binding(&self) -> Result<Arc<NodeBinding>, SdkError> {
        let cached = self.binding.lock().unwrap_or_else(|p| p.into_inner()).clone();
        match cached {
            Some(binding) => Ok(binding),
            None => self.refresh_binding().await,
        }
    }

    /// Ask for the node identity again and cache it. [`Self::fetch_binding`]
    /// refuses a node that is not the configured one. The cache is emptied
    /// first: until the node confirms its identity, nothing more is signed.
    async fn refresh_binding(&self) -> Result<Arc<NodeBinding>, SdkError> {
        *self.binding.lock().unwrap_or_else(|p| p.into_inner()) = None;
        let binding = Arc::new(self.fetch_binding().await?);
        *self.binding.lock().unwrap_or_else(|p| p.into_inner()) = Some(binding.clone());
        Ok(binding)
    }

    /// Sign auth headers for `method path` and node identity `b`, plus (audit
    /// W5) the wallet's dm-sync backfill authorization for that same node.
    fn sign_auth(
        signer: &WalletSigner,
        b: &NodeBinding,
        method: &str,
        path: &str,
    ) -> Result<AuthAttempt, SdkError> {
        // Marked sensitive so that a debug print of the request hides them.
        let secret = |value: String| {
            let mut value = HeaderValue::from_str(&value)
                .map_err(|_| SdkError::Protocol("invalid auth header".into()))?;
            value.set_sensitive(true);
            Ok::<_, SdkError>(value)
        };
        let (auth, address, timestamp, nonce) = signer.sign_request(&b.network, &b.node_id, method, path);
        let dm_sync = if signer.is_device() {
            None
        } else {
            let (timestamp, signature) = signer.dm_sync_claim(&b.network, &b.node_id);
            Some((timestamp, secret(signature)?))
        };
        Ok(AuthAttempt {
            auth: secret(auth)?,
            address,
            timestamp,
            nonce,
            dm_sync,
        })
    }

    /// Make an authenticated POST request with a serialized envelope.
    async fn post_authenticated(
        &self,
        path: &str,
        body: &[u8],
    ) -> Result<serde_json::Value, SdkError> {
        self.post_authenticated_raw(path, body.to_vec()).await
    }

    /// Make an authenticated PUT request with an envelope body.
    async fn put_authenticated(
        &self,
        path: &str,
        body: &[u8],
    ) -> Result<serde_json::Value, SdkError> {
        self.send_authenticated(reqwest::Method::PUT, path, |request| {
            request.header("content-type", "application/octet-stream").body(body.to_vec())
        })
        .await
    }

    /// Make an authenticated POST request with raw bytes.
    async fn post_authenticated_raw(
        &self,
        path: &str,
        body: Vec<u8>,
    ) -> Result<serde_json::Value, SdkError> {
        self.send_authenticated(reqwest::Method::POST, path, |request| {
            request.header("content-type", "application/octet-stream").body(body.clone())
        })
        .await
    }

    /// The configured network, which is the only one to encrypt and sign for.
    pub(crate) fn network(&self) -> Result<&str, SdkError> {
        self.config.expected_network.as_deref().ok_or_else(network_required)
    }

    /// POST an envelope that is already signed.
    pub(crate) async fn post_envelope(&self, path: &str, envelope: &[u8]) -> Result<serde_json::Value, SdkError> {
        self.post_authenticated(path, envelope).await
    }

    pub(crate) fn signer(&self) -> Result<&WalletSigner, SdkError> {
        self.signer.as_ref().ok_or(SdkError::AuthRequired)
    }

    /// GET as the configured wallet.
    pub(crate) async fn get_authenticated<T: serde::de::DeserializeOwned + 'static>(
        &self,
        path: &str,
    ) -> Result<T, SdkError> {
        self.send_authenticated(reqwest::Method::GET, path, |request| request).await
    }

    /// GET something about a channel. Private channels only answer their members.
    pub(crate) async fn get_in_channel<T: serde::de::DeserializeOwned + 'static>(
        &self,
        channel_id: u64,
        path: &str,
    ) -> Result<T, SdkError> {
        let path = format!("/api/v1/channels/{channel_id}{path}");
        if channel_id >= crate::channels::PRIVATE_CHANNEL_ID_FLOOR && self.signer.is_some() {
            self.get_authenticated(&path).await
        } else {
            self.get(&path).await
        }
    }

    /// GET a plain text as the configured wallet.
    pub(crate) async fn get_authenticated_text(&self, path: &str) -> Result<String, SdkError> {
        let answer = self.request_authenticated(reqwest::Method::GET, path, |request| request).await?;
        String::from_utf8(read_bounded_body(answer, MAX_RESPONSE_BODY).await?)
            .map_err(|_| SdkError::Protocol("the answer is not a text".into()))
    }

    /// Sign `payload` into an envelope of type `msg_type` and send it.
    pub(crate) async fn submit<T: serde::Serialize>(
        &self,
        method: reqwest::Method,
        path: &str,
        msg_type: u8,
        payload: &T,
    ) -> Result<serde_json::Value, SdkError> {
        let envelope = self.build_envelope(self.signer()?, msg_type, payload).await?;
        self.send_authenticated(method, path, |request| {
            request.header("content-type", "application/octet-stream").body(envelope.clone())
        })
        .await
    }

    /// [`Self::submit`] to the general endpoint for messages.
    pub(crate) async fn submit_message<T: serde::Serialize>(
        &self,
        msg_type: u8,
        payload: &T,
    ) -> Result<serde_json::Value, SdkError> {
        self.submit(reqwest::Method::POST, "/api/v1/messages", msg_type, payload).await
    }

    /// Send a request signed by the configured wallet and read its JSON answer.
    pub(crate) async fn send_authenticated<T: serde::de::DeserializeOwned + 'static>(
        &self,
        method: reqwest::Method,
        path: &str,
        build: impl Fn(reqwest::RequestBuilder) -> reqwest::RequestBuilder,
    ) -> Result<T, SdkError> {
        read_json(self.request_authenticated(method, path, build).await?).await
    }

    /// Send a request signed by the configured wallet.
    ///
    /// A proof-of-work challenge leads to one more attempt once it is solved. A
    /// 401 is reported as `NodeMismatch` if the node behind the URL has changed.
    ///
    /// Every attempt is signed anew: the node uses up the nonce even when it
    /// answers with a challenge, so the same headers would be refused as a
    /// replay. The signature covers `path` without its query.
    async fn request_authenticated(
        &self,
        method: reqwest::Method,
        path: &str,
        build: impl Fn(reqwest::RequestBuilder) -> reqwest::RequestBuilder,
    ) -> Result<reqwest::Response, SdkError> {
        let signer = self.signer.as_ref().ok_or(SdkError::AuthRequired)?;
        let url = format!("{}{}", self.config.node_url, path);
        let path = path.split('?').next().unwrap_or(path);

        let mut may_solve = true;
        loop {
            let binding = self.node_binding().await?;
            let attempt = Self::sign_auth(signer, &binding, method.as_str(), path)?;
            let request = build(attempt.apply(self.http.request(method.clone(), &url)));
            match self.try_send(request, may_solve).await {
                Ok(Some(answer)) => return Ok(answer),
                Ok(None) => may_solve = false,
                Err(refused @ SdkError::Api { status: 401, .. }) => {
                    return Err(match self.refresh_binding().await {
                        Err(e @ (SdkError::NodeMismatch { .. } | SdkError::NetworkMismatch { .. })) => e,
                        _ => refused,
                    });
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Send an unsigned request with automatic PoW handling (audit 2026-06-07 W4).
    ///
    /// `build` must produce a fresh `RequestBuilder` each call so the request
    /// can be re-issued exactly ONCE after a solved challenge.
    async fn send<T: serde::de::DeserializeOwned + 'static>(
        &self,
        build: impl Fn() -> reqwest::RequestBuilder,
    ) -> Result<T, SdkError> {
        if let Some(answer) = self.try_send(build(), true).await? {
            return read_json(answer).await;
        }
        handle_response(build().send().await?).await
    }

    /// Send one request. `None` means the node asked for proof of work, which
    /// is now solved, and the caller should repeat the request. Without
    /// `may_solve` a challenge is an ordinary 429 error.
    ///
    /// The challenge is a 429 whose JSON body is `{ error: "pow_required",
    /// challenge, address }`.
    async fn try_send(
        &self,
        request: reqwest::RequestBuilder,
        may_solve: bool,
    ) -> Result<Option<reqwest::Response>, SdkError> {
        let solved_before = self.pow_solved.load(Ordering::Acquire);
        let resp = request.send().await?;
        if !may_solve || resp.status().as_u16() != 429 {
            return check_status(resp).await.map(Some);
        }

        let body = read_small_body(resp).await;
        if let Ok(PowChallengeResponse { error: Some(error), challenge: Some(challenge), address }) =
            serde_json::from_slice(&body)
        {
            if error == "pow_required" {
                // Ending the wait drops the solver, which stops it.
                tokio::time::timeout(MAX_POW_TIME, self.solve_pow(&challenge, address, solved_before))
                    .await
                    .map_err(|_| SdkError::Protocol("proof of work took too long".into()))??;
                return Ok(None);
            }
        }
        Err(api_error(429, &body))
    }

    /// Solve a PoW challenge and submit the solution to the node (audit
    /// 2026-06-07 W4).
    ///
    /// Uses the address from the node's 429 body when provided — it is the exact
    /// `resolved_author` the node bound the challenge to (e.g. a device key that
    /// resolves to a wallet), avoiding a klv1.../ogd1... mismatch.
    ///
    /// The node allows 3 open challenges per wallet and answers a fourth request
    /// with 503, so a new wallet should finish one request before sending many.
    ///
    /// The work a hostile node can cause is bounded: one solve per request, one
    /// at a time, limited difficulty and time, and it ends with the request.
    async fn solve_pow(
        &self,
        challenge: &PowChallenge,
        resolved_address: Option<String>,
        solved_before: u64,
    ) -> Result<(), SdkError> {
        let signer = self.signer.as_ref().ok_or(SdkError::AuthRequired)?;
        let _turn = self.pow_turn.lock().await;
        if self.pow_solved.load(Ordering::Acquire) != solved_before {
            return Ok(());
        }

        // Millions of hashes, so keep it off the async worker threads.
        let stop = Arc::new(AtomicBool::new(false));
        let _stop_with_request = StopOnDrop(stop.clone());
        let work = challenge.clone();
        let nonce = tokio::task::spawn_blocking(move || {
            crate::pow::solve_until(&work, || stop.load(Ordering::Relaxed))
        })
        .await
        .map_err(|e| SdkError::Protocol(format!("PoW task failed: {e}")))??;

        let solution = PowSolution {
            challenge_id: challenge.challenge_id.clone(),
            address: resolved_address.unwrap_or_else(|| signer.address().to_string()),
            nonce,
        };

        let url = format!("{}/api/v1/pow/verify", self.config.node_url);
        let resp = self.http.post(&url).json(&solution).send().await?;
        let status = resp.status();
        let body = read_small_body(resp).await;
        if !status.is_success() {
            return Err(api_error(status.as_u16(), &body));
        }
        // Node returns `{ "ok": true, ... }` on success.
        let verify: PowVerifyResponse = serde_json::from_slice(&body)?;
        if !verify.ok {
            return Err(SdkError::Protocol(format!(
                "PoW verification rejected: {}",
                clean_text(verify.error.as_deref().unwrap_or("unknown"))
            )));
        }
        self.pow_solved.fetch_add(1, Ordering::Release);
        debug!("PoW challenge solved and verified");
        Ok(())
    }

    /// Build a MessagePack-serialized envelope for a typed payload.
    pub(crate) async fn build_envelope<T: serde::Serialize>(
        &self,
        signer: &WalletSigner,
        msg_type: u8,
        payload: &T,
    ) -> Result<Vec<u8>, SdkError> {
        let payload_bytes = encode_payload(payload)?;
        self.build_raw_envelope(signer, msg_type, &payload_bytes).await
    }

    /// Build a MessagePack-serialized envelope from raw payload bytes.
    async fn build_raw_envelope(
        &self,
        signer: &WalletSigner,
        msg_type: u8,
        payload_bytes: &[u8],
    ) -> Result<Vec<u8>, SdkError> {
        Ok(self.sign_raw_envelope(signer, msg_type, payload_bytes).await?.bytes)
    }

    /// Sign raw payload bytes into an envelope, keeping its `msg_id`.
    ///
    /// Resolves (and caches, via `node_binding`) the target node's network
    /// first — the msg_id/signature are network-bound (audit 2026-08-16 C1),
    /// so this can no longer be a synchronous, network-agnostic call.
    pub(crate) async fn sign_raw_envelope(
        &self,
        signer: &WalletSigner,
        msg_type: u8,
        payload_bytes: &[u8],
    ) -> Result<SignedEnvelope, SdkError> {
        // A MessagePack map. The apps show nothing for fields without names.
        if !matches!(payload_bytes.first(), Some(0x80..=0x8f | 0xde | 0xdf)) {
            return Err(SdkError::InvalidInput("payload must be MessagePack with field names".into()));
        }
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        let msg_type_name = MessageType::wire_name(msg_type).ok_or_else(|| {
            SdkError::InvalidInput(format!("unknown message type {msg_type:#04x}"))
        })?;
        let network = self.node_binding().await?.network.clone();
        let msg_id = signer.compute_msg_id(&network, payload_bytes, timestamp);
        let signature = signer.sign_envelope(
            &network,
            PROTOCOL_VERSION,
            msg_type,
            &msg_id,
            timestamp,
            payload_bytes,
        );

        let envelope = WireEnvelope {
            version: PROTOCOL_VERSION,
            msg_type: msg_type_name,
            msg_id: &msg_id,
            author: signer.address(),
            timestamp,
            lamport_ts: 0, // node assigns the authoritative lamport_ts
            payload: payload_bytes,
            signature: &signature,
            relay_path: &[],
        };

        let bytes = rmp_serde::to_vec(&envelope).map_err(|e| SdkError::MsgPack(e.to_string()))?;
        Ok(SignedEnvelope { msg_id, timestamp, bytes })
    }
}

/// The MessagePack form of an envelope, field for field as the node declares it
/// (`l2-node/src/messages/envelope.rs`): the type as a variant name and the
/// binary fields as raw bytes. The public [`Envelope`] is the node's JSON form.
#[derive(serde::Serialize)]
struct WireEnvelope<'a> {
    version: u8,
    msg_type: &'static str,
    #[serde(serialize_with = "as_bytes")]
    msg_id: &'a [u8],
    author: &'a str,
    timestamp: u64,
    lamport_ts: u64,
    #[serde(serialize_with = "as_bytes")]
    payload: &'a [u8],
    #[serde(serialize_with = "as_bytes")]
    signature: &'a [u8],
    relay_path: &'a [&'a str],
}

/// Serialize as MessagePack `bin`, like sdk-js. Serde's default for a byte
/// slice is an array of numbers, up to twice the size.
fn as_bytes<S: serde::Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_bytes(bytes)
}

/// Percent-encode a caller-supplied path segment, so that it cannot add segments
/// or a query. `.` and `..` are still resolved by the URL parser; the signature
/// then does not match and the node refuses the request.
pub(crate) fn encode_path(s: &str) -> String {
    encode_query(s)
}

/// Percent-encode a query string value. Query strings interpret several
/// characters specially: `+` decodes to
/// space, `&` separates pairs, `=` separates key/value, `#` starts the
/// fragment. Anything outside the unreserved set is percent-encoded.
///
/// RFC 3986 unreserved: `ALPHA / DIGIT / "-" / "." / "_" / "~"`.
pub(crate) fn encode_query(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.as_bytes() {
        let c = *b as char;
        match c {
            'A'..='Z' | 'a'..='z' | '0'..='9' | '-' | '.' | '_' | '~' => out.push(c),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

/// Shape of a node 429 PoW challenge body (audit 2026-06-07 W4):
/// `{ "error": "pow_required", "challenge": {...}, "address": "..." }`.
#[derive(serde::Deserialize)]
struct PowChallengeResponse {
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    challenge: Option<PowChallenge>,
    /// The `resolved_author` the node bound the challenge to.
    #[serde(default)]
    address: Option<String>,
}

/// Shape of the `/api/v1/pow/verify` response: `{ "ok": bool, "error"?: str }`.
#[derive(serde::Deserialize)]
struct PowVerifyResponse {
    ok: bool,
    #[serde(default)]
    error: Option<String>,
}

fn network_required() -> SdkError {
    SdkError::InvalidInput("set ClientConfig::expected_network (\"mainnet\" or \"testnet\")".into())
}

fn is_cid(cid: &str) -> bool {
    !cid.is_empty() && cid.len() <= 128 && cid.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Check a configured node URL and drop a trailing slash, which would otherwise
/// make the path that is sent differ from the one that is signed.
fn normalize_node_url(node_url: &str) -> Result<String, SdkError> {
    let invalid = |why: &str| SdkError::InvalidInput(format!("node URL {why}"));
    let trimmed = node_url.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(invalid("is empty: set it, or use OgmaraClient::connect to find a node"));
    }
    let url = reqwest::Url::parse(trimmed).map_err(|_| invalid("is not a valid address"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(invalid("must start with https:// or http://"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(invalid("must not contain a user name or password"));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(invalid("must not contain '?' or '#'"));
    }
    let host = url.host_str().unwrap_or_default();
    if url.scheme() == "http" && !matches!(host, "localhost" | "127.0.0.1" | "[::1]") {
        warn!(host, "node URL uses unencrypted http");
    }
    // The parsed form has a lowercase scheme, which the WebSocket URL relies on.
    Ok(url.as_str().trim_end_matches('/').to_string())
}

/// Read a response body, stopping at `max` bytes (audit 2026-06-07
/// W3) so an untrusted node can't OOM the client. Counts what actually arrives,
/// because `Content-Length` may be missing.
pub(crate) async fn read_bounded_body(mut resp: reqwest::Response, max: usize) -> Result<Vec<u8>, SdkError> {
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if body.len() + chunk.len() > max {
            return Err(SdkError::Protocol(format!(
                "response body too large (max {max} bytes)"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Read up to [`MAX_SMALL_BODY`] and drop the rest. Never fails, so that the
/// status code is reported even if the body is cut short.
async fn read_small_body(mut resp: reqwest::Response) -> Vec<u8> {
    let mut body = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        let room = MAX_SMALL_BODY - body.len();
        body.extend_from_slice(&chunk[..chunk.len().min(room)]);
        if body.len() == MAX_SMALL_BODY {
            break;
        }
    }
    body
}

/// An error for a non-success answer.
fn api_error(status: u16, body: &[u8]) -> SdkError {
    SdkError::Api { status, message: clean_text(&String::from_utf8_lossy(body)) }
}

/// Pass on a successful answer; turn any other into an error.
async fn check_status(resp: reqwest::Response) -> Result<reqwest::Response, SdkError> {
    let status = resp.status();
    if !status.is_success() {
        return Err(api_error(status.as_u16(), &read_small_body(resp).await));
    }
    Ok(resp)
}

/// Check status and deserialize a (size-bounded) JSON response body.
/// Used for the non-PoW paths (public reads, probes) where no retry applies.
async fn handle_response<T: serde::de::DeserializeOwned + 'static>(
    resp: reqwest::Response,
) -> Result<T, SdkError> {
    read_json(check_status(resp).await?).await
}

async fn read_json<T: serde::de::DeserializeOwned + 'static>(resp: reqwest::Response) -> Result<T, SdkError> {
    let answer = std::any::TypeId::of::<T>();
    let max = if answer == std::any::TypeId::of::<serde_json::Value>() {
        MAX_VALUE_BODY
    } else if answer == std::any::TypeId::of::<Health>() {
        MAX_SMALL_BODY // read from many unknown nodes at once
    } else {
        MAX_RESPONSE_BODY
    };
    Ok(serde_json::from_slice(&read_bounded_body(resp, max).await?)?)
}

/// Extract @klv1... addresses from message content for auto-mention detection.
pub(crate) fn extract_mentions(content: &str) -> Vec<String> {
    let mut mentions = Vec::new();
    for word in content.split_whitespace() {
        if let Some(addr) = word.strip_prefix('@') {
            if looks_like_klv_address(addr) && !mentions.iter().any(|m| m == addr) {
                mentions.push(addr.to_string());
            }
        }
    }
    mentions
}

/// Build the `ChatMessage` payload for `OgmaraClient::press_button` — pure
/// and network-free so the field mapping (and its local validation) can be
/// unit-tested directly, without a mock signer or HTTP server.
fn press_button_payload(
    channel_id: u64,
    origin_msg_id: &[u8; 32],
    origin_author: &str,
    command: &str,
) -> Result<ChatMessage, String> {
    validate_button_command(command)?;
    if !looks_like_klv_address(origin_author) {
        return Err("origin_author does not look like a klv1 address".into());
    }
    Ok(ChatMessage {
        channel_id,
        content: command.to_string(),
        content_rating: ContentRating::default(),
        reply_to: Some(*origin_msg_id),
        // Deliberately NOT `extract_mentions(command)` — a press addresses
        // only the bot that posted the origin message, not whatever
        // addresses might appear inside the command text.
        mentions: vec![origin_author.to_string()],
        attachments: Vec::new(),
        enc_content: None,
        enc_nonce: None,
        key_epoch: None,
        buttons: Vec::new(),
        via_button: true,
    })
}

#[cfg(test)]
mod press_button_tests {
    use super::*;

    const ORIGIN_MSG_ID: [u8; 32] = [7u8; 32];
    const ORIGIN_AUTHOR: &str = "klv1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq";

    #[test]
    fn maps_origin_and_command_onto_the_press_payload() {
        let payload = press_button_payload(42, &ORIGIN_MSG_ID, ORIGIN_AUTHOR, "/c BTC 1h").unwrap();
        assert_eq!(payload.channel_id, 42);
        assert_eq!(payload.content, "/c BTC 1h");
        assert_eq!(payload.mentions, vec![ORIGIN_AUTHOR.to_string()]);
        assert_eq!(payload.reply_to, Some(ORIGIN_MSG_ID));
        assert!(payload.via_button, "a press MUST set via_button: true");
        assert!(payload.buttons.is_empty());
        // The three encryption placeholders stay None — see ChatMessage's
        // doc comment.
        assert!(payload.enc_content.is_none());
        assert!(payload.enc_nonce.is_none());
        assert!(payload.key_epoch.is_none());
    }

    #[test]
    fn does_not_extract_mentions_from_the_command_text() {
        // A press addresses only the origin message's author — an @-address
        // appearing inside the command text must not ALSO become a mention.
        let payload =
            press_button_payload(1, &ORIGIN_MSG_ID, ORIGIN_AUTHOR, "/tip @someoneelse 5").unwrap();
        assert_eq!(payload.mentions, vec![ORIGIN_AUTHOR.to_string()]);
    }

    #[test]
    fn rejects_an_invalid_command_locally() {
        assert!(press_button_payload(1, &ORIGIN_MSG_ID, ORIGIN_AUTHOR, "").is_err());
        let too_long = "/".to_string() + &"y".repeat(MAX_BUTTON_COMMAND);
        assert!(press_button_payload(1, &ORIGIN_MSG_ID, ORIGIN_AUTHOR, &too_long).is_err());
        assert!(
            press_button_payload(1, &ORIGIN_MSG_ID, ORIGIN_AUTHOR, "/x\u{202E}evil").is_err(),
            "a bidi override in the command must be rejected"
        );
    }

    #[test]
    fn rejects_a_malformed_origin_author() {
        assert!(press_button_payload(1, &ORIGIN_MSG_ID, "", "/x").is_err());
        assert!(press_button_payload(1, &ORIGIN_MSG_ID, "not-an-address", "/x").is_err());
    }
}

#[cfg(test)]
mod connect_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A node that answers `/health` with this ID.
    async fn node(id: &'static str) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let _ = stream.read(&mut [0; 4096]).await;
                let body = format!(
                    r#"{{"status":"ok","version":"0","peers":0,"node_id":"{id}","network":"testnet"}}"#
                );
                let head = format!("HTTP/1.1 200 X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", body.len());
                let _ = stream.write_all((head + &body).as_bytes()).await;
            }
        });
        url
    }

    #[tokio::test]
    async fn only_a_node_with_its_registered_id_is_chosen() {
        let config = ClientConfig { expected_network: Some("testnet".into()), ..Default::default() };
        let (good, liar) = (node("good").await, node("good").await);
        let offline = "http://127.0.0.1:1".to_string();
        let mut candidates = vec![(offline, "off".to_string()), (liar, "liar".into())];
        let none = OgmaraClient::first_usable(&config, candidates.clone()).await;
        assert!(none.is_none());

        candidates.push((good.clone(), "good".into()));
        let client = OgmaraClient::first_usable(&config, candidates).await.unwrap();
        assert_eq!((client.node_url(), client.node_id()), (good.as_str(), Some("good")));
    }
}
