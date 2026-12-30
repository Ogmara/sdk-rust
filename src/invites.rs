//! Invitations. A private channel can only be joined with one: signed by its
//! creator or a moderator, and valid for one wallet.
//!
//! ```rust,no_run
//! # use ogmara_sdk::*;
//! # async fn example(alice: OgmaraClient, bob: OgmaraClient) -> Result<(), SdkError> {
//! // Alice makes a channel and invites Bob. She can also send him the link.
//! let channel = alice.create_private_channel("our-team", Some("Our team"), None).await?;
//! let invite = alice.invite_user(channel, "klv1...", None).await?;
//! let link = invite.link();
//!
//! // Bob finds the invitation among his notifications, or opens the link.
//! for invite in bob.get_invites().await? {
//!     bob.join_with_invite(&invite).await?;
//! }
//! bob.join_with_invite(&Invite::from_link(&link)?).await?;
//! # Ok(())
//! # }
//! ```
//!
//! Then both use [`crate::EncryptedChannels`]. Bob gets the key as soon as a member
//! who has it is online.

use std::time::Duration;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use reqwest::{Method, Url};
use serde::{Deserialize, Serialize};

use crate::auth::address_to_public_key;
use crate::client::{encode_query, OgmaraClient};
use crate::error::SdkError;
use crate::member_proof::{
    InvitePayload, DEFAULT_INVITE_TTL_MS, MAX_GRANT_BYTES, MAX_INVITE_BYTES, MAX_INVITE_TTL_MS,
};
use crate::posts::now_ms;
use crate::proof::{base64_bytes, peek_envelope};
use crate::types::{optional_slice_as_bytes, MessageType};

/// The apps open links that start like this.
const LINK_BASE: &str = "https://ogmara.org/app";
const MAX_LINK_LENGTH: usize = 8192;
const MAX_NODE_URL_LENGTH: usize = 512;
/// An invitation that is about to expire would be too late at the node.
const EXPIRY_MARGIN_MS: u64 = 5 * 60 * 1000;
/// Clocks differ, but nodes accept only 5 minutes.
const MAX_AHEAD_MS: u64 = 4 * 60 * 1000;
const MIN_VALIDITY: Duration = Duration::from_secs(10 * 60);
/// Most notifications a node returns.
const MAX_NOTIFICATIONS: u32 = 200;

/// An invitation to a channel, for one wallet.
///
/// **What it says is not checked.** Whether [`Self::inviter`] really signed it and
/// may invite is up to the node, when you join.
#[derive(Clone, PartialEq, Eq)]
pub struct Invite {
    /// As signed. Nodes check exactly these.
    bytes: Vec<u8>,
    channel_id: u64,
    wallet: String,
    inviter: String,
    created_at: u64,
    expires_at: u64,
    node: Option<String>,
}

impl std::fmt::Debug for Invite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Invite({} to channel {} by {})", self.wallet, self.channel_id, self.inviter)
    }
}

/// Only what other nodes can reach: they are told to fetch the channel there.
fn public_node(url: &str) -> Option<String> {
    let url = Url::parse(url).ok()?;
    let plain = url.username().is_empty() && url.password().is_none() && url.query().is_none() && url.fragment().is_none();
    let text = url.as_str().trim_end_matches('/');
    // Without a dot, or with numbers only, it is inside of a network.
    let host = url.domain()?;
    let inside = ["localhost", "local", "internal", "lan", "home", "arpa"];
    let public = host.contains('.') && !host.ends_with('.') && !inside.iter().any(|end| host.rsplit('.').next() == Some(end));
    let usable = plain && url.scheme() == "https" && public && text.len() <= MAX_NODE_URL_LENGTH;
    usable.then(|| text.to_string())
}

impl Invite {
    /// From what [`Self::as_bytes`] returned.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SdkError> {
        Self::read(bytes).ok_or_else(|| SdkError::InvalidInput("not a valid invitation".into()))
    }

    fn read(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_INVITE_BYTES {
            return None;
        }
        let envelope = peek_envelope(bytes).filter(|e| e.msg_type == "ChannelInvite")?;
        let payload: InvitePayload = rmp_serde::from_slice(&envelope.payload.0).ok()?;
        address_to_public_key(&payload.target_user, false).ok()?;
        address_to_public_key(&envelope.author, true).ok()?;
        Some(Self {
            bytes: bytes.to_vec(),
            channel_id: Some(payload.channel_id).filter(|id| *id != 0)?,
            expires_at: payload.valid_until(envelope.timestamp)?,
            node: payload.anchor_node.as_deref().and_then(public_node),
            wallet: payload.target_user,
            inviter: envelope.author,
            created_at: envelope.timestamp,
        })
    }

    /// From an invitation link of an app or of [`Self::link`].
    pub fn from_link(link: &str) -> Result<Self, SdkError> {
        Self::read_link(link.trim()).ok_or_else(|| SdkError::InvalidInput("not a valid invitation link".into()))
    }

    fn read_link(link: &str) -> Option<Self> {
        if link.len() > MAX_LINK_LENGTH {
            return None;
        }
        // `...#/join/{channel}?node={url}&inv={invite}`
        let route = Url::parse(link).ok()?.fragment()?.to_string();
        let route = Url::parse("https://localhost").ok()?.join(&route).ok()?;
        let channel_id: u64 = route.path().strip_prefix("/join/")?.parse().ok()?;
        let value = |name: &str| route.query_pairs().find(|(n, _)| n == name).map(|(_, v)| v.into_owned());
        let mut invite = Self::read(&URL_SAFE_NO_PAD.decode(value("inv")?).ok()?)?;
        if let Some(node) = value("node").as_deref().and_then(public_node) {
            invite.node = Some(node);
        }
        (invite.channel_id == channel_id).then_some(invite)
    }

    /// A link that opens the invitation in the apps. Worthless for other wallets.
    pub fn link(&self) -> String {
        let node = self.node.as_ref().map(|n| format!("node={}&", encode_query(n))).unwrap_or_default();
        format!("{LINK_BASE}/#/join/{}?{node}inv={}", self.channel_id, URL_SAFE_NO_PAD.encode(&self.bytes))
    }

    /// The signed envelope.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn channel_id(&self) -> u64 {
        self.channel_id
    }

    /// Who is invited.
    pub fn wallet(&self) -> &str {
        &self.wallet
    }

    /// The address that signed: for a linked device its own (`ogd1`).
    pub fn inviter(&self) -> &str {
        &self.inviter
    }

    /// Unix milliseconds.
    pub fn created_at(&self) -> u64 {
        self.created_at
    }

    /// Unix milliseconds.
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// The node the channel is on, if known. Chosen by the inviter.
    pub fn node(&self) -> Option<&str> {
        self.node.as_deref()
    }

    /// Whether there is still time to join. Ends 5 minutes before
    /// [`Self::expires_at`].
    pub fn is_current(&self) -> bool {
        let now = now_ms();
        self.created_at <= now + MAX_AHEAD_MS && now + EXPIRY_MARGIN_MS < self.expires_at
    }
}

#[derive(Serialize)]
struct Payload<'a> {
    channel_id: u64,
    target_user: &'a str,
    anchor_node: Option<&'a str>,
    expires_at: u64,
    #[serde(serialize_with = "optional_slice_as_bytes", skip_serializing_if = "Option::is_none")]
    inviter_grant: Option<&'a [u8]>,
}

#[derive(Serialize)]
struct JoinPayload<'a> {
    channel_id: u64,
    #[serde(serialize_with = "optional_slice_as_bytes")]
    invite: Option<&'a [u8]>,
}

#[derive(Serialize)]
struct HostRequest<'a> {
    host_url: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    invite: Option<String>,
}

#[derive(Deserialize)]
struct GrantResponse {
    #[serde(default)]
    grant_envelope: Option<String>,
}

#[derive(Deserialize)]
struct CreatorResponse {
    channel: CreatorOnly,
}

#[derive(Deserialize)]
struct CreatorOnly {
    #[serde(default)]
    creator: String,
}

impl OgmaraClient {
    /// POST /api/v1/channels/{id}/invite/{wallet} — for the creator and moderators.
    /// The invited wallet gets a notification; you can also send it
    /// [`Invite::link`].
    ///
    /// `valid_for`: 10 minutes to 14 days, `None` = 7 days. Calling this again
    /// after an error does no harm.
    pub async fn invite_user(
        &self,
        channel_id: u64,
        wallet: &str,
        valid_for: Option<Duration>,
    ) -> Result<Invite, SdkError> {
        let valid_for = valid_for.unwrap_or(Duration::from_millis(DEFAULT_INVITE_TTL_MS));
        if !(MIN_VALIDITY..=Duration::from_millis(MAX_INVITE_TTL_MS)).contains(&valid_for) {
            return Err(SdkError::InvalidInput("an invitation is valid for 10 minutes to 14 days".into()));
        }
        address_to_public_key(wallet, false)?;
        let signer = self.signer()?;
        let CreatorResponse { channel } = self.get_authenticated(&format!("/api/v1/channels/{channel_id}")).await?;
        // Nodes that do not know the moderator yet can check it with this.
        let grant = if channel.creator == signer.wallet_address() { None } else { self.moderator_grant(channel_id).await? };
        let node = public_node(self.node_url());
        let payload = Payload {
            channel_id,
            target_user: wallet,
            anchor_node: node.as_deref(),
            expires_at: now_ms() + valid_for.as_millis() as u64,
            inviter_grant: grant.as_deref(),
        };
        let bytes = self.build_envelope(signer, MessageType::CHANNEL_INVITE, &payload).await?;
        let invite = Invite::read(&bytes).ok_or_else(|| SdkError::Protocol("the invitation is too large".into()))?;
        let path = format!("/api/v1/channels/{channel_id}/invite/{wallet}");
        let _: serde_json::Value = self
            .send_authenticated(Method::POST, &path, |request| {
                request.header("content-type", "application/octet-stream").body(bytes.clone())
            })
            .await?;
        Ok(invite)
    }

    /// The signed message that made this wallet a moderator.
    async fn moderator_grant(&self, channel_id: u64) -> Result<Option<Vec<u8>>, SdkError> {
        let wallet = self.signer()?.wallet_address();
        let path = format!("/api/v1/channels/{channel_id}/moderators/{wallet}/grant");
        match self.get_authenticated::<GrantResponse>(&path).await {
            Ok(GrantResponse { grant_envelope: Some(grant) }) => match base64_bytes(&grant, MAX_GRANT_BYTES) {
                Some(grant) if !grant.is_empty() => Ok(Some(grant)),
                _ => Err(SdkError::Protocol("the node's proof that this wallet is a moderator is wrong".into())),
            },
            Ok(_) | Err(SdkError::Api { status: 404, .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Invitations for this wallet that can still be used, newest first. Several for
    /// the same channel are possible, also for one that was joined already.
    pub async fn get_invites(&self) -> Result<Vec<Invite>, SdkError> {
        let wallet = self.signer()?.wallet_address();
        let since = now_ms().saturating_sub(MAX_INVITE_TTL_MS);
        let notifications = self.get_notifications(MAX_NOTIFICATIONS, Some(since), Some("channel_invite")).await?;
        let bytes = notifications.iter().filter_map(|n| base64_bytes(n.invite_envelope.as_ref()?, MAX_INVITE_BYTES));
        let mut invites: Vec<_> =
            bytes.filter_map(|b| Invite::read(&b)).filter(|i| i.wallet == wallet && i.is_current()).collect();
        invites.sort_by_key(|i| std::cmp::Reverse(i.created_at));
        Ok(invites)
    }

    /// Join a channel with an invitation for this wallet. If the channel is on
    /// another node, this one gets it from there first.
    ///
    /// Error 403: the invitation does not count, for example because this wallet was
    /// removed after it. 429 and 503: try again later. Calling this again is always
    /// possible.
    pub async fn join_with_invite(&self, invite: &Invite) -> Result<serde_json::Value, SdkError> {
        if invite.wallet != self.signer()?.wallet_address() {
            return Err(SdkError::InvalidInput("the invitation is for another wallet".into()));
        }
        if !invite.is_current() {
            return Err(SdkError::InvalidInput("the invitation has expired, or the clock is wrong".into()));
        }
        let id = invite.channel_id;
        let known = match self.get_channel(id).await {
            Ok(_) => true,
            Err(SdkError::Api { status: 404, .. }) => false,
            Err(e) => return Err(e),
        };
        match &invite.node {
            Some(node) if !known && node != self.node_url() => self.fetch_private_channel(id, node, Some(invite)).await?,
            _ => {}
        }
        // Also after fetching: this tells the other nodes and members.
        let payload = JoinPayload { channel_id: id, invite: Some(&invite.bytes) };
        self.submit_message(MessageType::CHANNEL_JOIN, &payload).await
    }

    /// POST /api/v1/channels/{id}/federate — make this node get a private channel
    /// from `node`, an `https://` address, where it is already.
    ///
    /// [`Self::join_with_invite`] does this itself. Its creator needs it, without an
    /// `invite`, to use the channel on another node.
    pub async fn fetch_private_channel(
        &self,
        channel_id: u64,
        node: &str,
        invite: Option<&Invite>,
    ) -> Result<(), SdkError> {
        let request = HostRequest { host_url: node, invite: invite.map(|i| STANDARD.encode(&i.bytes)) };
        let path = format!("/api/v1/channels/{channel_id}/federate");
        let _: serde_json::Value = self.send_authenticated(Method::POST, &path, |r| r.json(&request)).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_public_nodes_are_named() {
        assert_eq!(public_node("https://node.example.org/").as_deref(), Some("https://node.example.org"));
        for url in ["http://node.example.org", "https://localhost./", "https://router.local", "https://db.internal:9000", "https://localhost", "https://192.168.2.1", "https://[::1]:8080",
            "https://user@node.example.org", "https://node.example.org/?a", "node.example.org", ""]
        {
            assert_eq!(public_node(url), None, "{url}");
        }
    }

    #[test]
    fn rejects_garbage() {
        for link in ["", "https://ogmara.org/app/#/join/5", "https://ogmara.org/app/#/join/5?inv=%%", "x",
            "https://ogmara.org/app/#/join/5?inv=kwE"]
        {
            assert!(Invite::from_link(link).is_err(), "{link}");
        }
        assert!(Invite::from_bytes(b"").is_err());
        assert!(Invite::from_bytes(&[0x90; 3000]).is_err());
    }
}
