//! Shared types for the Ogmara SDK.
//!
//! These types mirror the L2 node API responses and protocol spec
//! definitions, providing a clean Rust interface for consumers.

use serde::{Deserialize, Serialize};

// --- User ---

/// A registered Ogmara user.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub address: String,
    pub public_key: String,
    pub registered_at: u64,
    pub display_name: Option<String>,
    pub avatar_cid: Option<String>,
    pub bio: Option<String>,
}

// --- Channel ---

/// Channel type constants (mirrors `ChannelType` in protocol spec §3.6).
///
/// Stored on the channel record as a numeric value. `Public` and `ReadPublic`
/// are L2-mutable via `ChannelUpdate`; `Private` is set at creation and
/// cannot be flipped post-creation.
pub const CHANNEL_TYPE_PUBLIC: u8 = 0;
pub const CHANNEL_TYPE_READ_PUBLIC: u8 = 1;
pub const CHANNEL_TYPE_PRIVATE: u8 = 2;

/// A channel in the Ogmara network.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Channel {
    pub channel_id: u64,
    pub slug: String,
    pub creator: String,
    /// Runtime channel type (L2-mutable). The L2 node may flip a channel
    /// between `Public` (0) and `ReadPublic` (1) at runtime via
    /// `ChannelUpdate`. The on-chain immutable type is the directory-listing
    /// type only — clients should treat this field as authoritative for
    /// posting policy. `Private` is 2.
    pub channel_type: u8,
    pub created_at: u64,
    pub display_name: Option<String>,
    pub description: Option<String>,
    pub member_count: Option<u64>,
    /// When `Some(true)`, the channel renders in threaded mode. L2-mutable
    /// via `ChannelUpdate`. Older nodes (pre-0.31.0) won't surface this
    /// field — `None` is treated identically to `Some(false)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threads_enabled: Option<bool>,
}

impl Channel {
    /// Whether `address` is permitted to post `ChatMessage` / `ChatEdit` /
    /// `ChatDelete` to this channel under its runtime posting policy.
    ///
    /// Posting rules (protocol spec §3.6):
    /// - `Public` (0): any member with a valid signature can post.
    /// - `ReadPublic` (1, broadcast): only the creator and moderators can
    ///   post; members may still react.
    /// - `Private` (2): same as `Public` for the membership-set; non-members
    ///   are filtered out at the membership layer upstream.
    ///
    /// Pass the moderator-status flag the caller already knows (e.g. from a
    /// prior `get_channel_members` lookup). When in doubt, pass `false` —
    /// the function errs on the safe side and returns `false` for ReadPublic
    /// channels, which prompts the UI to hide the composer.
    pub fn can_post(&self, address: &str, is_moderator: bool) -> bool {
        if self.channel_type != CHANNEL_TYPE_READ_PUBLIC {
            // Public and Private channels: posting is gated elsewhere
            // (membership, bans, mutes). Read-only policy is permissive.
            return true;
        }
        // ReadPublic: creator + moderators only.
        self.creator == address || is_moderator
    }
}

// --- Message Envelope ---

/// Current Ogmara envelope protocol version (spec 3.1).
///
/// Bumped 1 -> 2 for the audit 2026-08-16 C1 fix: signed envelope preimages
/// now fold in the target network_id (see `WalletSigner::sign_envelope`/
/// `compute_msg_id` in `auth.rs`). Mirrors `PROTOCOL_VERSION` in the node
/// (l2-node `messages/envelope.rs`) and sdk-js `types.ts` — must never drift
/// apart; the node hard-rejects any other version.
pub const PROTOCOL_VERSION: u8 = 2;

/// A message envelope as the node's API and WebSocket return it (JSON). Not the
/// signed MessagePack form, see `SignedEnvelope`.
///
/// The fields after `relay_path` are added by the node for display. They are not
/// signed, and which of them are present depends on the endpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Envelope {
    pub version: u8,
    /// One of the [`MessageType`] constants. The node sends the type's name; one
    /// this SDK does not know becomes [`MessageType::UNKNOWN`], so that a newer
    /// message does not make the whole list unreadable.
    #[serde(with = "msg_type_name")]
    pub msg_type: u8,
    #[serde(with = "hex_bytes_32")]
    pub msg_id: [u8; 32],
    pub author: String,
    pub timestamp: u64,
    pub lamport_ts: u64,
    /// Raw MessagePack payload bytes, e.g. a [`ChatMessage`] or [`NewsPost`] for
    /// `rmp_serde::from_slice`. EMPTY when the message is deleted or its latest
    /// edit cannot be read. After an edit this is the edited content, which
    /// `msg_id` and `signature` do not cover.
    #[serde(default, deserialize_with = "null_as_default")]
    pub payload: Vec<u8>,
    /// Ed25519 signature bytes.
    pub signature: Vec<u8>,
    #[serde(default)]
    pub relay_path: Vec<String>,

    /// Channel of a live chat event (WebSocket only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_id: Option<u64>,
    /// Hex ID of the message that a live edit, deletion or reaction applies to
    /// (WebSocket only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_msg_id: Option<String>,
    #[serde(default)]
    pub deleted: bool,
    #[serde(default)]
    pub edited: bool,
    /// Unix milliseconds of the latest edit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_edited_at: Option<u64>,
    /// The author is muted in this channel.
    #[serde(default)]
    pub muted: bool,
    /// Chat reactions, emoji to count.
    #[serde(default)]
    pub reactions: std::collections::HashMap<String, u64>,
    /// News reactions, emoji to count.
    #[serde(default)]
    pub reaction_counts: std::collections::HashMap<String, u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repost_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment_count: Option<u64>,
}

// --- Content Rating ---

/// Voluntary content rating for messages.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ContentRating {
    #[default]
    General = 0x00,
    Teen = 0x01,
    Mature = 0x02,
    Explicit = 0x03,
}

// --- Chat Message ---

/// Chat message payload for sending.
///
/// **Field order is LOAD-BEARING.** `build_envelope` uses `rmp_serde::to_vec`
/// — the POSITIONAL array encoding, not the named-map form — so these fields
/// must match `l2-node/src/messages/types.rs::ChatMessagePayload`'s
/// declaration order EXACTLY: `channel_id, content, content_rating, reply_to,
/// mentions, attachments, enc_content, enc_nonce, key_epoch, buttons,
/// via_button`. `enc_content`/`enc_nonce`/`key_epoch` are unused by this SDK
/// (no encrypted-channel support) but MUST stay present and always `None` —
/// omitting them would shift `buttons`/`via_button` two and three positions
/// to the left on the wire, where the node would try to decode a button row
/// as ciphertext and reject (or worse, silently misparse) the message.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMessage {
    pub channel_id: u64,
    pub content: String,
    #[serde(default)]
    pub content_rating: ContentRating,
    pub reply_to: Option<[u8; 32]>,
    #[serde(default)]
    pub mentions: Vec<String>,
    #[serde(default)]
    pub attachments: Vec<Attachment>,
    /// Always `None` — positional placeholder only, see the struct doc.
    #[serde(default)]
    pub enc_content: Option<Vec<u8>>,
    /// Always `None` — positional placeholder only, see the struct doc.
    #[serde(default)]
    pub enc_nonce: Option<[u8; 24]>,
    /// Always `None` — positional placeholder only, see the struct doc.
    #[serde(default)]
    pub key_epoch: Option<u64>,
    /// <= `MAX_BUTTON_ROWS`. Validate with `validate_buttons` before signing.
    #[serde(default)]
    pub buttons: Vec<ButtonRow>,
    /// Set by `OgmaraClient::press_button` — marks this message as a button
    /// press so compliant clients suppress it from the default chat feed
    /// (protocol §3.3). Client-rendering hint ONLY, never a security
    /// boundary; ordinary sends should leave this `false`.
    #[serde(default)]
    pub via_button: bool,
}

/// Chat edit payload — the button lifecycle mechanism (protocol §3.7), and
/// the only edit capability this SDK exposes today (content + buttons only;
/// title/tags/attachments overrides are chat-inapplicable or not yet wired).
///
/// **Field order is LOAD-BEARING**, same positional-array reasoning as
/// `ChatMessage` above — must match
/// `l2-node/src/messages/types.rs::EditPayload` exactly: `target_id,
/// channel_id, content, edited_at, title, tags, attachments, buttons,
/// enc_content, enc_nonce, key_epoch`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatEdit {
    pub target_id: [u8; 32],
    pub channel_id: Option<u64>,
    pub content: String,
    pub edited_at: u64,
    /// Always `None` from this SDK — news-only field, chat rejects it if set.
    #[serde(default)]
    pub title: Option<String>,
    /// Always `None` from this SDK — news-only field, chat rejects it if set.
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    /// Always `None` — attachment-on-edit is not yet exposed by this SDK.
    #[serde(default)]
    pub attachments: Option<Vec<Attachment>>,
    /// `None` leaves the stored button row UNCHANGED; `Some(vec![])`
    /// explicitly CLEARS it; `Some(vec![...])` REPLACES it wholesale. This is
    /// how a bot disables/replaces buttons after use, or swaps in a sub-menu
    /// in place — there is no protocol-level expiry.
    #[serde(default)]
    pub buttons: Option<Vec<ButtonRow>>,
    /// Always `None` — positional placeholder only, see `ChatMessage`'s doc.
    #[serde(default)]
    pub enc_content: Option<Vec<u8>>,
    /// Always `None` — positional placeholder only.
    #[serde(default)]
    pub enc_nonce: Option<[u8; 24]>,
    /// Always `None` — positional placeholder only.
    #[serde(default)]
    pub key_epoch: Option<u64>,
}

/// Media attachment reference.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Attachment {
    pub cid: String,
    pub mime_type: String,
    pub size_bytes: u64,
    pub filename: Option<String>,
    pub thumbnail_cid: Option<String>,
}

// --- News ---

/// Who can read a news post. The post is not encrypted: nodes leave a
/// `Followers` post out of what they show to others, but store it readable.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum Visibility {
    #[default]
    Public = 0x00,
    Followers = 0x01,
}

/// News post payload. Field order is load-bearing: it is sent as an array and
/// must match the node's `NewsPostPayload`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewsPost {
    pub title: String,
    pub content: String,
    #[serde(default)]
    pub content_rating: ContentRating,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub attachments: Vec<Attachment>,
    #[serde(default)]
    pub visibility: Visibility,
}

// --- DM ---

/// DM conversation summary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DmConversation {
    pub conversation_id: String,
    pub peer: String,
    pub last_message_at: u64,
    pub unread_count: u32,
}

// --- Pagination ---

/// Paginated response wrapper.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Paginated<T> {
    #[serde(flatten)]
    pub items: T,
    pub total: u64,
    pub page: u32,
}

/// Messages response with pagination cursor.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessagesResponse {
    pub messages: Vec<Envelope>,
    pub has_more: bool,
}

/// Channel list response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelsResponse {
    pub channels: Vec<Channel>,
    pub total: u64,
    pub page: u32,
}

/// News list response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewsResponse {
    pub posts: Vec<Envelope>,
    pub total: u64,
    pub page: u32,
}

// --- Social / Followers ---

/// Follower/following list response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FollowerListResponse {
    #[serde(alias = "followers", alias = "following")]
    pub addresses: Vec<String>,
    pub total: u64,
    pub page: u32,
}

/// A news post with its comments.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewsPostResponse {
    pub post: Envelope,
    #[serde(default)]
    pub comments: Vec<Envelope>,
}

/// Personal feed response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedResponse {
    pub posts: Vec<Envelope>,
    pub total: u64,
    pub page: u32,
}

// --- Node info ---

/// Network node info for failover.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeInfo {
    /// Ogmara node ID (the anchorer identity), not a libp2p PeerId.
    pub node_id: String,
    /// libp2p PeerId. Missing for a node known only from a cached announcement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_id: Option<String>,
    pub api_endpoint: Option<String>,
    pub channels: Option<Vec<u64>>,
    pub user_count: Option<u32>,
    pub last_seen: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_status: Option<AnchorStatus>,
}

/// Health check response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Health {
    pub status: String,
    pub version: String,
    pub peers: u32,
    /// This node's Ogmara `node_id` (anchorer identity). Used to bind auth
    /// signatures to a specific node (audit 2026-06-07 host-binding). Older
    /// nodes omit it → `None`.
    #[serde(default)]
    pub node_id: Option<String>,
    /// Klever network name ("testnet" / "mainnet"). The other half of the
    /// auth binding. Older nodes omit it → `None`.
    #[serde(default)]
    pub network: Option<String>,
    /// Feature flags (e.g. [`FEATURE_PQ_KEM_V1`]); older nodes omit them.
    #[serde(default)]
    pub features: Vec<String>,
    /// l2-node 0.156.0+, diagnostic only: the node's compiled
    /// `PQ_KEM_ACTIVATION_MS`, omitted while unset. Never adopt it — compare
    /// with [`crate::pq_activation_matches`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_kem_activation_ms: Option<u64>,
}

/// `/health` feature: hybrid (X-Wing) bindings and wraps (l2-node 0.156.0+).
pub const FEATURE_PQ_KEM_V1: &str = "pq_kem_v1";
/// `/health` feature: key vault v2 (0x3A; l2-node 0.156.0+).
pub const FEATURE_KEY_VAULT_V2: &str = "key_vault_v2";

impl Health {
    /// Whether the node advertises `feature` in `/health` `features`.
    pub fn supports(&self, feature: &str) -> bool {
        self.features.iter().any(|f| f == feature)
    }
}

/// Network stats response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkStats {
    pub node_id: String,
    pub peers: u32,
    pub total_messages: u64,
    pub total_channels: u64,
    pub total_users: u64,
    pub uptime_seconds: u64,
    pub protocol_version: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_status: Option<SelfAnchorStatus>,
}

/// Anchor verification status for a network node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnchorStatus {
    pub verified: bool,
    /// "active", "verified", or "none"
    pub level: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_anchor_age_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub anchoring_since: Option<u64>,
    #[serde(default)]
    pub total_anchors: u64,
}

/// Self anchor status reported by a node in /network/stats.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfAnchorStatus {
    pub is_anchorer: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_anchor_height: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_anchor_age_seconds: Option<u64>,
    pub total_anchors: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub anchoring_since: Option<u64>,
}

/// Network nodes list response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodesResponse {
    pub nodes: Vec<NodeInfo>,
    pub total: u64,
    pub page: u32,
}

// --- Presence gossip (spec 13 §10, sdk-rust 0.6.0+, l2-node 0.48.0+) ---

/// Spec 13 §10.8 attestation taxonomy. Describes how a node makes
/// itself discoverable. Orthogonal to the existing discovery-tier
/// `source` field — here we only care about what the NODE attests,
/// not how the CLIENT learned about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Attestation {
    OnChain,
    Gossip,
    Both,
}

impl Attestation {
    /// `true` for `OnChain` and `Both` — i.e., the node has an SC
    /// registration. Used by `compute_trust_score`.
    pub fn includes_on_chain(self) -> bool {
        matches!(self, Attestation::OnChain | Attestation::Both)
    }
}

/// Spec 03 §4.1 — `GET /api/v1/network/identity`. Lightweight self-
/// description used by the Reachable probe (spec 13 §10.9).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkIdentity {
    pub peer_id: String,
    pub network_id: String,
    pub version: String,
    pub public_url: Option<String>,
    pub presence_broadcasting: bool,
}

/// Spec 13 §10.2 / §10.6 — single presence record as exposed by
/// `GET /api/v1/network/presence`. The L2 node enriches each row
/// with `verified_on_chain` / `anchored` / `last_anchor_at` by
/// cross-referencing the local SC view cache.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresenceRecord {
    pub peer_id: String,
    pub public_url: Option<String>,
    pub version: String,
    pub timestamp: u64,
    pub ttl_secs: u32,
    pub first_heard: u64,
    pub last_heard: u64,
    pub expires_at: u64,
    pub verified_on_chain: bool,
    pub anchored: bool,
    pub last_anchor_at: Option<u64>,
}

/// Response shape of `GET /api/v1/network/presence`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresenceResponse {
    pub self_peer_id: String,
    pub broadcasting: bool,
    pub cache_size: u32,
    pub cache_cap: u32,
    pub records: Vec<PresenceRecord>,
}

/// Spec 5 §1.1 — merged client-side view of a network node.
///
/// Built by [`crate::client::OgmaraClient::get_known_nodes`] by
/// joining the SC-derived `/network/nodes` response with the
/// off-chain `/network/presence` response by libp2p PeerId.
///
/// Apps that want the +10 reachability contribution to `trust_score`
/// pass a probe-cache map into `get_known_nodes`; the next call
/// incorporates the timestamp. Without a probe, scores top out at
/// 90.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnownNode {
    /// libp2p PeerId, or the Ogmara node ID while the PeerId is not known.
    pub peer_id: String,
    pub url: Option<String>,
    pub attestation: Attestation,
    pub anchoring: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_age_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reachable_probe_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub presence_timestamp_ms: Option<u64>,
    pub trust_score: u8,
}

/// Spec 5 §1.1 trust-score derivation. Returns `0..=100`. Pure
/// function so callers can re-score after an external reachability
/// probe lands without re-fetching the whole list.
///
/// Contributions (locked, spec 13 §10.8 / planning doc §4.2):
///  - +50 if `attestation` includes `on-chain`
///  - +30 if `anchoring == true` (active or verified anchor in 7d)
///  - +10 if `attestation == Both` (cross-source consistency)
///  - +10 if `reachable_probe_at_ms` is within the last 24 hours
pub fn compute_trust_score(node: &KnownNode) -> u8 {
    let mut s: u32 = 0;
    if node.attestation.includes_on_chain() {
        s += 50;
    }
    if node.anchoring {
        s += 30;
    }
    if matches!(node.attestation, Attestation::Both) {
        s += 10;
    }
    if let Some(probe_ms) = node.reachable_probe_at_ms {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        if now_ms.saturating_sub(probe_ms) < 86_400_000 {
            s += 10;
        }
    }
    s.min(100) as u8
}

/// Media upload response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadResult {
    pub cid: String,
    pub size: u64,
    /// MIME type the node recorded for the file.
    pub mime_type: Option<String>,
    pub thumbnail_cid: Option<String>,
}

// --- WebSocket ---

/// WebSocket message types received from the server.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum WsEvent {
    /// A chat or news envelope, including edits, deletions and reactions.
    Message { envelope: Envelope },
    Dm { envelope: Envelope },
    /// Somebody joined or left a channel you are in, or was removed from it.
    /// `action` is `join`, `leave`, `kick` or `ban`.
    ChannelMembersChanged {
        channel_id: u64,
        action: String,
        member: String,
        #[serde(default)]
        key_epoch_floor: Option<u64>,
    },
    /// A channel you were in was deleted.
    ChannelDeleted { channel_id: u64 },
    /// Another of your devices changed your synced settings.
    SettingsChanged,
    /// A bot changed its command list.
    BotCommandsChanged { address: String },
    Notification { mention: serde_json::Value },
    Presence { channel_id: String, online: Vec<String> },
    Error { code: u16, message: String },
}

// --- MessageType identifiers (protocol spec 3.2) ---

/// Protocol message type identifiers.
pub struct MessageType;

impl MessageType {
    /// Stands for a type name this SDK does not know. Never sent.
    pub const UNKNOWN: u8 = 0x00;
    // Chat
    pub const CHAT_MESSAGE: u8 = 0x01;
    pub const CHAT_EDIT: u8 = 0x02;
    pub const CHAT_DELETE: u8 = 0x03;
    pub const CHAT_REACTION: u8 = 0x04;
    // Direct Messages
    pub const DIRECT_MESSAGE: u8 = 0x05;
    pub const DIRECT_MESSAGE_EDIT: u8 = 0x06;
    pub const DIRECT_MESSAGE_DELETE: u8 = 0x07;
    pub const DIRECT_MESSAGE_REACTION: u8 = 0x08;
    // Channels
    pub const CHANNEL_CREATE: u8 = 0x10;
    pub const CHANNEL_UPDATE: u8 = 0x11;
    pub const CHANNEL_JOIN: u8 = 0x12;
    pub const CHANNEL_LEAVE: u8 = 0x13;
    // Channel Administration
    pub const CHANNEL_ADD_MODERATOR: u8 = 0x14;
    pub const CHANNEL_REMOVE_MODERATOR: u8 = 0x15;
    pub const CHANNEL_KICK: u8 = 0x16;
    pub const CHANNEL_BAN: u8 = 0x17;
    pub const CHANNEL_UNBAN: u8 = 0x18;
    pub const CHANNEL_PIN_MESSAGE: u8 = 0x19;
    pub const CHANNEL_UNPIN_MESSAGE: u8 = 0x1A;
    pub const CHANNEL_INVITE: u8 = 0x1B;
    pub const CHANNEL_DELETE: u8 = 0x1C;
    // News
    pub const NEWS_POST: u8 = 0x20;
    pub const NEWS_EDIT: u8 = 0x21;
    pub const NEWS_DELETE: u8 = 0x22;
    pub const NEWS_COMMENT: u8 = 0x23;
    pub const NEWS_REACTION: u8 = 0x24;
    pub const NEWS_REPOST: u8 = 0x25;
    // Profile & Identity
    pub const PROFILE_UPDATE: u8 = 0x30;
    pub const DEVICE_DELEGATION: u8 = 0x31;
    pub const DEVICE_REVOCATION: u8 = 0x32;
    pub const SETTINGS_SYNC: u8 = 0x33;
    pub const FOLLOW: u8 = 0x34;
    pub const UNFOLLOW: u8 = 0x35;
    pub const DEVICE_ENC_BINDING: u8 = 0x36;
    pub const DEVICE_ENC_REVOKE: u8 = 0x37;
    pub const KEY_VAULT_SYNC: u8 = 0x38;
    /// Key vault v2 (l2-node 0.156.0+, `key_vault_v2`).
    pub const KEY_VAULT_SYNC_V2: u8 = 0x3A;
    // E2E key distribution
    pub const PRIVATE_CHANNEL_KEY_DISTRIBUTION: u8 = 0x60;
    pub const CHANNEL_KEY_ENVELOPE: u8 = 0x61;
    // Moderation
    pub const REPORT: u8 = 0x40;
    pub const COUNTER_VOTE: u8 = 0x41;
    pub const CHANNEL_MUTE: u8 = 0x42;
    pub const CHANNEL_UNMUTE: u8 = 0x43;
    // Account Management
    pub const DELETION_REQUEST: u8 = 0x50;

    /// The name an envelope carries for `msg_type`: the node's Rust variant
    /// name. The number itself is only used in the signature. Sent on the wire
    /// it would be read as a position in the node's enum and so select a
    /// different message type.
    pub fn wire_name(msg_type: u8) -> Option<&'static str> {
        Some(match msg_type {
            Self::CHAT_MESSAGE => "ChatMessage",
            Self::CHAT_EDIT => "ChatEdit",
            Self::CHAT_DELETE => "ChatDelete",
            Self::CHAT_REACTION => "ChatReaction",
            Self::DIRECT_MESSAGE => "DirectMessage",
            Self::DIRECT_MESSAGE_EDIT => "DirectMessageEdit",
            Self::DIRECT_MESSAGE_DELETE => "DirectMessageDelete",
            Self::DIRECT_MESSAGE_REACTION => "DirectMessageReaction",
            Self::CHANNEL_CREATE => "ChannelCreate",
            Self::CHANNEL_UPDATE => "ChannelUpdate",
            Self::CHANNEL_JOIN => "ChannelJoin",
            Self::CHANNEL_LEAVE => "ChannelLeave",
            Self::CHANNEL_ADD_MODERATOR => "ChannelAddModerator",
            Self::CHANNEL_REMOVE_MODERATOR => "ChannelRemoveModerator",
            Self::CHANNEL_KICK => "ChannelKick",
            Self::CHANNEL_BAN => "ChannelBan",
            Self::CHANNEL_UNBAN => "ChannelUnban",
            Self::CHANNEL_PIN_MESSAGE => "ChannelPinMessage",
            Self::CHANNEL_UNPIN_MESSAGE => "ChannelUnpinMessage",
            Self::CHANNEL_INVITE => "ChannelInvite",
            Self::CHANNEL_DELETE => "ChannelDelete",
            Self::NEWS_POST => "NewsPost",
            Self::NEWS_EDIT => "NewsEdit",
            Self::NEWS_DELETE => "NewsDelete",
            Self::NEWS_COMMENT => "NewsComment",
            Self::NEWS_REACTION => "NewsReaction",
            Self::NEWS_REPOST => "NewsRepost",
            Self::PROFILE_UPDATE => "ProfileUpdate",
            Self::DEVICE_DELEGATION => "DeviceDelegation",
            Self::DEVICE_REVOCATION => "DeviceRevocation",
            Self::SETTINGS_SYNC => "SettingsSync",
            Self::FOLLOW => "Follow",
            Self::UNFOLLOW => "Unfollow",
            Self::DEVICE_ENC_BINDING => "DeviceEncBinding",
            Self::DEVICE_ENC_REVOKE => "DeviceEncRevoke",
            Self::KEY_VAULT_SYNC => "KeyVaultSync",
            Self::KEY_VAULT_SYNC_V2 => "KeyVaultSyncV2",
            Self::PRIVATE_CHANNEL_KEY_DISTRIBUTION => "PrivateChannelKeyDistribution",
            Self::CHANNEL_KEY_ENVELOPE => "ChannelKeyEnvelope",
            Self::REPORT => "Report",
            Self::COUNTER_VOTE => "CounterVote",
            Self::CHANNEL_MUTE => "ChannelMute",
            Self::CHANNEL_UNMUTE => "ChannelUnmute",
            Self::DELETION_REQUEST => "DeletionRequest",
            _ => return None,
        })
    }

    /// The type with this [`Self::wire_name`].
    pub fn from_wire_name(name: &str) -> Option<u8> {
        (0..=u8::MAX).find(|t| Self::wire_name(*t) == Some(name))
    }
}

// --- News Engagement types ---

/// Reaction data for a specific emoji on a news post.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReactionInfo {
    pub count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_reacted: Option<bool>,
}

/// News reactions response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewsReactionsResponse {
    pub reactions: std::collections::HashMap<String, ReactionInfo>,
}

/// Reaction payload for sending.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReactionPayload {
    pub target_id: [u8; 32],
    pub channel_id: Option<u64>,
    pub emoji: String,
    pub remove: bool,
}

/// Channel mute payload for sending. First mute/unmute support in sdk-rust
/// (audit W30) — ban/kick/unban are a separate, larger pre-existing gap not
/// addressed here.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelMutePayload {
    pub channel_id: u64,
    pub target_user: String,
    /// 0 = permanent.
    pub duration_secs: u64,
    pub reason: Option<String>,
}

/// Reverses a `ChannelMutePayload` (l2-node 0.93.0+, audit W30). Minimal
/// shape — just enough to key the delete, no reason/duration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelUnmutePayload {
    pub channel_id: u64,
    pub target_user: String,
}

/// News repost payload for sending.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewsRepostPayload {
    pub original_id: [u8; 32],
    pub original_author: String,
    pub comment: Option<String>,
}

/// Reposts list response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepostsResponse {
    pub reposters: Vec<String>,
    pub total: u64,
}

/// Bookmarks list response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BookmarksResponse {
    pub bookmarks: Vec<Envelope>,
    pub total: u64,
}

// --- Channel Administration types ---

/// Moderator permissions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModeratorPermissions {
    pub can_mute: bool,
    pub can_kick: bool,
    pub can_ban: bool,
    pub can_pin: bool,
    pub can_edit_info: bool,
    pub can_delete_msgs: bool,
}

/// Channel member info.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelMember {
    pub address: String,
    pub role: String,
    pub joined_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permissions: Option<ModeratorPermissions>,
}

/// Channel members response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelMembersResponse {
    pub members: Vec<ChannelMember>,
    pub total: u64,
}

/// A single hit from `GET /api/v1/users/search` (mention autocomplete).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserSearchHit {
    /// Resolved klever wallet address (always `klv1...`).
    pub address: String,
    /// Display name as the user set it (with original casing); `None` if unset.
    pub display_name: Option<String>,
    /// IPFS CID of the user's avatar; `None` if unset.
    pub avatar_cid: Option<String>,
    /// `true` when the user is on-chain registered (`registered_at > 0`).
    pub verified: bool,
}

/// Response shape for `GET /api/v1/users/search`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserSearchResponse {
    pub users: Vec<UserSearchHit>,
}

/// Channel pins response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelPinsResponse {
    pub pinned_messages: Vec<Envelope>,
}

// --- Serde helpers ---

mod hex_bytes_32 {
    use serde::{self, Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        let bytes = hex::decode(&s).map_err(serde::de::Error::custom)?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| serde::de::Error::custom("expected 32 bytes"))?;
        Ok(arr)
    }
}

mod msg_type_name {
    use super::MessageType;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(msg_type: &u8, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(MessageType::wire_name(*msg_type).unwrap_or("Unknown"))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u8, D::Error> {
        let name = String::deserialize(deserializer)?;
        Ok(MessageType::from_wire_name(&name).unwrap_or(MessageType::UNKNOWN))
    }
}

/// The node sends `null` for the payload of a deleted message.
fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::deserialize(deserializer)?.unwrap_or_default())
}

#[cfg(test)]
mod presence_tests {
    use super::*;

    fn node(attestation: Attestation, anchoring: bool) -> KnownNode {
        KnownNode {
            peer_id: "12D3KooWTest".to_string(),
            url: Some("https://node.example.org".to_string()),
            attestation,
            anchoring,
            anchor_age_seconds: None,
            reachable_probe_at_ms: None,
            presence_timestamp_ms: None,
            trust_score: 0,
        }
    }

    /// Spec 5 §1.1 / spec 13 §10.8: locked trust-score formula.
    /// Gossip-only with no probe: 0. Anchoring on-chain: 80. Both
    /// with anchor + recent probe: 100. Locks the contribution
    /// weights so a future regression on the score is caught.
    #[test]
    fn compute_trust_score_table() {
        // Gossip-only, no probe → 0
        assert_eq!(compute_trust_score(&node(Attestation::Gossip, false)), 0);

        // On-chain, no anchoring → 50
        assert_eq!(compute_trust_score(&node(Attestation::OnChain, false)), 50);

        // On-chain + anchoring → 80
        assert_eq!(compute_trust_score(&node(Attestation::OnChain, true)), 80);

        // Both + anchoring → 90 (cross-source +10 bonus)
        assert_eq!(compute_trust_score(&node(Attestation::Both, true)), 90);

        // Both + anchoring + fresh probe → 100 (cap)
        let mut n = node(Attestation::Both, true);
        n.reachable_probe_at_ms = Some(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64,
        );
        assert_eq!(compute_trust_score(&n), 100);

        // Stale probe (older than 24h) does NOT contribute.
        let mut stale = node(Attestation::Both, true);
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        stale.reachable_probe_at_ms = Some(now_ms.saturating_sub(25 * 3600 * 1000));
        assert_eq!(compute_trust_score(&stale), 90);
    }

    /// Cap is enforced at 100 even if a future contribution would push higher.
    #[test]
    fn trust_score_caps_at_100() {
        // Score 100 — saturate; we just want to confirm no overflow.
        let mut n = node(Attestation::Both, true);
        n.reachable_probe_at_ms = Some(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64,
        );
        let score = compute_trust_score(&n);
        assert!(score <= 100, "trust_score must not exceed 100, got {score}");
    }
}

// --- Bot self-declaration (protocol §3.11) ---

/// Max commands a bot may advertise.
pub const MAX_BOT_COMMANDS: usize = 32;
/// Max BYTES of a bot command name.
pub const MAX_BOT_COMMAND_NAME: usize = 32;
/// Max BYTES of a bot command description.
pub const MAX_BOT_COMMAND_DESCRIPTION: usize = 128;
/// Max BYTES of a command's argument hint.
pub const MAX_BOT_ARGS_HINT: usize = 64;
/// Bot handle length bounds, in BYTES (inclusive).
pub const MIN_BOT_HANDLE: usize = 3;
/// Max BYTES of a bot handle.
pub const MAX_BOT_HANDLE: usize = 32;

/// One advertised bot command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BotCommand {
    /// Lowercase on the wire (`^[a-z0-9_]+$`), no leading `/`.
    ///
    /// Consumers match case-INSENSITIVELY: mobile keyboards autocapitalise the
    /// first character of an empty composer, so `/C KLV` is what users type.
    pub name: String,
    /// Human-readable, full Unicode (CJK, Cyrillic, emoji incl. ZWJ sequences,
    /// Persian/Indic). Only control and bidirectional codepoints are rejected —
    /// this is NOT an ASCII allowlist.
    ///
    /// **UNTRUSTED** — self-declared by an arbitrary wallet and gossiped
    /// network-wide. The node blocks invisible and text-reordering codepoints
    /// but does NOT strip HTML or markdown. Render as plain text.
    pub description: String,
    /// e.g. `"<symbol> [days]"`. Same untrusted-text rules as `description`.
    ///
    /// Deliberately NOT `skip_serializing_if`. `build_envelope` uses
    /// `rmp_serde::to_vec` — the POSITIONAL array encoding — where skipping a
    /// field shrinks the emitted array. That happens to decode today only
    /// because this field is last and the node declares it `#[serde(default)]`,
    /// so a shrunk array still fills the tail. Relying on that makes field order
    /// load-bearing in a way nothing enforces: add a field after this one, or
    /// reorder, and values silently land on the wrong fields. Always emitting
    /// the slot costs one byte and removes the invariant entirely.
    #[serde(default)]
    pub args_hint: Option<String>,
}

/// A wallet's self-declared bot identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BotDescriptor {
    /// `false` CLEARS the stored handle and command list.
    pub is_bot: bool,
    /// Display convenience for `/cmd@handle`. ASCII-only, NOT unique, NOT
    /// enforced, NOT identity — the wallet address is identity. **Untrusted.**
    ///
    /// `None` means UNCHANGED; there is no way to clear only the handle (the
    /// node has no clear branch for it). Use `clear_bot_identity()`.
    #[serde(default)]
    pub handle: Option<String>,
    /// `None` leaves the stored list UNCHANGED; `Some(vec![])` clears it. These
    /// are different requests and must not be collapsed.
    #[serde(default)]
    pub commands: Option<Vec<BotCommand>>,
}

/// One bot in a channel, from `GET /api/v1/channels/{id}/bots`.
#[derive(Debug, Clone, Deserialize)]
pub struct ChannelBot {
    pub address: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub avatar_cid: Option<String>,
    /// The wallet is registered ON-CHAIN (`registered_at > 0`).
    ///
    /// **This says nothing about the bot or its commands.** It is not a review,
    /// an endorsement, or any claim that the commands below do what they say —
    /// only that someone paid the on-chain registration fee for this wallet.
    /// Orthogonal to a bot's self-declared status, and the two must never be
    /// merged into one badge: a bot badge is informational, a verified badge is
    /// a paid identity signal.
    #[serde(default)]
    pub verified: bool,
    /// **Untrusted** — render as plain text.
    #[serde(default)]
    pub bot_handle: Option<String>,
    #[serde(default)]
    pub commands: Vec<BotCommand>,
}

/// `GET /api/v1/channels/{channel_id}/bots`
#[derive(Debug, Clone, Deserialize)]
pub struct ChannelBotsResponse {
    #[serde(default)]
    pub bots: Vec<ChannelBot>,
    /// Entries in THIS response — not a channel-wide bot count.
    #[serde(default)]
    pub total: usize,
    /// The node stopped scanning members early; the list may be incomplete.
    #[serde(default)]
    pub scan_capped: bool,
    /// More bots qualified than the node returns in one response.
    #[serde(default)]
    pub result_capped: bool,
}

/// Reject a codepoint that would let descriptor text tamper with how a client
/// renders the command picker.
///
/// Mirrors `l2-node/src/messages/validation.rs::is_forbidden_descriptor_char`.
/// A control- and bidi-codepoint REJECTION, never an ASCII allowlist —
/// `U+200C` ZWNJ and `U+200D` ZWJ are deliberately permitted (ZWJ is required
/// for emoji sequences, ZWNJ for Persian and Indic orthography, and neither can
/// reorder surrounding text).
pub(crate) fn is_forbidden_descriptor_char(c: char) -> bool {
    matches!(c,
        '\u{0}'..='\u{1F}'
        | '\u{7F}'
        | '\u{80}'..='\u{9F}'
        | '\u{61C}'
        | '\u{200B}'
        | '\u{200E}' | '\u{200F}'
        | '\u{2028}' | '\u{2029}'
        | '\u{202A}'..='\u{202E}'
        | '\u{2060}'..='\u{2064}'
        | '\u{2066}'..='\u{2069}'
        | '\u{FEFF}'
        | '\u{FFF9}'..='\u{FFFB}'
        | '\u{E0000}'..='\u{E007F}'
    )
}

/// Validate a descriptor against the node's caps BEFORE signing, so a bot author
/// gets a useful local error instead of an opaque rejection.
///
/// All length caps are **BYTES**, matching the node — a CJK character costs
/// three, so a 128-character CJK description is 384 bytes and is refused.
pub fn validate_bot_descriptor(bot: &BotDescriptor) -> Result<(), String> {
    if let Some(handle) = &bot.handle {
        if handle.len() < MIN_BOT_HANDLE || handle.len() > MAX_BOT_HANDLE {
            return Err(format!(
                "bot handle must be {MIN_BOT_HANDLE}-{MAX_BOT_HANDLE} bytes"
            ));
        }
        if !handle.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err("bot handle must match ^[A-Za-z0-9_]+$ (ASCII only)".into());
        }
    }
    let Some(commands) = &bot.commands else { return Ok(()) };
    if commands.len() > MAX_BOT_COMMANDS {
        return Err(format!("too many bot commands (max {MAX_BOT_COMMANDS})"));
    }
    for cmd in commands {
        if cmd.name.is_empty() || cmd.name.len() > MAX_BOT_COMMAND_NAME {
            return Err(format!(
                "bot command name must be 1-{MAX_BOT_COMMAND_NAME} bytes"
            ));
        }
        if !cmd
            .name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        {
            return Err(format!(
                "bot command name \"{}\" must match ^[a-z0-9_]+$ (lowercase, no leading \"/\")",
                cmd.name
            ));
        }
        if cmd.description.is_empty() || cmd.description.len() > MAX_BOT_COMMAND_DESCRIPTION {
            return Err(format!(
                "bot command description must be 1-{MAX_BOT_COMMAND_DESCRIPTION} bytes \
                 (non-ASCII text costs more than one byte per character)"
            ));
        }
        if cmd.description.chars().any(is_forbidden_descriptor_char) {
            return Err("bot command description contains a control or bidirectional codepoint".into());
        }
        if let Some(hint) = &cmd.args_hint {
            if hint.len() > MAX_BOT_ARGS_HINT {
                return Err(format!("bot command args_hint must be at most {MAX_BOT_ARGS_HINT} bytes"));
            }
            if hint.chars().any(is_forbidden_descriptor_char) {
                return Err("bot command args_hint contains a control or bidirectional codepoint".into());
            }
        }
    }
    Ok(())
}

// --- Message buttons (protocol §3.3, l2-node 0.131+) ---
//
// These five caps are re-declared here from
// `l2-node/src/messages/validation.rs` (`MAX_BUTTON_ROWS`,
// `MAX_BUTTONS_PER_ROW`, `MAX_BUTTONS_TOTAL`, `MAX_BUTTON_LABEL`,
// `MAX_BUTTON_COMMAND`) — mirrored, not shared, same as `MAX_BOT_COMMANDS`
// and friends above. Nothing detects drift between the two copies; if the
// node's caps ever change, update both sides (and sdk-js's `BUTTON_LIMITS`
// in `sdk-js/src/types.ts`) or this SDK will locally reject or accept
// messages the node disagrees with.

/// Max button rows per message.
pub const MAX_BUTTON_ROWS: usize = 10;
/// Max buttons within a single row.
pub const MAX_BUTTONS_PER_ROW: usize = 8;
/// Max buttons across ALL rows combined, independent of row/column
/// distribution — the binding constraint for worst-case payload size, not
/// `MAX_BUTTON_ROWS * MAX_BUTTONS_PER_ROW` (a bot may legitimately ship any
/// layout inside this bound, e.g. 4 columns × 3 rows).
pub const MAX_BUTTONS_TOTAL: usize = 40;
/// Max BYTES of a button's label.
pub const MAX_BUTTON_LABEL: usize = 24;
/// Max BYTES of a button's command string.
pub const MAX_BUTTON_COMMAND: usize = 256;
// Deliberately a compile-time check, not a runtime assert!() on constants
// (which trips clippy::assertions_on_constants) — documents that the row and
// per-row caps genuinely overlap the total cap (10 * 8 = 80 > 40), which is
// why `validate_buttons` needs the separate cross-row total check at all.
const _: () = assert!(MAX_BUTTON_ROWS * MAX_BUTTONS_PER_ROW > MAX_BUTTONS_TOTAL);
/// Max BYTES of plaintext chat content (`l2-node/src/messages/validation.rs::MAX_CHAT_CONTENT`).
pub const MAX_CHAT_CONTENT: usize = 4096;

/// One interactive button attached to a message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageButton {
    /// Human-readable, full Unicode (control/bidi codepoints rejected, not an
    /// ASCII allowlist), capped in BYTES. **Untrusted — render as plain
    /// text**, same as `BotCommand.description`.
    pub label: String,
    /// Sent VERBATIM as the pressed message's `content` — see
    /// `OgmaraClient::press_button`. Convention, not node-enforced: SHOULD
    /// start with `/` to be `parseCommand()`-compatible. **Untrusted** — the
    /// node validates only length and charset, not shell/HTML safety.
    ///
    /// **Independent of `label`, and signed under the PRESSER's wallet on
    /// press with no confirmation.** A button reading "Show chart" can carry
    /// `command: "/ban alice"` — the presser never sees `command` unless the
    /// caller displaying buttons chooses to surface it. Any code rendering
    /// buttons to a human must treat `command` as attacker-controlled
    /// content, never as something validated to match its `label`.
    pub command: String,
}

/// A row of buttons rendered together under a message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ButtonRow {
    /// <= `MAX_BUTTONS_PER_ROW`.
    pub buttons: Vec<MessageButton>,
}

/// Validate a message's button rows against the node's caps BEFORE signing.
///
/// Mirrors `l2-node/src/messages/validation.rs::validate_buttons` — order
/// matters: row count, then per-row count + per-field charset/length within
/// the loop, then the cross-row total (the binding constraint, not
/// `MAX_BUTTON_ROWS * MAX_BUTTONS_PER_ROW`) after it, exactly as the node
/// checks it. All length caps are BYTES — `String::len()` already measures
/// UTF-8 bytes in Rust, unlike a JS `.length` (UTF-16 code units).
pub fn validate_buttons(rows: &[ButtonRow]) -> Result<(), String> {
    if rows.len() > MAX_BUTTON_ROWS {
        return Err(format!("too many button rows (max {MAX_BUTTON_ROWS})"));
    }
    let mut total = 0usize;
    for row in rows {
        if row.buttons.is_empty() {
            return Err("button row must not be empty".into());
        }
        if row.buttons.len() > MAX_BUTTONS_PER_ROW {
            return Err(format!("too many buttons in a row (max {MAX_BUTTONS_PER_ROW})"));
        }
        for button in &row.buttons {
            total += 1;
            if button.label.is_empty() || button.label.len() > MAX_BUTTON_LABEL {
                return Err(format!("button label must be 1-{MAX_BUTTON_LABEL} bytes"));
            }
            if button.label.chars().any(is_forbidden_descriptor_char) {
                return Err("button label contains a control or bidirectional codepoint".into());
            }
            validate_button_command(&button.command)?;
        }
    }
    if total > MAX_BUTTONS_TOTAL {
        return Err(format!("too many buttons (max {MAX_BUTTONS_TOTAL})"));
    }
    Ok(())
}

/// Validate a button's `command` string in isolation — the half of
/// `validate_buttons`' per-button check that `OgmaraClient::press_button`
/// also needs, since a press has no `ButtonRow` to validate, only the
/// caller-supplied command text that becomes the pressed message's `content`.
pub fn validate_button_command(command: &str) -> Result<(), String> {
    if command.is_empty() || command.len() > MAX_BUTTON_COMMAND {
        return Err(format!("button command must be 1-{MAX_BUTTON_COMMAND} bytes"));
    }
    if command.chars().any(is_forbidden_descriptor_char) {
        return Err("button command contains a control or bidirectional codepoint".into());
    }
    Ok(())
}

/// A plausible Klever bech32 wallet address shape: `klv1` + 58 alphanumeric
/// characters (62 total). Mirrors the address check already used by
/// `extract_mentions` below — NOT a full bech32 checksum validation, just
/// enough to reject an empty or obviously-malformed `origin_author` locally
/// before it ends up as a signed `mentions[]` entry.
pub(crate) fn looks_like_klv_address(s: &str) -> bool {
    s.starts_with("klv1") && s.len() == 62 && s[4..].chars().all(|c| c.is_ascii_alphanumeric())
}

#[cfg(test)]
mod bot_descriptor_tests {
    use super::*;

    fn cmd(description: &str) -> Vec<BotCommand> {
        vec![BotCommand {
            name: "c".into(),
            description: description.into(),
            args_hint: None,
        }]
    }

    fn bot(commands: Vec<BotCommand>) -> BotDescriptor {
        BotDescriptor { is_bot: true, handle: Some("CoinTrendz".into()), commands: Some(commands) }
    }

    #[test]
    fn caps_are_measured_in_bytes_not_characters() {
        // The sdk-js 0.57.0 bug, not reproduced here: JS `.length` counts UTF-16
        // units, so 128 CJK characters measured 128 locally and 384 bytes at the
        // node. Rust `String::len()` is already bytes, which is what the node
        // uses — this test pins that it stays that way.
        let cjk_128_chars = "描".repeat(128); // 384 bytes
        assert_eq!(cjk_128_chars.chars().count(), 128);
        assert_eq!(cjk_128_chars.len(), 384);
        assert!(validate_bot_descriptor(&bot(cmd(&cjk_128_chars))).is_err());
        // 42 CJK chars = 126 bytes, under the 128-byte cap.
        assert!(validate_bot_descriptor(&bot(cmd(&"描".repeat(42)))).is_ok());
    }

    #[test]
    fn rejects_control_and_bidi_codepoints() {
        for bad in [
            "a\u{0}b", "a\u{7F}b", "a\u{85}b", "a\u{61C}b", "a\u{200B}b",
            "a\u{202E}b", "a\u{2060}b", "a\u{2066}b", "a\u{FEFF}b",
            "a\u{FFF9}b", "a\u{E0041}b",
        ] {
            assert!(
                validate_bot_descriptor(&bot(cmd(bad))).is_err(),
                "must reject {bad:?}"
            );
        }
    }

    #[test]
    fn permits_zwj_zwnj_and_full_unicode() {
        // ZWJ and ZWNJ sit inside the U+200B..U+200F block a naive range sweeps
        // up. ZWJ is required for emoji sequences, ZWNJ for Persian/Indic.
        // Rejecting them is a silent functional break for exactly the authors
        // the "not an ASCII allowlist" rule protects.
        for ok in [
            "Run \u{1F469}\u{200D}\u{1F4BB}",
            "\u{645}\u{6CC}\u{200C}\u{62E}\u{648}\u{627}\u{647}\u{645}",
            "图表查询",
            "График по символу",
        ] {
            assert!(validate_bot_descriptor(&bot(cmd(ok))).is_ok(), "must accept {ok:?}");
        }
    }

    #[test]
    fn command_names_are_lowercase_only_on_the_wire() {
        let mut d = bot(cmd("Chart"));
        d.commands = Some(vec![BotCommand {
            name: "Dom".into(),
            description: "d".into(),
            args_hint: None,
        }]);
        assert!(validate_bot_descriptor(&d).is_err());
    }

    #[test]
    fn command_count_and_handle_bounds() {
        assert!(validate_bot_descriptor(&bot(vec![
            BotCommand { name: "c".into(), description: "d".into(), args_hint: None };
            MAX_BOT_COMMANDS
        ]))
        .is_ok());
        assert!(validate_bot_descriptor(&bot(vec![
            BotCommand { name: "c".into(), description: "d".into(), args_hint: None };
            MAX_BOT_COMMANDS + 1
        ]))
        .is_err());

        let mut d = bot(cmd("d"));
        d.handle = Some("ab".into());
        assert!(validate_bot_descriptor(&d).is_err(), "below MIN_BOT_HANDLE");
        d.handle = Some("Соin".into()); // Cyrillic С — ASCII-only by design
        assert!(validate_bot_descriptor(&d).is_err());
        d.handle = Some("abc".into());
        assert!(validate_bot_descriptor(&d).is_ok());
    }

    #[test]
    fn commands_none_and_empty_are_different_requests() {
        let mut d = bot(vec![]);
        d.commands = None;
        assert!(validate_bot_descriptor(&d).is_ok(), "None = leave list alone");
        d.commands = Some(vec![]);
        assert!(validate_bot_descriptor(&d).is_ok(), "empty = clear the list");
    }

    #[test]
    fn none_and_empty_stay_distinguishable_on_the_wire() {
        // The validator accepting both proves nothing — what matters is that the
        // ENCODING keeps them apart, because `None` means "leave the stored list
        // alone" and `Some(vec![])` means "clear it". Collapsing them would make
        // clearing a command list impossible, or make every republish wipe one.
        //
        // `build_envelope` uses `rmp_serde::to_vec`, the POSITIONAL array form,
        // so this also pins that no field silently changes the array's shape.
        let round = |d: &BotDescriptor| -> BotDescriptor {
            let bytes = rmp_serde::to_vec(d).unwrap();
            rmp_serde::from_slice(&bytes).unwrap()
        };

        let mut d = BotDescriptor { is_bot: true, handle: Some("abc".into()), commands: None };
        assert_eq!(round(&d).commands, None, "None must survive as None");

        d.commands = Some(vec![]);
        assert_eq!(round(&d).commands, Some(vec![]), "empty must survive as empty");

        d.commands = Some(cmd("Chart"));
        assert_eq!(round(&d).commands, Some(cmd("Chart")));

        // args_hint must round-trip in BOTH states without shifting positions.
        d.commands = Some(vec![BotCommand {
            name: "c".into(),
            description: "Chart".into(),
            args_hint: None,
        }]);
        assert_eq!(round(&d), d, "args_hint: None must not shrink the array");

        d.commands = Some(vec![BotCommand {
            name: "c".into(),
            description: "Chart".into(),
            args_hint: Some("<symbol>".into()),
        }]);
        assert_eq!(round(&d), d, "args_hint: Some must round-trip");
    }

    #[test]
    fn a_command_always_encodes_three_positional_slots() {
        // Guards the invariant directly: under array encoding a skipped field
        // shrinks the array, which only decodes while the skipped field is last.
        // Pinning the length means adding a field after `args_hint` fails here
        // rather than silently corrupting the wire format.
        let c = BotCommand { name: "c".into(), description: "d".into(), args_hint: None };
        let bytes = rmp_serde::to_vec(&c).unwrap();
        // msgpack fixarray header for 3 elements is 0x93.
        assert_eq!(bytes[0], 0x93, "BotCommand must encode as a 3-element array");
    }
}

// --- Message buttons (protocol §3.3, l2-node 0.131+) ---

#[cfg(test)]
mod message_button_tests {
    use super::*;

    fn button(label: &str, command: &str) -> MessageButton {
        MessageButton { label: label.into(), command: command.into() }
    }

    fn row(buttons: Vec<MessageButton>) -> ButtonRow {
        ButtonRow { buttons }
    }

    fn plaintext_chat() -> ChatMessage {
        ChatMessage {
            channel_id: 1,
            content: "price card".into(),
            content_rating: ContentRating::default(),
            reply_to: None,
            mentions: vec!["klv1bot".into()],
            attachments: vec![],
            enc_content: None,
            enc_nonce: None,
            key_epoch: None,
            buttons: vec![],
            via_button: false,
        }
    }

    fn chat_edit(target: [u8; 32]) -> ChatEdit {
        ChatEdit {
            target_id: target,
            channel_id: Some(1),
            content: "price card".into(),
            edited_at: 1,
            title: None,
            tags: None,
            attachments: None,
            buttons: None,
            enc_content: None,
            enc_nonce: None,
            key_epoch: None,
        }
    }

    #[test]
    fn accepts_a_well_formed_button_row() {
        assert!(validate_buttons(&[row(vec![button("15m", "/c BTC 15m"), button("1h", "/c BTC 1h")])])
            .is_ok());
    }

    #[test]
    fn accepts_no_buttons() {
        assert!(validate_buttons(&[]).is_ok());
    }

    #[test]
    fn rejects_empty_row() {
        assert!(validate_buttons(&[row(vec![])]).is_err());
    }

    #[test]
    fn rejects_too_many_rows() {
        let rows = vec![row(vec![button("x", "/x")]); MAX_BUTTON_ROWS + 1];
        assert!(validate_buttons(&rows).is_err());
    }

    #[test]
    fn accepts_exactly_max_rows() {
        let rows = vec![row(vec![button("x", "/x")]); MAX_BUTTON_ROWS];
        assert!(validate_buttons(&rows).is_ok());
    }

    #[test]
    fn rejects_too_many_buttons_in_a_row() {
        let buttons = vec![button("x", "/x"); MAX_BUTTONS_PER_ROW + 1];
        assert!(validate_buttons(&[row(buttons)]).is_err());
    }

    #[test]
    fn accepts_exactly_max_buttons_per_row() {
        let buttons = vec![button("x", "/x"); MAX_BUTTONS_PER_ROW];
        assert!(validate_buttons(&[row(buttons)]).is_ok());
    }

    #[test]
    fn rejects_more_than_max_total_even_within_row_and_per_row_caps() {
        // MAX_BUTTON_ROWS * MAX_BUTTONS_PER_ROW (10 * 8 = 80) exceeds
        // MAX_BUTTONS_TOTAL (40) — enforced at compile time by the `const _`
        // assertion above the constants — so a message at the max of BOTH
        // individual caps must still be rejected on the combined total.
        let buttons = vec![button("x", "/x"); MAX_BUTTONS_PER_ROW];
        let rows = vec![row(buttons); MAX_BUTTON_ROWS];
        assert!(validate_buttons(&rows).is_err());
    }

    #[test]
    fn accepts_the_true_worst_case_at_every_cap_simultaneously() {
        let per_row = MAX_BUTTONS_PER_ROW;
        let rows_count = MAX_BUTTON_ROWS.min(MAX_BUTTONS_TOTAL / per_row);
        assert_eq!(rows_count * per_row, MAX_BUTTONS_TOTAL);
        let big_label = "x".repeat(MAX_BUTTON_LABEL);
        let big_command = format!("/{}", "y".repeat(MAX_BUTTON_COMMAND - 1));
        let buttons = vec![button(&big_label, &big_command); per_row];
        let rows = vec![row(buttons); rows_count];
        assert!(validate_buttons(&rows).is_ok());
    }

    #[test]
    fn rejects_oversize_label_measured_in_bytes_not_chars() {
        // '描' is 3 UTF-8 bytes — 8 repeats = 24 bytes, exactly at the cap.
        let cjk = "描".repeat(MAX_BUTTON_LABEL / 3);
        assert!(validate_buttons(&[row(vec![button(&cjk, "/x")])]).is_ok());
        let cjk_too_long = "描".repeat(MAX_BUTTON_LABEL / 3 + 1);
        assert!(validate_buttons(&[row(vec![button(&cjk_too_long, "/x")])]).is_err());
    }

    #[test]
    fn rejects_empty_label_or_command() {
        assert!(validate_buttons(&[row(vec![button("", "/x")])]).is_err());
        assert!(validate_buttons(&[row(vec![button("x", "")])]).is_err());
    }

    #[test]
    fn rejects_oversize_command() {
        let too_long = format!("/{}", "y".repeat(MAX_BUTTON_COMMAND));
        assert!(validate_buttons(&[row(vec![button("x", &too_long)])]).is_err());
    }

    #[test]
    fn rejects_control_and_bidi_codepoints() {
        assert!(validate_buttons(&[row(vec![button("15m\u{202E}", "/c BTC 15m")])]).is_err());
        assert!(validate_buttons(&[row(vec![button("15m", "/c\u{200B}BTC")])]).is_err());
    }

    #[test]
    fn accepts_full_unicode_label_and_command() {
        assert!(validate_buttons(&[row(vec![button("查看图表", "/图表 BTC")])]).is_ok());
    }

    #[test]
    fn accepts_zwj_emoji_and_persian_zwnj() {
        assert!(validate_buttons(&[row(vec![button("\u{1f44d}", "/like")])]).is_ok());
        assert!(validate_buttons(&[row(vec![button(
            "\u{0645}\u{06cc}\u{200c}\u{062e}\u{0648}\u{0627}\u{0647}\u{0645}",
            "/x"
        )])])
        .is_ok());
    }

    // --- Wire-format positional-encoding invariants ---
    // `build_envelope` uses `rmp_serde::to_vec` (array form), so field COUNT
    // and ORDER on ChatMessage/ChatEdit are load-bearing wire contracts, not
    // implementation details. These pin both against silent regression.

    #[test]
    fn chat_message_always_encodes_eleven_positional_slots() {
        let bytes = rmp_serde::to_vec(&plaintext_chat()).unwrap();
        // msgpack fixarray header for 11 elements is 0x9b (0x90 + 11).
        assert_eq!(bytes[0], 0x9b, "ChatMessage must encode as an 11-element array");
    }

    #[test]
    fn chat_edit_always_encodes_eleven_positional_slots() {
        let bytes = rmp_serde::to_vec(&chat_edit([1u8; 32])).unwrap();
        assert_eq!(bytes[0], 0x9b, "ChatEdit must encode as an 11-element array");
    }

    // The two element-COUNT tests above catch a field being added or
    // removed, but are blind to a REORDER — round-trip tests are too, since
    // Rust deserializes its own serialization correctly regardless of field
    // order. A `ChatMessage`/`ChatEdit` reorder (e.g. swapping `buttons` and
    // `attachments`, both `Vec`-shaped) would pass every other test in this
    // module while silently corrupting the wire format against l2-node.
    //
    // Fix: serialize the SAME values as an explicit tuple in l2-node's
    // documented field order (each position commented with the
    // `ChatMessagePayload`/`EditPayload` field it stands for) and assert
    // byte-IDENTICAL output against the struct. A tuple serializes to the
    // identical msgpack positional-array shape a struct does, so this fails
    // the instant the struct's field order diverges from the tuple's —
    // whether or not the count or types still happen to line up.

    #[test]
    #[allow(clippy::type_complexity)] // deliberately spelled out, field-by-field, with an
    // inline comment naming each ChatMessagePayload field — a type alias would hide exactly
    // the thing this test exists to make legible to a reviewer diffing it against l2-node.
    fn chat_message_field_order_matches_l2_node_exactly() {
        let m = ChatMessage {
            channel_id: 99,
            content: "hi".into(),
            content_rating: ContentRating::Teen, // non-default, so a swap with any other field is visible
            reply_to: Some([2u8; 32]),
            mentions: vec!["klv1a".into()],
            attachments: vec![],
            enc_content: None,
            enc_nonce: None,
            key_epoch: None,
            buttons: vec![row(vec![button("L", "/c")])],
            via_button: true,
        };
        let expected: (
            u64,                    // channel_id
            String,                 // content
            ContentRating,          // content_rating
            Option<[u8; 32]>,       // reply_to
            Vec<String>,            // mentions
            Vec<Attachment>,        // attachments
            Option<Vec<u8>>,        // enc_content
            Option<[u8; 24]>,       // enc_nonce
            Option<u64>,            // key_epoch
            Vec<ButtonRow>,         // buttons
            bool,                   // via_button
        ) = (
            99,
            "hi".into(),
            ContentRating::Teen,
            Some([2u8; 32]),
            vec!["klv1a".into()],
            vec![],
            None,
            None,
            None,
            vec![row(vec![button("L", "/c")])],
            true,
        );
        assert_eq!(rmp_serde::to_vec(&m).unwrap(), rmp_serde::to_vec(&expected).unwrap());
    }

    #[test]
    #[allow(clippy::type_complexity)] // see chat_message_field_order_matches_l2_node_exactly
    fn chat_edit_field_order_matches_l2_node_exactly() {
        let e = ChatEdit {
            target_id: [3u8; 32],
            channel_id: Some(7),
            content: "edited".into(),
            edited_at: 12345,
            title: None,
            tags: None,
            attachments: None,
            buttons: Some(vec![row(vec![button("L", "/c")])]),
            enc_content: None,
            enc_nonce: None,
            key_epoch: None,
        };
        let expected: (
            [u8; 32],                    // target_id
            Option<u64>,                 // channel_id
            String,                      // content
            u64,                         // edited_at
            Option<String>,              // title
            Option<Vec<String>>,         // tags
            Option<Vec<Attachment>>,     // attachments
            Option<Vec<ButtonRow>>,      // buttons
            Option<Vec<u8>>,             // enc_content
            Option<[u8; 24]>,            // enc_nonce
            Option<u64>,                 // key_epoch
        ) = (
            [3u8; 32],
            Some(7),
            "edited".into(),
            12345,
            None,
            None,
            None,
            Some(vec![row(vec![button("L", "/c")])]),
            None,
            None,
            None,
        );
        assert_eq!(rmp_serde::to_vec(&e).unwrap(), rmp_serde::to_vec(&expected).unwrap());
    }

    #[test]
    fn buttons_and_via_button_round_trip_through_the_wire() {
        let mut m = plaintext_chat();
        m.via_button = true;
        m.buttons = vec![row(vec![button("1h", "/c BTC 1h")])];
        let bytes = rmp_serde::to_vec(&m).unwrap();
        let decoded: ChatMessage = rmp_serde::from_slice(&bytes).unwrap();
        assert!(decoded.via_button);
        assert_eq!(decoded.buttons[0].buttons[0].command, "/c BTC 1h");
    }

    #[test]
    fn chat_edit_buttons_none_vs_empty_stay_distinguishable_on_the_wire() {
        // None = unchanged, Some([]) = explicit clear — collapsing these would
        // make clearing a button row impossible or make every edit wipe it.
        let round = |e: &ChatEdit| -> ChatEdit {
            let bytes = rmp_serde::to_vec(e).unwrap();
            rmp_serde::from_slice(&bytes).unwrap()
        };

        let mut e = chat_edit([2u8; 32]);
        assert_eq!(round(&e).buttons, None, "None must survive as None");

        e.buttons = Some(vec![]);
        assert_eq!(round(&e).buttons, Some(vec![]), "empty must survive as empty");

        e.buttons = Some(vec![row(vec![button("4h", "/c BTC 4h")])]);
        assert_eq!(round(&e).buttons, Some(vec![row(vec![button("4h", "/c BTC 4h")])]));
    }
}
