//! SDK error types.

use thiserror::Error;

/// Errors returned by the Ogmara SDK.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SdkError {
    /// HTTP request failed.
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),

    /// JSON parsing error. Its text can quote the node's answer, so it is cut
    /// like the one of `Api`; the inner error's own text is not.
    #[error("JSON error: {}", clean_text(&.0.to_string()))]
    Json(#[from] serde_json::Error),

    /// WebSocket error.
    #[error("WebSocket error: {0}")]
    WebSocket(String),

    /// API returned an error response.
    ///
    /// `message` is text from the node, cut to 500 characters and stripped of
    /// control characters. Still untrusted: escape it before showing it as HTML.
    #[error("API error ({status}): {message}")]
    Api { status: u16, message: String },

    /// Invalid key material.
    #[error("invalid key: {0}")]
    InvalidKey(String),

    /// Authentication required but no signer configured.
    #[error("authentication required — configure a WalletSigner")]
    AuthRequired,

    /// Caller-supplied input failed local validation before anything was signed
    /// or sent.
    ///
    /// Raised where the SDK mirrors a node-side constraint so the caller gets a
    /// useful message instead of an opaque rejection — e.g. a bot descriptor
    /// over the node's caps (`validate_bot_descriptor`). Distinct from
    /// [`SdkError::Api`], which means the node rejected something.
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// The file is a photo or video whose private metadata (place, time, device)
    /// cannot be removed, e.g. TIFF, camera raw or a damaged file. Nothing was
    /// sent. See [`crate::strip_media_metadata`].
    #[error("private metadata could not be removed from this file: {0}")]
    MediaMetadata(String),

    /// Node unreachable.
    #[error("node unreachable: {0}")]
    NodeUnreachable(String),

    /// No registered node was usable (`OgmaraClient::connect`).
    #[error("no usable node found")]
    AllNodesDown,

    /// MessagePack serialization error.
    #[error("MessagePack error: {0}")]
    MsgPack(String),

    /// Protocol mismatch — e.g. the node is too old to support a required
    /// feature (host-bound auth binding fields missing from `/health`).
    #[error("protocol error: {0}")]
    Protocol(String),

    /// The node reports a different Klever network than the configured
    /// `expected_network` (sdk-rust 0.18.0, protocol §8.1.6). Checked before the
    /// first signature and again when the node answers 401; never retry against that node.
    #[error("node network \"{node}\" does not match the configured \"{expected}\"")]
    NetworkMismatch { node: String, expected: String },

    /// The node is not the one in `ClientConfig::expected_node_id`. If this
    /// happens during a session, the node may already have received logins, valid
    /// only at the expected node, and messages, valid on the whole network. A node that was set up again also has a new ID: connect
    /// again instead of retrying.
    #[error("node ID \"{node}\" does not match the expected \"{expected}\"")]
    NodeMismatch { node: String, expected: String },

    /// The recipient has not published any encryption keys that this node knows.
    /// Nothing was sent. They have to open an Ogmara app once; or try again a few
    /// seconds later, as the node now asks other nodes.
    #[error("the recipient has no encryption keys yet")]
    RecipientHasNoKeys,

    /// None of the recipient's devices can receive encrypted messages any more:
    /// their apps are too old. Nothing was sent.
    #[error("the recipient's app needs an update to receive encrypted messages")]
    RecipientNeedsUpdate,

    /// This device cannot write in the encrypted channel yet. Nothing was sent. See
    /// [`crate::EncryptedChannels::wait_until_ready`].
    #[error("cannot write in this encrypted channel yet: {0}")]
    ChannelKeyNotReady(crate::ChannelKeyStatus),

    /// E2E crypto failure — AEAD authentication failure, invalid key material,
    /// or a rejected low-order DH share. Deliberately opaque: never leak which
    /// step failed to a caller (timing/oracle hygiene).
    #[error("crypto error: {0}")]
    Crypto(String),
}

/// Make node-supplied text safe to put into an error, which usually ends up in
/// a log: short, and without line breaks or terminal codes.
pub(crate) fn clean_text(text: &str) -> String {
    const MAX_CHARS: usize = 500;
    let clean = |c| if crate::types::is_forbidden_descriptor_char(c) { ' ' } else { c };
    text.chars().take(MAX_CHARS).map(clean).collect::<String>().trim().to_string()
}
