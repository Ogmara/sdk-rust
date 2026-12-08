//! SDK error types.

use thiserror::Error;

/// Errors returned by the Ogmara SDK.
#[derive(Debug, Error)]
pub enum SdkError {
    /// HTTP request failed.
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),

    /// JSON parsing error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// WebSocket error.
    #[error("WebSocket error: {0}")]
    WebSocket(String),

    /// API returned an error response.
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

    /// Node unreachable.
    #[error("node unreachable: {0}")]
    NodeUnreachable(String),

    /// All nodes failed (failover exhausted).
    #[error("all nodes unreachable")]
    AllNodesDown,

    /// MessagePack serialization error.
    #[error("MessagePack error: {0}")]
    MsgPack(String),

    /// Protocol mismatch — e.g. the node is too old to support a required
    /// feature (host-bound auth binding fields missing from `/health`).
    #[error("protocol error: {0}")]
    Protocol(String),

    /// The node reports a different Klever network than the configured
    /// `expected_network` (sdk-rust 0.18.0, protocol §8.1.6). Nothing was
    /// signed for it; never retry against that node.
    #[error("node network \"{node}\" does not match the configured \"{expected}\"")]
    NetworkMismatch { node: String, expected: String },

    /// E2E crypto failure — AEAD authentication failure, invalid key material,
    /// or a rejected low-order DH share. Deliberately opaque: never leak which
    /// step failed to a caller (timing/oracle hygiene).
    #[error("crypto error: {0}")]
    Crypto(String),
}
