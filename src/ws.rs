//! WebSocket client for real-time subscriptions.
//!
//! Connects to the authenticated WebSocket endpoint (/api/v1/ws)
//! and provides an async stream of events.

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;
use tracing::{debug, warn};

use crate::auth::{NodeBinding, WalletSigner};
use crate::client::{ClientConfig, OgmaraClient};
use crate::error::{clean_text, SdkError};
use crate::types::{Health, WsEvent};

// Inbound frame/message size caps (audit 2026-06-07 W2). The SDK connects to
// nodes discovered from untrusted SC/gossip; a hostile node could otherwise
// stream a multi-GB frame and OOM the client. These bounds reject oversized
// frames during the protocol read instead of buffering them.
// The largest real event is a 64 KiB news post, about 300 KB as JSON.
// An oversized one ends the connection, so there is room for padded messages.
const MAX_WS_MESSAGE_SIZE: usize = 4 * 1024 * 1024; // 4 MiB
const MAX_WS_FRAME_SIZE: usize = 4 * 1024 * 1024; // 4 MiB

/// Longest wait for the connection to be established.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// The auth binding from a node's `/health`; refuses a node whose network is
/// not `expected_network` or whose ID is not `expected_node_id` before anything
/// is signed for it.
pub(crate) fn binding_from_health(
    health: Health,
    expected_network: &str,
    expected_node_id: &str,
) -> Result<NodeBinding, SdkError> {
    match (health.node_id, health.network) {
        (Some(node_id), Some(network)) if !node_id.is_empty() && !network.is_empty() => {
            // Both go into signed text with ':' as separator, and into errors.
            let network_ok = network.len() <= 32
                && network.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
            let node_id_ok = node_id.len() <= 128 && node_id.bytes().all(|b| b.is_ascii_alphanumeric());
            if !network_ok || !node_id_ok {
                return Err(SdkError::Protocol("node /health has a malformed node_id or network".into()));
            }
            if network != expected_network {
                return Err(SdkError::NetworkMismatch { node: network, expected: expected_network.into() });
            }
            if node_id != expected_node_id {
                return Err(SdkError::NodeMismatch { node: node_id, expected: expected_node_id.into() });
            }
            Ok(NodeBinding { network, node_id })
        }
        _ => Err(SdkError::Protocol(
            "node /health lacks node_id/network — too old for host-bound auth".into(),
        )),
    }
}

/// A handle to an active WebSocket subscription.
pub struct WsSubscription {
    /// Receiver for incoming events. Private because `WsSubscription` now
    /// implements `Drop` (audit 2026-06-07 W5), which forbids moving fields
    /// out of the struct — use [`Self::recv`] / [`Self::events_mut`] instead.
    events: mpsc::Receiver<WsEvent>,
    /// Sender for outgoing commands (subscribe, unsubscribe, etc.).
    command_tx: mpsc::Sender<WsCommand>,
    /// Handle to the background event loop task (audit 2026-06-07 W5).
    /// Retained so `Drop` can abort it promptly — otherwise dropping the
    /// subscription while the event receiver is gone would leave the task,
    /// socket, and channels alive until the next inbound message.
    task: JoinHandle<()>,
}

/// Commands that can be sent to the WebSocket.
#[derive(Debug)]
enum WsCommand {
    Subscribe(Vec<String>),
    Unsubscribe(Vec<String>),
    SubscribeDm,
    Close,
}

impl WsSubscription {
    /// Receive the next event, or `None` once the connection closes. The SDK
    /// does not reconnect: connect again and fetch what was missed.
    ///
    /// Replaces direct access to the (now private) `events` field, which `Drop`
    /// (audit 2026-06-07 W5) prevents moving out of the struct.
    pub async fn recv(&mut self) -> Option<WsEvent> {
        self.events.recv().await
    }

    /// Mutable access to the underlying event receiver, for callers that need
    /// `select!`/stream adapters over it.
    pub fn events_mut(&mut self) -> &mut mpsc::Receiver<WsEvent> {
        &mut self.events
    }

    /// Subscribe to additional channels.
    pub async fn subscribe(&self, channels: Vec<String>) -> Result<(), SdkError> {
        self.command_tx
            .send(WsCommand::Subscribe(channels))
            .await
            .map_err(|_| SdkError::WebSocket("connection closed".into()))
    }

    /// Unsubscribe from channels.
    pub async fn unsubscribe(&self, channels: Vec<String>) -> Result<(), SdkError> {
        self.command_tx
            .send(WsCommand::Unsubscribe(channels))
            .await
            .map_err(|_| SdkError::WebSocket("connection closed".into()))
    }

    /// Subscribe to DMs for the authenticated user.
    pub async fn subscribe_dm(&self) -> Result<(), SdkError> {
        self.command_tx
            .send(WsCommand::SubscribeDm)
            .await
            .map_err(|_| SdkError::WebSocket("connection closed".into()))
    }

    /// Close the WebSocket connection.
    pub async fn close(&self) -> Result<(), SdkError> {
        self.command_tx
            .send(WsCommand::Close)
            .await
            .map_err(|_| SdkError::WebSocket("connection closed".into()))
    }
}

impl Drop for WsSubscription {
    /// Tear down the background task promptly when the subscription is dropped
    /// (audit 2026-06-07 W5). Best-effort signal a graceful close, then abort
    /// the task so an idle connection can't outlive its handle and leak the
    /// task, socket, and channels.
    fn drop(&mut self) {
        // try_send (non-blocking) — Drop isn't async. If the loop is alive and
        // the command buffer has room, it sees Close and shuts down cleanly.
        let _ = self.command_tx.try_send(WsCommand::Close);
        // Unconditionally abort: if the loop was wedged (e.g. stuck awaiting a
        // never-arriving inbound message), this guarantees teardown. Aborting a
        // task that has already finished is a no-op.
        self.task.abort();
    }
}

/// Connect to the node's authenticated WebSocket endpoint.
///
/// Needs the `expected_network` and `expected_node_id` of `config`, like every
/// login. [`OgmaraClient::subscribe`] uses those of an existing client.
///
/// Returns a subscription handle with an event receiver and command sender.
/// `channels` does not filter: the node also sends events of all other public
/// channels and of news, so check `Envelope::channel_id`.
pub async fn connect(
    config: &ClientConfig,
    signer: &WalletSigner,
    channels: Vec<String>,
) -> Result<WsSubscription, SdkError> {
    // Resolve the node identity the auth signature binds to (audit
    // 2026-06-07 host-binding) from an unauthenticated /health fetch. Goes
    // through the HTTP client for its URL check, timeout, size limit and
    // redirect rules.
    let client = OgmaraClient::new(config.clone())?;
    let binding = client.fetch_binding().await?;

    // The client's form of the URL has no trailing slash, which the node would
    // answer with 404.
    let ws_url = client
        .node_url()
        .replacen("http", "ws", 1);
    let ws_url = format!("{}/api/v1/ws", ws_url);

    debug!(url = %ws_url, "Connecting to WebSocket");

    // Cap inbound frame/message sizes so an untrusted node can't OOM the
    // client with an oversized payload (audit 2026-06-07 W2). 0.26 signature:
    // connect_async_with_config(request, Option<WebSocketConfig>, disable_nagle).
    let ws_config = WebSocketConfig::default()
        .max_message_size(Some(MAX_WS_MESSAGE_SIZE))
        .max_frame_size(Some(MAX_WS_FRAME_SIZE));
    // With several rustls backends in one program and no default chosen, rustls
    // panics on the first TLS connection. An existing choice is kept.
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }
    let connecting = tokio_tungstenite::connect_async_with_config(&ws_url, Some(ws_config), false);
    let (ws_stream, _) = tokio::time::timeout(CONNECT_TIMEOUT, connecting)
        .await
        .map_err(|_| SdkError::WebSocket("connect timed out".into()))?
        .map_err(|e| SdkError::WebSocket(format!("connect failed: {}", e)))?;

    let (mut write, mut read) = ws_stream.split();

    // Send auth as first message. Bound to {network, node_id} + a single-use
    // nonce so a captured frame is neither fleet-portable nor replayable.
    let (auth, address, timestamp, nonce) =
        signer.sign_request(&binding.network, &binding.node_id, "GET", "/api/v1/ws");
    // W5 dm-sync backfill authorization — proves the wallet itself (not
    // just this connection) authorized this node to backfill its DMs.
    let (dm_sync_ts, dm_sync_sig) = signer.dm_sync_claim(&binding.network, &binding.node_id);
    let auth_msg = serde_json::json!({
        "address": address,
        "timestamp": timestamp.parse::<u64>().unwrap_or(0),
        "signature": auth,
        "nonce": nonce,
        "dm_sync_timestamp": dm_sync_ts.parse::<u64>().unwrap_or(0),
        "dm_sync_signature": dm_sync_sig,
    });
    write
        .send(Message::Text(serde_json::to_string(&auth_msg).unwrap().into()))
        .await
        .map_err(|e| SdkError::WebSocket(format!("auth send failed: {}", e)))?;

    // Subscribe to initial channels
    if !channels.is_empty() {
        let sub_msg = serde_json::json!({
            "type": "subscribe",
            "channels": channels,
        });
        write
            .send(Message::Text(serde_json::to_string(&sub_msg).unwrap().into()))
            .await
            .map_err(|e| SdkError::WebSocket(format!("subscribe failed: {}", e)))?;
    }

    // Create channels for bidirectional communication
    let (event_tx, event_rx) = mpsc::channel(256);
    let (cmd_tx, mut cmd_rx) = mpsc::channel(32);

    // Spawn the WebSocket event loop. The JoinHandle is retained on the
    // subscription (audit 2026-06-07 W5) so Drop can abort it.
    let task = tokio::spawn(async move {
        let mut warned = false;
        loop {
            tokio::select! {
                // Read from WebSocket
                msg = read.next() => {
                    match msg {
                        Some(Ok(Message::Text(text))) => {
                            match serde_json::from_str::<WsEvent>(text.as_ref()) {
                                Ok(event) => {
                                    if event_tx.send(event).await.is_err() {
                                        break; // receiver dropped
                                    }
                                }
                                Err(e) => {
                                    // Not fatal: a newer node may send events this
                                    // SDK does not know. Visible, because dropping
                                    // events silently hides real decoding bugs, but
                                    // only once, so a node cannot flood the log.
                                    let error = clean_text(&e.to_string());
                                    if warned {
                                        debug!(%error, "Ignored an unreadable WS event");
                                    } else {
                                        warn!(%error, "Ignored an unreadable WS event (further ones at debug level)");
                                        warned = true;
                                    }
                                }
                            }
                        }
                        Some(Ok(Message::Close(_))) | None => {
                            debug!("WebSocket closed");
                            break;
                        }
                        Some(Err(e)) => {
                            warn!(error = %e, "WebSocket error");
                            break;
                        }
                        _ => {}
                    }
                }
                // Process outgoing commands
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(WsCommand::Subscribe(channels)) => {
                            let msg = serde_json::json!({
                                "type": "subscribe",
                                "channels": channels,
                            });
                            let _ = write.send(Message::Text(
                                serde_json::to_string(&msg).unwrap().into()
                            )).await;
                        }
                        Some(WsCommand::Unsubscribe(channels)) => {
                            let msg = serde_json::json!({
                                "type": "unsubscribe",
                                "channels": channels,
                            });
                            let _ = write.send(Message::Text(
                                serde_json::to_string(&msg).unwrap().into()
                            )).await;
                        }
                        Some(WsCommand::SubscribeDm) => {
                            let msg = serde_json::json!({ "type": "subscribe_dm" });
                            let _ = write.send(Message::Text(
                                serde_json::to_string(&msg).unwrap().into()
                            )).await;
                        }
                        Some(WsCommand::Close) | None => {
                            let _ = write.send(Message::Close(None)).await;
                            break;
                        }
                    }
                }
            }
        }
    });

    Ok(WsSubscription {
        events: event_rx,
        command_tx: cmd_tx,
        task,
    })
}

#[cfg(test)]
mod network_pin_tests {
    use super::*;

    fn health(network: &str) -> Health {
        Health {
            status: "ok".into(),
            version: "0".into(),
            peers: 0,
            node_id: Some("n1".into()),
            network: Some(network.into()),
            features: vec![],
            pq_kem_activation_ms: None,
        }
    }

    #[test]
    fn a_node_on_another_network_is_refused() {
        assert!(matches!(
            binding_from_health(health("testnet"), "mainnet", "n1"),
            Err(SdkError::NetworkMismatch { ref node, ref expected }) if node == "testnet" && expected == "mainnet"
        ));
        let b = binding_from_health(health("testnet"), "testnet", "n1").unwrap();
        assert_eq!((b.network.as_str(), b.node_id.as_str()), ("testnet", "n1"));
        assert!(matches!(
            binding_from_health(health("testnet"), "testnet", "n2"),
            Err(SdkError::NodeMismatch { ref node, ref expected }) if node == "n1" && expected == "n2"
        ));
        for bad in ["test net", "testnet:x", "testnet\n", &"t".repeat(33)] {
            assert!(matches!(binding_from_health(health(bad), bad, "n1"), Err(SdkError::Protocol(_))), "{bad:?}");
        }
    }
}
