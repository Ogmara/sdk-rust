//! WebSocket client for real-time subscriptions.
//!
//! Connects to the authenticated WebSocket endpoint (/api/v1/ws)
//! and provides an async stream of events.

use std::collections::{BTreeSet, VecDeque};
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

/// A notification has a preview of about 100 characters. As free-form JSON it
/// takes up to about 100 times the memory of its text.
const MAX_NOTIFICATION_SIZE: usize = 64 * 1024;

/// Events waiting for the caller: their number, and roughly their memory.
const QUEUE_EVENTS: usize = 256;
const QUEUE_BYTES: usize = 64 * 1024 * 1024;

/// So many refused logins without a successful one end the subscription, after
/// about three minutes: the cause may pass, such as a clock that is wrong after a restart.
const MAX_REFUSALS: u32 = 10;

/// Longest wait for the connection to be established.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Longest wait for one message to be sent.
const SEND_TIMEOUT: Duration = Duration::from_secs(10);

/// Longest wait for the node to accept the login.
const LOGIN_TIMEOUT: Duration = Duration::from_secs(15);

/// A connection on which nothing arrives between two pings is dead.
const PING_INTERVAL: Duration = Duration::from_secs(30);

/// After a connection of this length the retry delay starts from the beginning.
const STABLE_AFTER: Duration = Duration::from_secs(10);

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
    /// Receive the next event, or `None` once the subscription is over: after
    /// [`Self::close`], if the node keeps refusing the login for about three
    /// minutes after a reconnect, or if another node now answers at the address. The `WsEvent::Disconnected` before
    /// it has the reason.
    ///
    /// Keep calling this: once 256 events or about 64 MB wait, nothing more is read, and commands
    /// such as [`Self::subscribe`] and [`Self::close`] wait too. Dropping the
    /// subscription always ends it at once.
    ///
    /// The SDK reconnects by itself. After `WsEvent::Reconnected` fetch what was
    /// missed.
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

type Socket = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// Connect to the node's authenticated WebSocket endpoint.
///
/// Needs the `expected_network` and `expected_node_id` of `config`, like every
/// login. [`OgmaraClient::subscribe`] uses those of an existing client.
///
/// Returns a subscription handle with an event receiver and command sender.
/// `channels` does not filter: the node also sends events of all other public
/// channels and of news, so check `Envelope::channel_id`.
///
/// The first connection must succeed; `Api` with status 401 means that the node
/// refused the login, often because of a wrong local clock. A later loss is reported as
/// `WsEvent::Disconnected`, and the SDK connects again, first after about a
/// second and then at most every 30 seconds or so, always to the same node. To
/// move to another one see [`OgmaraClient::switch_node`]: if no `Reconnected`
/// follows for some time, switch and subscribe there.
pub async fn connect(
    config: &ClientConfig,
    signer: &WalletSigner,
    channels: Vec<String>,
) -> Result<WsSubscription, SdkError> {
    let connector = Connector { client: OgmaraClient::new(config.clone())?, signer: signer.clone() };
    let opened = connector.open().await?;
    let (event_tx, events) = mpsc::channel(QUEUE_EVENTS);
    let (command_tx, commands) = mpsc::channel(32);
    let wanted = Wanted { channels: channels.into_iter().collect(), dm: false };
    let task = tokio::spawn(run(connector, opened, wanted, Queue::new(event_tx), commands));
    Ok(WsSubscription { events, command_tx, task })
}

/// A connection whose login the node has accepted.
struct Opened {
    socket: Socket,
    /// Events that came before the node's answer.
    early: Vec<Message>,
}

/// Opens the connection, the first time and after every loss.
struct Connector {
    client: OgmaraClient,
    signer: WalletSigner,
}

impl Connector {
    /// Connect and log in.
    async fn open(&self) -> Result<Opened, SdkError> {
        // Resolve the node identity the auth signature binds to (audit
        // 2026-06-07 host-binding) from an unauthenticated /health fetch. Goes
        // through the HTTP client for its URL check, timeout, size limit and
        // redirect rules. Every time: another node may answer there now.
        let binding = self.client.fetch_binding().await.map_err(|e| match e {
            // No login was refused here, e.g. a proxy answers.
            SdkError::Api { status: 401, message } => SdkError::WebSocket(format!("/health answers 401: {message}")),
            e => e,
        })?;

        // The client's form of the URL has no trailing slash, which the node would
        // answer with 404.
        let ws_url = format!("{}/api/v1/ws", self.client.node_url().replacen("http", "ws", 1));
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
        let (mut socket, _) = tokio::time::timeout(CONNECT_TIMEOUT, connecting)
            .await
            .map_err(|_| SdkError::WebSocket("connect timed out".into()))?
            .map_err(|e| SdkError::WebSocket(format!("connect failed: {}", e)))?;

        // Send auth as first message. Bound to {network, node_id} + a single-use
        // nonce so a captured frame is neither fleet-portable nor replayable.
        let (auth, address, timestamp, nonce) =
            self.signer.sign_request(&binding.network, &binding.node_id, "GET", "/api/v1/ws");
        let mut login = serde_json::json!({
            "address": address,
            "timestamp": timestamp.parse::<u64>().unwrap_or(0),
            "signature": auth,
            "nonce": nonce,
        });
        if !self.signer.is_device() {
            // W5 dm-sync backfill authorization — proves the wallet itself (not
            // just this connection) authorized this node to backfill its DMs.
            let (timestamp, signature) = self.signer.dm_sync_claim(&binding.network, &binding.node_id);
            login["dm_sync_timestamp"] = timestamp.parse::<u64>().unwrap_or(0).into();
            login["dm_sync_signature"] = signature.into();
        }
        send(&mut socket, Message::Text(login.to_string().into())).await.map_err(SdkError::WebSocket)?;
        let early = tokio::time::timeout(LOGIN_TIMEOUT, Self::accepted(&mut socket))
            .await
            .map_err(|_| SdkError::WebSocket("the node does not answer the login".into()))??;
        Ok(Opened { socket, early })
    }

    /// Wait until the node has accepted the login. It does not confirm it, but
    /// answers a ping only afterwards; if it refuses, it sends an error and closes.
    async fn accepted(socket: &mut Socket) -> Result<Vec<Message>, SdkError> {
        // If this fails, the node may have refused already: its error says why.
        let _ = send(socket, Message::Ping(Default::default())).await;
        let mut early = Vec::new();
        let mut size = 0;
        loop {
            match socket.next().await {
                Some(Ok(Message::Pong(_))) => return Ok(early),
                Some(Ok(Message::Text(text))) => {
                    if let Ok(WsEvent::Error { code: 401, message }) = serde_json::from_str(text.as_ref()) {
                        return Err(SdkError::Api { status: 401, message: clean_text(&message) });
                    }
                    // Plus the memory of the list entry, for many tiny ones.
                    size += text.len() + 64;
                    if size > MAX_WS_MESSAGE_SIZE {
                        return Err(SdkError::WebSocket("too many events before the answer to the login".into()));
                    }
                    // A copy: the text itself is a slice that keeps the whole read
                    // buffer alive, megabytes for a tiny event.
                    early.push(Message::Text(text.as_str().into()));
                }
                Some(Ok(Message::Close(_))) | None => {
                    return Err(SdkError::WebSocket("closed by the node during the login".into()));
                }
                Some(Ok(_)) => {}
                Some(Err(e)) => return Err(SdkError::WebSocket(clean_text(&e.to_string()))),
            }
        }
    }
}

/// What the caller subscribed to, for a new connection.
struct Wanted {
    channels: BTreeSet<String>,
    dm: bool,
}

impl Wanted {
    /// Remember a command. Returns the message for the node, or `None` to close.
    fn apply(&mut self, command: Option<WsCommand>) -> Option<serde_json::Value> {
        match command? {
            WsCommand::Subscribe(channels) => {
                self.channels.extend(channels.iter().cloned());
                Some(serde_json::json!({ "type": "subscribe", "channels": channels }))
            }
            WsCommand::Unsubscribe(channels) => {
                self.channels.retain(|c| !channels.contains(c));
                Some(serde_json::json!({ "type": "unsubscribe", "channels": channels }))
            }
            WsCommand::SubscribeDm => {
                self.dm = true;
                Some(serde_json::json!({ "type": "subscribe_dm" }))
            }
            WsCommand::Close => None,
        }
    }

    async fn announce(&self, socket: &mut Socket) -> Result<(), String> {
        if !self.channels.is_empty() {
            let message = serde_json::json!({ "type": "subscribe", "channels": self.channels });
            send(socket, Message::Text(message.to_string().into())).await?;
        }
        if self.dm {
            send(socket, Message::Text(r#"{"type":"subscribe_dm"}"#.into())).await?;
        }
        Ok(())
    }
}

async fn send(socket: &mut Socket, message: Message) -> Result<(), String> {
    match tokio::time::timeout(SEND_TIMEOUT, socket.send(message)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(format!("sending failed: {e}")),
        Err(_) => Err("sending timed out".into()),
    }
}

/// The events waiting for the caller.
struct Queue {
    events: mpsc::Sender<WsEvent>,
    /// The memory of the latest events, newest first.
    sizes: VecDeque<usize>,
}

/// The caller is gone.
struct Gone;

impl Queue {
    fn new(events: mpsc::Sender<WsEvent>) -> Self {
        Self { events, sizes: VecDeque::new() }
    }

    /// Add an event as soon as there is room for `size` bytes.
    async fn send(&mut self, event: WsEvent, size: usize) -> Result<(), Gone> {
        // So many of the latest events may still wait next to this one.
        let mut room = QUEUE_BYTES.saturating_sub(size);
        let mut keep = 0;
        for size in self.sizes.iter().take(self.events.max_capacity() - 1) {
            if *size > room {
                break;
            }
            room -= size;
            keep += 1;
        }
        // If all fit, one free place is enough.
        let free = if keep == self.sizes.len() { 1 } else { self.events.max_capacity() - keep };
        let mut places = self.events.reserve_many(free).await.map_err(|_| Gone)?;
        if let Some(place) = places.next() {
            place.send(event);
        }
        self.sizes.push_front(size);
        self.sizes.truncate(self.events.max_capacity());
        Ok(())
    }
}

/// Read an event of the node. Also returns roughly the memory it takes at most.
fn read_event(text: &str) -> Result<(WsEvent, usize), String> {
    #[derive(serde::Deserialize)]
    struct Kind<'a> {
        #[serde(rename = "type", borrow)]
        kind: std::borrow::Cow<'a, str>,
    }
    let kind: Kind = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let notification = kind.kind == "notification";
    if notification && text.len() > MAX_NOTIFICATION_SIZE {
        return Err("notification too large".into());
    }
    let event = serde_json::from_str(text).map_err(|e| e.to_string())?;
    Ok((event, text.len() * if notification { 100 } else { 20 }))
}

/// Whether trying again makes no sense.
fn is_final(error: &SdkError, refusals: &mut u32) -> bool {
    match error {
        // Another node than the one that was verified: never log in there.
        SdkError::NetworkMismatch { .. } | SdkError::NodeMismatch { .. } => true,
        SdkError::Api { status: 401, .. } => {
            *refusals += 1;
            *refusals >= MAX_REFUSALS
        }
        _ => false,
    }
}

/// How a connection ended.
enum End {
    /// The caller closed it or is gone.
    Closed,
    Lost(String),
}

/// The background task: serves one connection after the other until the caller
/// closes the subscription, the node keeps refusing the login or turns out to be
/// another one.
async fn run(
    connector: Connector,
    mut opened: Opened,
    mut wanted: Wanted,
    mut events: Queue,
    mut commands: mpsc::Receiver<WsCommand>,
) {
    let mut failures = 0;
    loop {
        let since = tokio::time::Instant::now();
        let reason = match serve(opened, &mut wanted, &mut events, &mut commands).await {
            End::Closed => return,
            End::Lost(reason) => clean_text(&reason),
        };
        debug!(%reason, "WebSocket connection lost");
        if since.elapsed() >= STABLE_AFTER {
            failures = 0;
        }
        if events.send(WsEvent::Disconnected { reason }, 0).await.is_err() {
            return;
        }
        let mut refusals = 0;
        opened = loop {
            let delay = retry_delay(failures);
            failures += 1;
            let attempt = async {
                tokio::time::sleep(delay).await;
                connector.open().await
            };
            let mut attempt = std::pin::pin!(attempt);
            let result = loop {
                tokio::select! {
                    result = &mut attempt => break result,
                    command = commands.recv() => if wanted.apply(command).is_none() { return },
                }
            };
            match result {
                Ok(opened) => break opened,
                Err(e) if is_final(&e, &mut refusals) => {
                    warn!(error = %e, "WebSocket not reconnected");
                    let _ = events.send(WsEvent::Disconnected { reason: e.to_string() }, 0).await;
                    return;
                }
                Err(e) => debug!(error = %clean_text(&e.to_string()), "WebSocket reconnect failed"),
            }
        };
        if events.send(WsEvent::Reconnected, 0).await.is_err() {
            return;
        }
    }
}

/// 1, 2, 4 … 30 seconds, a quarter more or less at random, so that not all
/// clients of a restarted node return at once.
fn retry_delay(failures: u32) -> Duration {
    use rand::Rng;
    let secs = (1u64 << failures.min(5)).min(30) as f64;
    Duration::from_secs_f64(secs * rand::thread_rng().gen_range(0.75..1.25))
}

/// Pass events and commands on until the connection ends.
async fn serve(
    Opened { mut socket, early }: Opened,
    wanted: &mut Wanted,
    events: &mut Queue,
    commands: &mut mpsc::Receiver<WsCommand>,
) -> End {
    let socket = &mut socket;
    let mut early = early.into_iter();
    if let Err(reason) = wanted.announce(socket).await {
        return End::Lost(reason);
    }
    let mut ping = tokio::time::interval_at(tokio::time::Instant::now() + PING_INTERVAL, PING_INTERVAL);
    // After a wait for a slow caller, give the node the full time to answer.
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut unanswered = false;
    let mut warned = false;
    loop {
        tokio::select! {
            message = async {
                match early.next() {
                    Some(message) => Some(Ok(message)),
                    None => socket.next().await,
                }
            } => {
                unanswered = false;
                match message {
                    Some(Ok(Message::Text(text))) => match read_event(text.as_ref()) {
                        Ok((event, size)) => if events.send(event, size).await.is_err() {
                            return End::Closed;
                        },
                        Err(e) => {
                            // Not fatal: a newer node may send events this
                            // SDK does not know. Visible, because dropping
                            // events silently hides real decoding bugs, but
                            // only once, so a node cannot flood the log.
                            let error = clean_text(&e);
                            if warned {
                                debug!(%error, "Ignored an unreadable WS event");
                            } else {
                                warn!(%error, "Ignored an unreadable WS event (further ones at debug level)");
                                warned = true;
                            }
                        }
                    },
                    Some(Ok(Message::Close(_))) | None => return End::Lost("closed by the node".into()),
                    Some(Err(e)) => return End::Lost(e.to_string()),
                    Some(Ok(_)) => {}
                }
            }
            command = commands.recv() => match wanted.apply(command) {
                Some(message) => if let Err(reason) = send(socket, Message::Text(message.to_string().into())).await {
                    return End::Lost(reason);
                },
                None => {
                    let _ = send(socket, Message::Close(None)).await;
                    return End::Closed;
                }
            },
            // Finds dead connections and keeps proxies from closing a quiet one.
            _ = ping.tick() => {
                if unanswered {
                    return End::Lost("the node does not answer".into());
                }
                unanswered = true;
                if let Err(reason) = send(socket, Message::Ping(Default::default())).await {
                    return End::Lost(reason);
                }
            }
        }
    }
}

#[cfg(test)]
mod keepalive_tests {
    use super::*;

    #[tokio::test]
    async fn a_silent_connection_is_given_up() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let node = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            tokio_tungstenite::accept_async(stream).await.unwrap()
        });
        let (socket, _) = tokio_tungstenite::connect_async(url).await.unwrap();
        let _silent = node.await.unwrap();

        let (events, _keep) = mpsc::channel(1);
        let mut events = Queue::new(events);
        let (_keep_too, mut commands) = mpsc::channel(1);
        let mut wanted = Wanted { channels: BTreeSet::new(), dm: false };
        tokio::time::pause();
        let start = tokio::time::Instant::now();
        let end = serve(Opened { socket, early: vec![] }, &mut wanted, &mut events, &mut commands).await;
        assert!(matches!(end, End::Lost(reason) if reason.contains("does not answer")));
        assert_eq!(start.elapsed().as_secs(), 2 * PING_INTERVAL.as_secs());
    }

    #[tokio::test]
    async fn waiting_events_are_limited_by_number_and_size() {
        let (events, mut waiting) = mpsc::channel(4);
        let mut queue = Queue::new(events);
        for sizes in [[1; 4], [QUEUE_BYTES / 4; 4]] {
            for size in sizes {
                assert!(queue.send(WsEvent::Reconnected, size).await.is_ok());
            }
            // The fifth has to wait for one place.
            let fifth = queue.send(WsEvent::Reconnected, sizes[0]);
            let mut fifth = std::pin::pin!(fifth);
            assert!(futures_util::poll!(&mut fifth).is_pending());
            waiting.recv().await.unwrap();
            assert!(fifth.await.is_ok());
            for _ in 0..4 {
                waiting.recv().await.unwrap();
            }
        }
        // A large one waits until enough of the others are gone.
        for _ in 0..3 {
            assert!(queue.send(WsEvent::Reconnected, QUEUE_BYTES / 4).await.is_ok());
        }
        {
            let large = queue.send(WsEvent::Reconnected, QUEUE_BYTES / 2 + QUEUE_BYTES / 8);
            let mut large = std::pin::pin!(large);
            for _ in 0..2 {
                assert!(futures_util::poll!(&mut large).is_pending());
                waiting.recv().await.unwrap();
            }
            assert!(large.await.is_ok());
        }
        // Larger than everything allowed: alone.
        for _ in 0..2 {
            waiting.recv().await.unwrap();
        }
        assert!(queue.send(WsEvent::Reconnected, 2 * QUEUE_BYTES).await.is_ok());
        assert_eq!(queue.sizes.len(), 4);
    }

    #[test]
    fn oversized_notifications_are_not_read() {
        let event = |kind: &str, n: usize| format!(r#"{{"x":0,"mention":[{}0],"type":"{kind}"}}"#, "[],".repeat(n));
        assert!(matches!(read_event(&event("notification", 9)), Ok((WsEvent::Notification { .. }, _))));
        assert_eq!(read_event(&event("notification", 30_000)).unwrap_err(), "notification too large");
        assert_eq!(read_event(&event(r"notificatio\u006e", 30_000)).unwrap_err(), "notification too large");
        assert!(read_event(&event("settings_changed", 30_000)).is_ok());
        // The size is the memory, not the text: the queue's limit depends on it.
        for (kind, weight) in [("notification", 100), ("settings_changed", 20)] {
            let text = event(kind, 9);
            assert_eq!(read_event(&text).unwrap().1, weight * text.len());
        }
    }

    #[test]
    fn a_refused_login_is_final_only_when_repeated() {
        let mut refusals = 0;
        let refused = SdkError::Api { status: 401, message: String::new() };
        for _ in 1..MAX_REFUSALS {
            assert!(!is_final(&refused, &mut refusals));
            assert!(!is_final(&SdkError::WebSocket(String::new()), &mut refusals));
        }
        assert!(is_final(&refused, &mut refusals));
        let other = SdkError::NodeMismatch { node: "a".into(), expected: "b".into() };
        assert!(is_final(&other, &mut 0));
    }

    #[test]
    fn retries_slow_down_to_half_a_minute() {
        assert!((0.75..1.25).contains(&retry_delay(0).as_secs_f64()));
        for failures in [5, 40, u32::MAX] {
            assert!((22.5..37.5).contains(&retry_delay(failures).as_secs_f64()));
        }
    }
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
