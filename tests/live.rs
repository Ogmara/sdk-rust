//! The live connection against a local node: reconnecting and closing.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use ogmara_sdk::{ClientConfig, OgmaraClient, SdkError, WalletSigner, WsEvent};
use serde_json::Value;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;

/// What the node has to do after a login.
enum Then {
    Drop,
    Stay,
    /// Refuse the login, as l2-node does it.
    Refuse,
}

/// Texts the clients sent, together with the number of their connection.
type Texts = mpsc::UnboundedReceiver<(usize, Value)>;

/// A node whose `/health` answers with the shared ID.
async fn node(plan: Vec<Then>) -> (String, Arc<Mutex<&'static str>>, Texts) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let id = Arc::new(Mutex::new("n1"));
    let shared = id.clone();
    let (texts, received) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut plan = plan.into_iter().enumerate();
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut start = [0; 20];
            while stream.peek(&mut start).await.unwrap() < start.len() {}
            if start.starts_with(b"GET /api/v1/health") {
                let mut request = [0; 4096];
                let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut request).await;
                let id = *shared.lock().unwrap();
                let body = format!(r#"{{"status":"ok","version":"0","peers":0,"node_id":"{id}","network":"testnet"}}"#);
                let status = if id == "proxy" { 401 } else { 200 };
                let head = format!("HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", body.len());
                stream.write_all((head + &body).as_bytes()).await.unwrap();
                continue;
            }
            let (number, then) = plan.next().expect("unexpected connection");
            let texts = texts.clone();
            tokio::spawn(async move {
                let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
                let mut messages = 0;
                while let Some(Ok(message)) = socket.next().await {
                    let Message::Text(text) = message else { continue };
                    texts.send((number, serde_json::from_str(&text).unwrap())).unwrap();
                    messages += 1;
                    if matches!(then, Then::Refuse) {
                        let error = r#"{"type":"error","code":401,"message":"auth failed: x"}"#;
                        socket.send(Message::Text(error.into())).await.unwrap();
                        return;
                    }
                    if messages == 2 {
                        let event = r#"{"type":"settings_changed"}"#;
                        socket.send(Message::Text(event.into())).await.unwrap();
                        if matches!(then, Then::Drop) {
                            return;
                        }
                    }
                }
            });
        }
    });
    (url, id, received)
}

fn client(node_url: String) -> OgmaraClient {
    let config = ClientConfig {
        node_url,
        timeout: Duration::from_secs(5),
        expected_network: Some("testnet".into()),
        expected_node_id: Some("n1".into()),
    };
    OgmaraClient::new(config).unwrap().with_signer(WalletSigner::from_private_key(&[7; 32]).unwrap())
}

#[tokio::test]
async fn reconnects_with_a_new_login_and_the_current_subscriptions() {
    let (url, _, mut texts) = node(vec![Then::Drop, Then::Stay]).await;
    let mut sub = client(url).subscribe(vec!["1".into(), "2".into()]).await.unwrap();
    assert!(matches!(sub.recv().await, Some(WsEvent::SettingsChanged)));
    assert!(matches!(sub.recv().await, Some(WsEvent::Disconnected { .. })));
    // While there is no connection.
    sub.unsubscribe(vec!["1".into()]).await.unwrap();
    sub.subscribe(vec!["3".into()]).await.unwrap();
    sub.subscribe_dm().await.unwrap();
    assert!(matches!(sub.recv().await, Some(WsEvent::Reconnected)));
    assert!(matches!(sub.recv().await, Some(WsEvent::SettingsChanged)));

    let (_, first) = texts.recv().await.unwrap();
    assert_eq!(texts.recv().await.unwrap().1["channels"], serde_json::json!(["1", "2"]));
    let (number, second) = texts.recv().await.unwrap();
    assert_eq!(number, 1);
    assert_ne!(first["nonce"], second["nonce"]);
    assert_eq!(texts.recv().await.unwrap().1["channels"], serde_json::json!(["2", "3"]));
    assert_eq!(texts.recv().await.unwrap().1["type"], "subscribe_dm");

    sub.close().await.unwrap();
    assert!(sub.recv().await.is_none());
}

#[tokio::test]
async fn never_logs_in_at_another_node_that_took_over_the_address() {
    let (url, id, _texts) = node(vec![Then::Drop]).await;
    let mut sub = client(url).subscribe(vec!["1".into()]).await.unwrap();
    assert!(matches!(sub.recv().await, Some(WsEvent::SettingsChanged)));
    *id.lock().unwrap() = "n2";
    assert!(matches!(sub.recv().await, Some(WsEvent::Disconnected { .. })));
    let last = sub.recv().await;
    assert!(matches!(&last, Some(WsEvent::Disconnected { reason }) if reason.contains("n2")), "{last:?}");
    assert!(sub.recv().await.is_none());
}

#[tokio::test]
async fn can_be_closed_while_reconnecting() {
    let (url, _, _texts) = node(vec![Then::Drop]).await;
    let mut sub = client(url).subscribe(vec!["1".into()]).await.unwrap();
    while !matches!(sub.recv().await, Some(WsEvent::Disconnected { .. })) {}
    sub.close().await.unwrap();
    let end = tokio::time::timeout(Duration::from_millis(500), sub.recv()).await;
    assert!(end.unwrap().is_none());
}

#[tokio::test]
async fn a_refused_login_is_an_error_at_first_and_tried_again_later() {
    let (url, _, _texts) = node(vec![Then::Refuse]).await;
    let refused = client(url).subscribe(vec![]).await.map(|_| ());
    assert!(matches!(refused, Err(SdkError::Api { status: 401, .. })), "{refused:?}");

    let (url, _, _texts) = node(vec![Then::Drop, Then::Refuse, Then::Stay]).await;
    let mut sub = client(url).subscribe(vec!["1".into()]).await.unwrap();
    assert!(matches!(sub.recv().await, Some(WsEvent::SettingsChanged)));
    assert!(matches!(sub.recv().await, Some(WsEvent::Disconnected { .. })));
    assert!(matches!(sub.recv().await, Some(WsEvent::Reconnected)));
}

#[tokio::test]
async fn a_401_without_a_login_is_not_a_refused_login() {
    let (url, id, _texts) = node(vec![]).await;
    *id.lock().unwrap() = "proxy";
    let failed = client(url).subscribe(vec![]).await.map(|_| ());
    assert!(matches!(&failed, Err(SdkError::WebSocket(e)) if e.contains("/health answers 401")), "{failed:?}");
}

#[test]
fn a_node_cannot_send_the_events_of_the_sdk() {
    let text = serde_json::to_string(&WsEvent::Reconnected).unwrap();
    assert_eq!(text, r#"{"type":"reconnected"}"#);
    assert!(serde_json::from_str::<WsEvent>(&text).is_err());
    let text = serde_json::to_string(&WsEvent::Disconnected { reason: "x".into() }).unwrap();
    assert_eq!(text, r#"{"type":"disconnected","reason":"x"}"#);
    assert!(serde_json::from_str::<WsEvent>(&text).is_err());
}
