//! A minimal local node: answers what the test tells it to and records requests.
#![allow(dead_code)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use ogmara_sdk::{ClientConfig, OgmaraClient, WalletSigner};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub struct Request {
    pub line: String,
    pub head: String,
    pub body: Vec<u8>,
}

pub type Requests = Arc<Mutex<Vec<Request>>>;

/// The node's `Envelope` (l2-node/src/messages/envelope.rs), field for field.
/// The type name is checked as text because that is what selects the variant.
#[derive(Debug, serde::Deserialize)]
pub struct NodeEnvelope {
    pub version: u8,
    pub msg_type: String,
    pub msg_id: [u8; 32],
    pub author: String,
    pub timestamp: u64,
    pub lamport_ts: u64,
    pub payload: Vec<u8>,
    pub signature: Vec<u8>,
    pub relay_path: Vec<String>,
}

/// Status 0: read the request, then hang up without an answer.
pub const NO_ANSWER: (u16, &str) = (0, "");

/// Status 1: send the body endlessly in chunks, without a Content-Length.
pub const ENDLESS: (u16, &str) = (1, "");

pub async fn node(network: &'static str, answers: Vec<(u16, &'static str)>) -> (String, Requests) {
    node_with_ids(network, vec!["n1"], answers).await
}

/// Answers `/health` as `network` with the next of `ids` (the last one stays),
/// and every other request with the next entry of `answers`.
pub async fn node_with_ids(
    network: &'static str,
    ids: Vec<&'static str>,
    answers: Vec<(u16, &'static str)>,
) -> (String, Requests) {
    node_on(ids.into_iter().map(|id| (id, network)).collect(), answers).await
}

/// Like [`node_with_ids`], with a network for every ID.
pub async fn node_on(
    mut ids: Vec<(&'static str, &'static str)>,
    answers: Vec<(u16, &'static str)>,
) -> (String, Requests) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen: Requests = Arc::default();
    let log = seen.clone();
    tokio::spawn(async move {
        let mut answers = answers.into_iter();
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request = read_request(&mut stream).await;
            let (status, body) = if request.line.starts_with("GET /api/v1/health ") {
                let (id, network) = if ids.len() > 1 { ids.remove(0) } else { ids[0] };
                (200, format!(
                    r#"{{"status":"ok","version":"0.162.1","peers":2,"node_id":"{id}","network":"{network}"}}"#
                ))
            } else {
                let (status, body) = answers.next().expect("unexpected request");
                log.lock().unwrap().push(request);
                (status, body.to_string())
            };
            if status == 0 {
                continue;
            }
            if status == 1 {
                let head = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n";
                let chunk = format!("100000\r\n{}\r\n", " ".repeat(0x100000));
                let mut open = stream.write_all(head.as_bytes()).await.is_ok();
                // 200 MiB would mean that the limit does not work.
                for _ in 0..200 {
                    open = open && stream.write_all(chunk.as_bytes()).await.is_ok();
                }
                assert!(!open, "the client read everything");
                continue;
            }
            let answer = format!(
                "HTTP/1.1 {status} X\r\nlocation: http://127.0.0.1:1/x\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(answer.as_bytes()).await.unwrap();
        }
    });
    (url, seen)
}

pub async fn read_request(stream: &mut TcpStream) -> Request {
    let mut data = Vec::new();
    let split = loop {
        if let Some(at) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
        assert_ne!(stream.read_buf(&mut data).await.unwrap(), 0, "closed early");
    };
    let head = String::from_utf8(data[..split].to_vec()).unwrap().to_ascii_lowercase();
    let length: usize = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length: "))
        .map_or(0, |v| v.parse().unwrap());
    while data.len() < split + length {
        assert_ne!(stream.read_buf(&mut data).await.unwrap(), 0, "closed early");
    }
    let line = String::from_utf8_lossy(&data).lines().next().unwrap().to_string();
    Request { line, head, body: data.split_off(split) }
}

pub fn config(node_url: String) -> ClientConfig {
    ClientConfig {
        node_url,
        timeout: Duration::from_secs(5),
        expected_network: Some("testnet".into()),
        expected_node_id: Some("n1".into()),
    }
}

pub fn client(node_url: String) -> OgmaraClient {
    OgmaraClient::new(config(node_url))
    .unwrap()
    .with_signer(WalletSigner::from_private_key(&[7; 32]).unwrap())
}
