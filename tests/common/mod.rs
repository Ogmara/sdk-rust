//! A minimal local node: answers what the test tells it to and records requests.
#![allow(dead_code)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use ogmara_sdk::{ClientConfig, OgmaraClient, WalletSigner};
pub use rmpv::Value as Mp;
use serde_json::{json, Value};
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

pub fn field<'a>(map: &'a Mp, name: &str) -> &'a Mp {
    map.as_map().unwrap().iter().find(|(k, _)| k.as_str() == Some(name)).map(|(_, v)| v).unwrap_or(&Mp::Nil)
}

pub fn text(value: &Mp) -> String {
    value.as_str().unwrap().into()
}

pub fn bytes(value: &Mp) -> &[u8] {
    value.as_slice().expect("bytes must be sent as bin")
}

pub fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// An envelope that a node received.
#[derive(Clone)]
pub struct Posted {
    pub kind: String,
    pub author: String,
    pub msg_id: String,
    pub timestamp: u64,
    pub payload: Mp,
    raw_payload: Vec<u8>,
    signature: Vec<u8>,
}

impl Posted {
    pub fn read(body: &[u8]) -> Self {
        let envelope = rmpv::decode::read_value(&mut &body[..]).unwrap();
        // Bindings are maps, everything else has the fields by position.
        let get = |at: usize, name: &str| match &envelope {
            Mp::Array(fields) => fields[at].clone(),
            map => field(map, name).clone(),
        };
        let raw = |value: Mp| -> Vec<u8> {
            value.as_slice().map(<[u8]>::to_vec).unwrap_or_else(|| {
                value.as_array().unwrap().iter().map(|b| b.as_u64().unwrap() as u8).collect()
            })
        };
        let raw_payload = raw(get(6, "payload"));
        Self {
            kind: text(&get(1, "msg_type")),
            msg_id: hex::encode(raw(get(2, "msg_id"))),
            author: text(&get(3, "author")),
            timestamp: get(4, "timestamp").as_u64().unwrap(),
            payload: rmpv::decode::read_value(&mut &raw_payload[..]).unwrap(),
            signature: raw(get(7, "signature")),
            raw_payload,
        }
    }

    pub fn number(&self, name: &str) -> u64 {
        field(&self.payload, name).as_u64().unwrap()
    }

    pub fn text(&self, name: &str) -> String {
        text(field(&self.payload, name))
    }

    pub fn hex(&self, name: &str) -> String {
        hex::encode(bytes(field(&self.payload, name)))
    }

    /// A `DeviceEncBinding` in the node's list of devices.
    pub fn device_row(&self) -> Value {
        let (ts, signature) = (self.timestamp, b64(&self.signature));
        let mut row = json!({ "enc_pub": self.text("enc_pub"), "device_id": self.text("device_id"),
            "created_at": ts, "ts": ts, "bound": true, "wallet_signature": signature, "claim_version": 1 });
        if let Some(kem) = field(&self.payload, "kem_pub").as_str() {
            let kem = json!({ "claim_version": 2, "kem_alg": 1, "kem_pub": kem, "kem_ts": ts, "kem_bound": true,
                "kem_wallet_signature": signature });
            row.as_object_mut().unwrap().extend(kem.as_object().unwrap().clone());
        }
        row
    }

    /// A `ChannelKeyEnvelope` as the node hands it out. `body`: the whole envelope.
    pub fn key_row(&self, body: &[u8]) -> Value {
        json!({ "eph_pub": self.hex("eph_pub"), "nonce": self.hex("nonce"), "wrapped": self.hex("wrapped"),
            "epoch": self.number("epoch"), "key_ts": self.number("key_ts"),
            "wrap_alg": field(&self.payload, "wrap_alg").as_u64(),
            "kem_ct": field(&self.payload, "kem_ct").as_slice().map(hex::encode), "signed_envelope": b64(body) })
    }

    pub fn message(&self) -> Value {
        json!({ "version": 2, "msg_type": self.kind, "msg_id": self.msg_id, "author": self.author,
            "timestamp": self.timestamp, "lamport_ts": 0, "payload": self.raw_payload, "signature": self.signature })
    }
}

/// A node that answers every request with `answer`.
pub async fn serve(answer: impl Fn(&Request) -> (u16, Value) + Clone + Send + 'static) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let answer = answer.clone();
            tokio::spawn(async move {
                let request = read_request(&mut stream).await;
                let (status, body) = answer(&request);
                let body = body.as_str().map(Into::into).unwrap_or_else(|| body.to_string());
                let head = format!("HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", body.len());
                stream.write_all((head + &body).as_bytes()).await.unwrap();
            });
        }
    });
    url
}

/// The key vaults that a node has of one wallet.
#[derive(Default, Clone)]
pub struct Vaults {
    pub v1: Option<Value>,
    pub v2: Option<Value>,
    /// How many were received.
    pub written: usize,
    /// Accepts new ones without keeping them.
    pub forgetful: bool,
}

impl Vaults {
    pub fn get(&self, second: bool) -> (u16, Value) {
        match if second { &self.v2 } else { &self.v1 } {
            Some(vault) => (200, vault.clone()),
            None if second => (404, json!({ "error": "not_found", "dm_sync_head": "unknown" })),
            None => (404, "no key vault found".into()),
        }
    }

    pub fn receive(&mut self, posted: &Posted) {
        self.written += 1;
        if self.forgetful {
            return;
        }
        let get = |name| bytes(field(&posted.payload, name)).to_vec();
        let mut vault = json!({ "nonce": get("nonce"), "encrypted_vault": get("encrypted_vault"),
            "format_version": posted.number("format_version") });
        if posted.kind == "KeyVaultSyncV2" {
            vault["header"] = get("header").into();
            self.v2 = Some(vault);
        } else {
            self.v1 = Some(vault);
        }
    }
}
