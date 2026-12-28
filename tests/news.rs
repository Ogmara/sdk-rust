//! News posting and media upload against a minimal local HTTP server.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use ogmara_sdk::{
    Attachment, BotCommand, ButtonRow, ChatMessage, ClientConfig, MessageButton, MessageType, NewsPost,
    OgmaraClient, Registry, SdkError, WalletSigner,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct Request {
    line: String,
    head: String,
    body: Vec<u8>,
}

type Requests = Arc<Mutex<Vec<Request>>>;

/// The node's `Envelope` (l2-node/src/messages/envelope.rs), field for field.
/// The type name is checked as text because that is what selects the variant.
#[derive(Debug, serde::Deserialize)]
struct NodeEnvelope {
    version: u8,
    msg_type: String,
    msg_id: [u8; 32],
    author: String,
    timestamp: u64,
    lamport_ts: u64,
    payload: Vec<u8>,
    signature: Vec<u8>,
    relay_path: Vec<String>,
}

/// Status 0: read the request, then hang up without an answer.
const NO_ANSWER: (u16, &str) = (0, "");

/// Status 1: send the body endlessly in chunks, without a Content-Length.
const ENDLESS: (u16, &str) = (1, "");

async fn node(network: &'static str, answers: Vec<(u16, &'static str)>) -> (String, Requests) {
    node_with_ids(network, vec!["n1"], answers).await
}

/// Answers `/health` as `network` with the next of `ids` (the last one stays),
/// and every other request with the next entry of `answers`.
async fn node_with_ids(
    network: &'static str,
    ids: Vec<&'static str>,
    answers: Vec<(u16, &'static str)>,
) -> (String, Requests) {
    node_on(ids.into_iter().map(|id| (id, network)).collect(), answers).await
}

/// Like [`node_with_ids`], with a network for every ID.
async fn node_on(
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

async fn read_request(stream: &mut TcpStream) -> Request {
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

fn config(node_url: String) -> ClientConfig {
    ClientConfig {
        node_url,
        timeout: Duration::from_secs(5),
        expected_network: Some("testnet".into()),
        expected_node_id: Some("n1".into()),
    }
}

fn client(node_url: String) -> OgmaraClient {
    OgmaraClient::new(config(node_url))
    .unwrap()
    .with_signer(WalletSigner::from_private_key(&[7; 32]).unwrap())
}

fn post() -> NewsPost {
    NewsPost {
        title: "Hello".into(),
        content: "First **post**".into(),
        content_rating: Default::default(),
        tags: vec!["klever".into()],
        attachments: Vec::new(),
        visibility: Default::default(),
    }
}

#[tokio::test]
async fn resending_a_stored_envelope_sends_identical_bytes_and_reports_the_duplicate() {
    let (url, seen) = node("testnet", vec![
        (200, r#"{"ok":true,"msg_id":"00"}"#),
        (409, "message already exists"),
    ])
    .await;
    let client = client(url);
    let signed = client.build_news_post(&post()).await.unwrap();
    assert!(seen.lock().unwrap().is_empty(), "building must not send");

    client.send_envelope(&signed.bytes).await.unwrap();
    let again = client.send_envelope(&signed.bytes).await;
    assert!(matches!(again, Err(SdkError::Api { status: 409, .. })), "{again:?}");

    let seen = seen.lock().unwrap();
    assert_eq!(seen[0].line, "POST /api/v1/messages HTTP/1.1");
    assert!(seen[0].head.contains("x-ogmara-auth: "));
    assert_eq!(seen[0].body, signed.bytes);
    assert_eq!(seen[1].body, signed.bytes);

    let envelope: NodeEnvelope = rmp_serde::from_slice(&seen[0].body).unwrap();
    assert_eq!(envelope.msg_type, "NewsPost");
    assert_eq!((envelope.version, envelope.lamport_ts), (2, 0));
    assert!(envelope.relay_path.is_empty());
    assert_eq!(envelope.msg_id, signed.msg_id);
    assert_eq!(envelope.timestamp, signed.timestamp);
    assert_eq!(signed.msg_id_hex().len(), 64);

    // Verifies for testnet, and only for testnet: a node lying about its
    // network cannot turn a testnet post into a mainnet one.
    let signer = WalletSigner::from_private_key(&[7; 32]).unwrap();
    let id = |net| signer.compute_msg_id(net, &envelope.payload, envelope.timestamp);
    assert_eq!(envelope.author, signer.address());
    let signature = |net| signer.sign_envelope(
        net, envelope.version, MessageType::NEWS_POST, &envelope.msg_id, envelope.timestamp, &envelope.payload,
    );
    assert_eq!(id("testnet"), envelope.msg_id);
    assert_eq!(signature("testnet"), envelope.signature);
    assert_ne!(id("mainnet"), envelope.msg_id);
    assert_ne!(signature("mainnet"), envelope.signature);
}

#[tokio::test]
async fn a_lost_answer_is_an_http_error_and_the_same_bytes_can_be_resent() {
    let (url, seen) = node("testnet", vec![NO_ANSWER, (409, "message already exists")]).await;
    let client = client(url);
    let signed = client.build_news_post(&post()).await.unwrap();
    let lost = client.send_envelope(&signed.bytes).await;
    assert!(matches!(lost, Err(SdkError::Http(_))), "{lost:?}");
    let again = client.send_envelope(&signed.bytes).await;
    assert!(matches!(again, Err(SdkError::Api { status: 409, .. })), "{again:?}");
    let seen = seen.lock().unwrap();
    assert_eq!(seen[0].body, seen[1].body);
}

const POW: (u16, &str) = (
    429,
    r#"{"error":"pow_required","address":"klv1x","challenge":{"challenge_id":"c","prefix":"ab","difficulty":8,"expires_at":0}}"#,
);

/// Both requests around the challenge must carry their own nonce, otherwise
/// the node refuses the second one as a replay.
fn assert_signed_anew(seen: &[Request]) {
    assert_eq!(seen.len(), 3);
    assert_eq!(seen[1].line, "POST /api/v1/pow/verify HTTP/1.1");
    assert_eq!(seen[0].line, seen[2].line);
    for header in ["x-ogmara-nonce: ", "x-ogmara-auth: "] {
        let value = |r: &Request| {
            r.head.lines().find_map(|l| l.strip_prefix(header)).unwrap().to_string()
        };
        assert_ne!(value(&seen[0]), value(&seen[2]), "{header}");
    }
}

#[tokio::test]
async fn first_post_of_a_new_wallet_survives_the_proof_of_work() {
    let (url, seen) = node("testnet", vec![
        POW,
        (200, r#"{"ok":true}"#),
        (200, r#"{"ok":true,"msg_id":"00"}"#),
    ])
    .await;
    client(url).post_news(&post()).await.unwrap();
    let seen = seen.lock().unwrap();
    assert_signed_anew(&seen);
    assert_eq!(seen[0].body, seen[2].body, "same post, so the same bytes");
}

#[tokio::test]
async fn first_upload_of_a_new_wallet_survives_the_proof_of_work() {
    let (url, seen) = node("testnet", vec![
        POW,
        (200, r#"{"ok":true}"#),
        (200, r#"{"cid":"bafytest","size":1}"#),
    ])
    .await;
    let result = client(url).upload_media(vec![1], "a.png", "image/png").await.unwrap();
    assert_eq!(result.mime_type, None);
    assert_signed_anew(&seen.lock().unwrap());
}

#[tokio::test]
async fn a_forgotten_wallet_solves_again() {
    let (ok, sent) = ((200, r#"{"ok":true}"#), (200, r#"{"ok":true,"msg_id":"00"}"#));
    let (url, seen) = node("testnet", vec![POW, ok, sent, POW, ok, sent, POW, ok, POW]).await;
    let client = client(url);
    client.post_news(&post()).await.unwrap();
    client.post_news(&post()).await.unwrap();
    // A node that is never satisfied gets one solution per request, no more.
    let result = client.post_news(&post()).await;
    assert!(matches!(result, Err(SdkError::Api { status: 429, .. })), "{result:?}");
    assert_eq!(seen.lock().unwrap().len(), 9);
}

#[test]
fn an_abandoned_proof_of_work_stops() {
    const HARD: (u16, &str) = (
        429,
        r#"{"error":"pow_required","challenge":{"challenge_id":"c","prefix":"ab","difficulty":28}}"#,
    );
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let (url, _) = node("testnet", vec![HARD]).await;
        let client = client(url);
        let posting = tokio::time::timeout(Duration::from_millis(300), client.post_news(&post())).await;
        assert!(posting.is_err(), "difficulty 28 cannot be done in 300 ms");
    });
    // Dropping the runtime waits for blocking tasks, so it would hang here for
    // as long as a forgotten solver keeps going.
    let started = std::time::Instant::now();
    drop(runtime);
    assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
}

#[tokio::test]
async fn a_node_that_changed_its_id_gets_no_further_signature() {
    let list = r#"{"bookmarks":[],"total":0}"#;
    let (url, seen) = node_with_ids("testnet", vec!["n1", "n2"], vec![(200, list), (401, "")]).await;
    let client = client(url);
    client.list_bookmarks(1, 5).await.unwrap();
    let result = client.list_bookmarks(1, 5).await;
    assert!(matches!(result, Err(SdkError::NodeMismatch { .. })), "{result:?}");
    assert_eq!(seen.lock().unwrap().len(), 2, "no further attempt");
    assert!(matches!(client.list_bookmarks(1, 5).await, Err(SdkError::NodeMismatch { .. })));
    assert_eq!(seen.lock().unwrap().len(), 2, "later calls check before they sign");
}

#[tokio::test]
async fn a_401_of_the_same_node_is_final() {
    let (url, seen) = node("testnet", vec![(401, "bad signature")]).await;
    let result = client(url).post_news(&post()).await;
    assert!(matches!(result, Err(SdkError::Api { status: 401, .. })), "{result:?}");
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_node_naming_another_id_gets_no_signature() {
    let (url, seen) = node_with_ids("testnet", vec!["victim"], vec![]).await;
    let config = config(url);
    let signer = WalletSigner::from_private_key(&[7; 32]).unwrap();
    let live = ogmara_sdk::ws::connect(&config, &signer, vec![]).await;
    assert!(matches!(live, Err(SdkError::NodeMismatch { .. })));
    let client = OgmaraClient::new(config).unwrap().with_signer(signer);
    assert!(matches!(client.list_bookmarks(1, 5).await, Err(SdkError::NodeMismatch { .. })));
    assert!(matches!(client.post_news(&post()).await, Err(SdkError::NodeMismatch { .. })));
    assert!(seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn the_registry_is_read_from_the_contract() {
    let ok = |data: &str| -> &'static str {
        format!(r#"{{"data":{{"data":{{"returnData":{data},"returnCode":"Ok"}}}},"error":""}}"#).leak()
    };
    // The key and address of a live testnet node.
    let (rpc, seen) = node("testnet", vec![
        (200, ok(r#"["wyY1ryh8gUX/HzziZPQajR7U9NcA+ajSLf1c/ba4llY=","AQA="]"#)),
        (200, ok(r#"["L2RuczQvZGFya3cwcmxkLm1pbmUubnUvdGNwLzQxNzIwL3AycC8xMkQz"]"#)),
    ])
    .await;
    let nodes = Registry { rpc, contract: "klv1c".into() }.nodes().await.unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].node_id, "4CkwNrEMF6KQukhGuiaA9zUCHivs");
    assert_eq!(nodes[0].endpoint.as_deref(), Some("https://darkw0rld.mine.nu"));
    assert_eq!((nodes[0].peer_id.as_deref(), nodes[0].last_anchor_at), (Some("12D3"), 256));
    let seen = seen.lock().unwrap();
    let body: serde_json::Value = serde_json::from_slice(&seen[0].body).unwrap();
    assert_eq!(body["args"], serde_json::json!(["00", "40"]));
}

#[tokio::test]
async fn connecting_needs_a_network_and_a_registered_or_named_node() {
    let empty = r#"{"data":{"data":{"returnData":null,"returnCode":"Ok"}},"error":""}"#;
    let (rpc, _) = node("testnet", vec![(200, empty), (200, empty)]).await;
    let registry = Registry { rpc, contract: "klv1c".into() };
    let connect = |config| OgmaraClient::connect_with_registry(config, &registry);

    assert!(matches!(connect(ClientConfig::default()).await, Err(SdkError::InvalidInput(_))));
    let any = ClientConfig { expected_node_id: None, ..config(String::new()) };
    assert!(matches!(connect(any).await, Err(SdkError::AllNodesDown)));

    let (url, _) = node("testnet", vec![]).await;
    let unnamed = ClientConfig { expected_node_id: None, ..config(url.clone()) };
    assert!(matches!(connect(unnamed).await, Err(SdkError::InvalidInput(_))));
    assert_eq!(connect(config(url.clone())).await.unwrap().node_id(), Some("n1"));
    let wrong = ClientConfig { expected_node_id: Some("n2".into()), ..config(url) };
    assert!(matches!(connect(wrong).await, Err(SdkError::NodeMismatch { .. })));
}

#[tokio::test]
async fn after_a_401_nothing_is_signed_until_the_node_is_confirmed() {
    // Another server took over the address: 401 for everything, no valid /health.
    let (url, seen) = node_with_ids("testnet", vec!["n1", "not/an/id"], vec![(401, "")]).await;
    let client = client(url);
    assert!(matches!(client.list_bookmarks(1, 5).await, Err(SdkError::Api { status: 401, .. })));
    assert!(matches!(client.list_bookmarks(1, 5).await, Err(SdkError::Protocol(_))));
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_failing_contract_server_is_not_reported_as_unregistered() {
    let list = r#"{"data":{"data":{"returnData":["wyY1ryh8gUX/HzziZPQajR7U9NcA+ajSLf1c/ba4llY=","AQA="],"returnCode":"Ok"}},"error":""}"#;
    for node_url in ["", "https://node.example"] {
        let (rpc, _) = node("testnet", vec![(200, list), (429, "slow down"), (429, "slow down")]).await;
        let registry = Registry { rpc, contract: "klv1c".into() };
        let config = ClientConfig { expected_node_id: None, ..config(node_url.into()) };
        let result = OgmaraClient::connect_with_registry(config, &registry).await.err();
        assert!(matches!(result, Some(SdkError::Api { status: 429, .. })), "{result:?}");
    }
    let refused = r#"{"data":{"data":{"returnData":null,"returnCode":"user error"}},"error":""}"#;
    let (rpc, _) = node("testnet", vec![(200, refused)]).await;
    assert!(matches!(Registry { rpc, contract: "klv1c".into() }.nodes().await, Err(SdkError::Protocol(_))));
}

#[tokio::test]
async fn another_port_or_scheme_does_not_inherit_a_registered_id() {
    let list = r#"{"data":{"data":{"returnData":["wyY1ryh8gUX/HzziZPQajR7U9NcA+ajSLf1c/ba4llY=","AQA="],"returnCode":"Ok"}},"error":""}"#;
    let addresses = r#"{"data":{"data":{"returnData":["L2RuczQvZGFya3cwcmxkLm1pbmUubnUvdGNwLzQxNzIwL3AycC8xMkQz"],"returnCode":"Ok"}},"error":""}"#;
    for node_url in ["http://darkw0rld.mine.nu", "https://darkw0rld.mine.nu:8080"] {
        let (rpc, _) = node("testnet", vec![(200, list), (200, addresses)]).await;
        let registry = Registry { rpc, contract: "klv1c".into() };
        let config = ClientConfig { expected_node_id: None, ..config(node_url.into()) };
        let result = OgmaraClient::connect_with_registry(config, &registry).await.err();
        assert!(matches!(result, Some(SdkError::InvalidInput(_))), "{result:?}");
    }
}

#[tokio::test]
async fn an_encrypted_upload_is_marked_and_can_be_downloaded() {
    let (url, seen) = node("testnet", vec![
        (200, r#"{"cid":"bafytest","size":4,"mime_type":"application/octet-stream"}"#),
        (200, "data"),
        (404, "media not found"),
    ])
    .await;
    let client = client(url);
    let stored = client.upload_encrypted_media(b"data".to_vec()).await.unwrap();
    assert_eq!(client.download_media(&stored.cid).await.unwrap(), b"data");
    assert!(matches!(client.download_media("bafyother").await, Err(SdkError::Api { status: 404, .. })));
    assert!(matches!(client.download_media("../health").await, Err(SdkError::InvalidInput(_))));
    let seen = seen.lock().unwrap();
    let body = String::from_utf8_lossy(&seen[0].body);
    assert!(body.contains("name=\"encrypted\"\r\n\r\n1\r\n"), "{body}");
    assert_eq!(seen[1].line, "GET /api/v1/media/bafytest HTTP/1.1");
    assert!(!seen[1].head.contains("x-ogmara-auth"));
}

#[tokio::test]
async fn redirects_are_errors_and_never_followed() {
    for status in [301, 302, 307, 308] {
        let (url, seen) = node("testnet", vec![(status, ""), (status, "")]).await;
        let client = client(url);
        let results = [
            client.post_news(&post()).await.map(|_| ()),
            client.upload_media(vec![1], "a.png", "image/png").await.map(|_| ()),
        ];
        for result in results {
            assert!(matches!(result, Err(SdkError::Api { status: s, .. }) if s == status), "{result:?}");
        }
        assert_eq!(seen.lock().unwrap().len(), 2);
    }
}

#[tokio::test]
async fn an_endless_answer_is_cut_off() {
    let (url, _) = node("testnet", vec![ENDLESS]).await;
    let result = client(url).post_news(&post()).await;
    assert!(matches!(result, Err(SdkError::Protocol(_))), "{result:?}");
}

#[tokio::test]
async fn node_text_in_errors_is_short_and_has_no_control_characters() {
    let long: &'static str = Box::leak(format!("a\n\x1b[31m{}", "x".repeat(200_000)).into_boxed_str());
    let (url, _) = node("testnet", vec![(500, long)]).await;
    match client(url).post_news(&post()).await {
        Err(SdkError::Api { status: 500, message }) => {
            assert!(message.chars().count() <= 500);
            assert!(!message.chars().any(char::is_control), "{message:?}");
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn signing_needs_a_configured_network_and_node_id() {
    let full = config("http://127.0.0.1:1".into());
    for config in [
        ClientConfig { expected_network: None, ..full.clone() },
        ClientConfig { expected_node_id: None, ..full },
    ] {
        let client = OgmaraClient::new(config)
            .unwrap()
            .with_signer(WalletSigner::from_private_key(&[7; 32]).unwrap());
        assert!(matches!(client.build_news_post(&post()).await, Err(SdkError::InvalidInput(_))));
        assert!(matches!(client.send_message(1, "hi").await, Err(SdkError::InvalidInput(_))));
        assert!(matches!(client.list_bookmarks(1, 5).await, Err(SdkError::InvalidInput(_))));
    }
}

#[test]
fn node_urls_are_checked_and_normalized() {
    let new = |url: &str| {
        OgmaraClient::new(ClientConfig { node_url: url.into(), ..Default::default() })
    };
    assert_eq!(new("https://node.example/").unwrap().node_url(), "https://node.example");
    assert_eq!(new("HTTP://localhost:1").unwrap().node_url(), "http://localhost:1");
    for bad in [
        "", "node.example", "ftp://node.example", "https://user:pw@node.example",
        "https://node.example/?a=1", "https://node.example/#a",
    ] {
        assert!(matches!(new(bad), Err(SdkError::InvalidInput(_))), "{bad}");
    }
}

#[tokio::test]
async fn a_malformed_cid_is_refused() {
    let (url, _) = node("testnet", vec![(200, r#"{"cid":"../x","size":1}"#)]).await;
    let result = client(url).upload_media(vec![1], "a.png", "image/png").await;
    assert!(matches!(result, Err(SdkError::Protocol(_))), "{result:?}");
}

#[tokio::test]
async fn an_upload_error_reaches_the_caller() {
    let (url, _) = node("testnet", vec![(503, "IPFS not configured")]).await;
    let result = client(url).upload_media(vec![1], "a.png", "image/png").await;
    assert!(matches!(result, Err(SdkError::Api { status: 503, .. })), "{result:?}");
}

/// The apps read fields by name and message IDs as raw bytes. The payload is
/// looked at without the SDK's types, which would read other forms too.
#[tokio::test]
async fn the_apps_can_read_every_message_the_sdk_sends() {
    let ok = (200, r#"{"ok":true}"#);
    let (url, seen) = node("testnet", vec![ok; 13]).await;
    let client = client(url);
    let id = [0xab; 32];
    let author = client.address().unwrap().to_string();
    let button = MessageButton { label: "Go".into(), command: "/go".into() };
    let file = Attachment {
        cid: "bafy".into(), mime_type: "image/png".into(), size_bytes: 3, filename: None, thumbnail_cid: None,
    };
    let bot = BotCommand { name: "c".into(), description: "d".into(), args_hint: None };
    let reply = ChatMessage {
        channel_id: 1, content: "hi".into(), content_rating: Default::default(), reply_to: Some(id), mentions: vec![],
        attachments: vec![file.clone()], enc_content: None, enc_nonce: None, key_epoch: None,
        buttons: vec![ButtonRow { buttons: vec![button] }], via_button: false,
    };

    client.post_news(&NewsPost { attachments: vec![file], ..post() }).await.unwrap();
    client.send_chat_message(&reply).await.unwrap();
    client.send_message(1, "hi").await.unwrap();
    client.press_button(1, &id, &author, "/go").await.unwrap();
    client.edit_message(1, &id, "hi", None).await.unwrap();
    client.react_to_news(&id, "👍", false).await.unwrap();
    client.repost_news(&id, "klv1x", None).await.unwrap();
    client.follow("klv1x").await.unwrap();
    client.unfollow("a/../b?c").await.unwrap();
    client.update_profile(Some("Bot"), None, None, None).await.unwrap();
    client.set_bot_commands(None, vec![bot]).await.unwrap();
    client.mute_user(1, "klv1x", 60, None).await.unwrap();
    client.unmute_user(1, "klv1x").await.unwrap();

    let seen = seen.lock().unwrap();
    assert_eq!(seen[8].line, "DELETE /api/v1/users/a%2F..%2Fb%3Fc/follow HTTP/1.1");
    let sent: Vec<(String, rmpv::Value)> = seen
        .iter()
        .map(|r| {
            let envelope: NodeEnvelope = rmp_serde::from_slice(&r.body).unwrap();
            (envelope.msg_type, rmpv::decode::read_value(&mut &envelope.payload[..]).unwrap())
        })
        .collect();
    let names: Vec<&str> = sent.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, [
        "NewsPost", "ChatMessage", "ChatMessage", "ChatMessage", "ChatEdit", "NewsReaction", "NewsRepost",
        "Follow", "Unfollow", "ProfileUpdate", "ProfileUpdate", "ChannelMute", "ChannelUnmute",
    ]);
    // The complete names, as the node and the apps know them: the node ignores
    // a name it does not know, so a renamed field would get lost silently.
    let keys = |value: &rmpv::Value| -> String {
        let fields = value.as_map().expect("fields by name");
        fields.iter().map(|(key, _)| key.as_str().unwrap()).collect::<Vec<_>>().join(" ")
    };
    let chat_fields = "channel_id content content_rating reply_to mentions attachments enc_content enc_nonce \
                       key_epoch buttons via_button";
    let profile_fields = "display_name avatar_cid bio bot";
    let fields = [
        "title content content_rating tags attachments visibility",
        chat_fields,
        chat_fields,
        chat_fields,
        "target_id channel_id content edited_at title tags attachments buttons enc_content enc_nonce key_epoch",
        "target_id channel_id emoji remove",
        "original_id original_author comment",
        "target",
        "target",
        profile_fields,
        profile_fields,
        "channel_id target_user duration_secs reason",
        "channel_id target_user",
    ];
    for ((name, payload), want) in sent.iter().zip(fields) {
        assert_eq!(keys(payload), want, "{name}");
    }
    assert_eq!(keys(&sent[0].1["attachments"][0]), "cid mime_type size_bytes filename thumbnail_cid");
    assert_eq!(keys(&sent[1].1["buttons"][0]), "buttons");
    assert_eq!(keys(&sent[1].1["buttons"][0]["buttons"][0]), "label command");
    assert_eq!(keys(&sent[10].1["bot"]), "is_bot handle commands");
    assert_eq!(keys(&sent[10].1["bot"]["commands"][0]), "name description args_hint");

    let news = &sent[0].1;
    assert_eq!((news["title"].as_str(), news["content"].as_str()), (Some("Hello"), Some("First **post**")));
    assert_eq!(news["attachments"][0]["cid"].as_str(), Some("bafy"));
    let chat = &sent[1].1;
    assert_eq!(chat["buttons"][0]["buttons"][0]["command"].as_str(), Some("/go"));
    assert_eq!(chat["attachments"][0]["mime_type"].as_str(), Some("image/png"));
    assert_eq!(sent[3].1["via_button"].as_bool(), Some(true));
    assert_eq!(sent[10].1["bot"]["commands"][0]["name"].as_str(), Some("c"));
    for (at, field) in [(1, "reply_to"), (3, "reply_to"), (4, "target_id"), (5, "target_id"), (6, "original_id")] {
        assert_eq!(sent[at].1[field], rmpv::Value::Binary(id.to_vec()), "{} {field}", names[at]);
    }
}

#[tokio::test]
async fn a_payload_without_field_names_is_not_signed() {
    let client = client("http://127.0.0.1:1".into());
    let by_position = rmp_serde::to_vec(&("klv1x", [0u8; 32], "x")).unwrap();
    assert!(matches!(client.send_dm("klv1x", by_position).await, Err(SdkError::InvalidInput(_))));
    assert!(matches!(client.send_dm("klv1x", vec![]).await, Err(SdkError::InvalidInput(_))));
}

#[tokio::test]
async fn paging_goes_into_the_query() {
    let (url, seen) = node("testnet", vec![(200, r#"{"bookmarks":[],"total":0,"page":2}"#)]).await;
    // Only the request matters here, not the shape of the answer.
    let _ = client(url).list_bookmarks(2, 5).await;
    let seen = seen.lock().unwrap();
    assert_eq!(seen[0].line, "GET /api/v1/bookmarks?page=2&limit=5 HTTP/1.1");
}

#[tokio::test]
async fn refuses_a_node_on_another_network_before_signing_or_uploading() {
    let (url, seen) = node("mainnet", vec![]).await;
    let client = client(url);
    let refused = |e| matches!(e, SdkError::NetworkMismatch { .. });
    assert!(refused(client.build_news_post(&post()).await.unwrap_err()));
    assert!(refused(client.post_news(&post()).await.unwrap_err()));
    assert!(refused(client.upload_media(vec![1], "a.png", "image/png").await.unwrap_err()));
    assert!(seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn rejects_bad_input_without_contacting_the_node() {
    // Nothing listens on this address, so any request would be an Http error.
    let client = client("http://127.0.0.1:1".into());
    let bad = NewsPost { content: String::new(), ..post() };
    assert!(matches!(client.build_news_post(&bad).await, Err(SdkError::InvalidInput(_))));
    for mime in ["", "nonsense", "text/html", "image/png\r\nx-evil: 1"] {
        let result = client.upload_media(vec![1], "a.png", mime).await;
        assert!(matches!(result, Err(SdkError::InvalidInput(_))), "{mime:?}: {result:?}");
    }
}

#[tokio::test]
async fn uploads_the_file_as_one_multipart_field() {
    let (url, seen) = node("testnet", vec![
        (200, r#"{"cid":"bafytest","size":4,"mime_type":"image/png"}"#),
    ])
    .await;
    let data = vec![0x89, b'P', 0, 0xFF];
    let result = client(url)
        .upload_media(data.clone(), "a\"\r\nx-evil: 1.png", "image/png")
        .await
        .unwrap();
    assert_eq!((result.cid.as_str(), result.size), ("bafytest", 4));
    assert_eq!(result.mime_type.as_deref(), Some("image/png"));

    let seen = seen.lock().unwrap();
    assert_eq!(seen[0].line, "POST /api/v1/media/upload HTTP/1.1");
    assert!(seen[0].head.contains("content-type: multipart/form-data; boundary="));
    assert!(seen[0].head.contains("x-ogmara-auth: "));
    let body = &seen[0].body;
    let split = body.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let part_head = String::from_utf8(body[..split].to_vec()).unwrap().to_ascii_lowercase();
    assert!(part_head.contains("name=\"file\""), "{part_head}");
    assert_eq!(part_head.matches("content-type: image/png").count(), 1, "{part_head}");
    assert!(!part_head.contains("\r\nx-evil"), "file name must not add headers: {part_head}");
    assert_eq!(&body[split + 4..split + 4 + data.len()], &data[..]);
}

#[tokio::test]
async fn a_node_seen_on_chain_and_in_gossip_is_one_node() {
    let (url, _) = node("testnet", vec![
        (200, r#"{"nodes":[
            {"node_id":"4Ckw","peer_id":"12D3A","api_endpoint":"https://a.example","channels":[],"user_count":1,
             "last_seen":1,"anchor_status":{"verified":true,"level":"active","total_anchors":3}},
            {"node_id":"3Y5B","api_endpoint":null,"channels":[],"user_count":0,"last_seen":1,
             "anchor_status":{"verified":false,"level":"none","total_anchors":0}},
            {"node_id":"2Xoc","peer_id":"12D3C","api_endpoint":null,"channels":[],"user_count":0,"last_seen":1,
             "anchor_status":{"verified":false,"level":"none","total_anchors":3}}],"total":3,"page":1}"#),
        (200, r#"{"self_peer_id":"12D3A","broadcasting":true,"cache_size":2,"cache_cap":4096,"records":[
            {"peer_id":"12D3D","public_url":null,"version":"0.162.1","timestamp":5,"ttl_secs":60,
             "first_heard":1,"last_heard":5,"expires_at":65,"verified_on_chain":true,"anchored":false,"last_anchor_at":null},
            {"peer_id":"12D3A","public_url":"https://b.example","version":"0.162.1","timestamp":5,"ttl_secs":60,
             "first_heard":1,"last_heard":5,"expires_at":65,"verified_on_chain":true,"anchored":true,"last_anchor_at":2}]}"#),
    ])
    .await;
    let nodes = client(url).get_known_nodes(None).await.unwrap();
    assert_eq!(nodes.len(), 4, "{nodes:?}");
    assert_eq!((nodes[0].peer_id.as_str(), nodes[0].trust_score), ("12D3A", 90));
    assert_eq!(nodes[0].url.as_deref(), Some("https://a.example"));
    assert_eq!((nodes[1].peer_id.as_str(), nodes[1].trust_score), ("12D3D", 60), "gossip only, but verified");
    assert_eq!((nodes[2].peer_id.as_str(), nodes[2].trust_score), ("12D3C", 50), "has anchored before");
    assert_eq!((nodes[3].peer_id.as_str(), nodes[3].trust_score), ("3Y5B", 0), "listed, but no proof of registration");
}

#[tokio::test]
async fn a_trailing_slash_does_not_break_the_websocket_path() {
    let (url, seen) = node("testnet", vec![(400, "")]).await;
    let signer = WalletSigner::from_private_key(&[7; 32]).unwrap();
    let result = ogmara_sdk::ws::connect(&config(format!("{url}/")), &signer, vec![]).await;
    assert!(matches!(result, Err(SdkError::WebSocket(_))));
    assert_eq!(seen.lock().unwrap()[0].line, "GET /api/v1/ws HTTP/1.1");
}

#[tokio::test]
async fn message_cursors_cannot_add_query_parameters() {
    let (url, seen) = node("testnet", vec![(200, r#"{"messages":[],"has_more":false}"#)]).await;
    client(url).get_channel_messages(1, 5, Some("a&limit=9"), None).await.unwrap();
    assert_eq!(seen.lock().unwrap()[0].line, "GET /api/v1/channels/1/messages?limit=5&before=a%26limit%3D9 HTTP/1.1");
}

#[tokio::test]
async fn a_node_cannot_change_its_network_during_a_session() {
    let list = r#"{"bookmarks":[],"total":0}"#;
    let (url, _) = node_on(vec![("n1", "testnet"), ("n1", "mainnet")], vec![(200, list), (401, "")]).await;
    let client = client(url);
    client.list_bookmarks(1, 5).await.unwrap();
    let result = client.list_bookmarks(1, 5).await;
    assert!(matches!(result, Err(SdkError::NetworkMismatch { .. })), "{result:?}");
}

#[tokio::test]
async fn an_upload_with_another_size_is_refused() {
    let (url, _) = node("testnet", vec![(200, r#"{"cid":"bafytest","size":2}"#)]).await;
    let result = client(url).upload_media(vec![1], "a.png", "image/png").await;
    assert!(matches!(result, Err(SdkError::Protocol(_))), "{result:?}");
}

#[tokio::test]
async fn json_errors_do_not_quote_the_whole_answer() {
    let long: &'static str = Box::leak(format!(r#"{{"messages":"{}"}}"#, "x".repeat(100_000)).into_boxed_str());
    let (url, _) = node("testnet", vec![(200, long)]).await;
    let error = client(url).get_channel_messages(1, 5, None, None).await.unwrap_err();
    assert!(matches!(error, SdkError::Json(_)) && error.to_string().len() < 600);
}

#[tokio::test]
async fn padded_comments_do_not_make_a_post_unreadable() {
    let envelope = |bytes: usize| format!(
        r#"{{"version":2,"msg_type":"NewsComment","msg_id":"{}","author":"klv1x","timestamp":1,"lamport_ts":0,"payload":[{}],"signature":[1],"relay_path":[]}}"#,
        "ab".repeat(32), vec!["120"; bytes].join(","),
    );
    let comments = vec![envelope(250_000); 6].join(",");
    let answer: &'static str = Box::leak(format!(r#"{{"post":{},"comments":[{comments}]}}"#, envelope(1)).into_boxed_str());
    assert!(answer.len() > 5 * 1024 * 1024);
    let (url, _) = node("testnet", vec![(200, answer)]).await;
    assert_eq!(client(url).get_news_post("ab").await.unwrap().comments.len(), 6);
}
