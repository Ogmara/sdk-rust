//! Encrypted direct messages against a simulated node that keeps keys and
//! messages like l2-node does, or misbehaves on request.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use ogmara_sdk::*;
use serde_json::{json, Value};

mod common;
use common::*;

const ACTIVATION: u64 = 1_799_366_400_000;

#[derive(Default)]
struct Node {
    /// Published devices by wallet.
    devices: HashMap<String, Vec<Value>>,
    /// First key by (scope, author, target, device, epoch).
    keys: HashMap<(String, String, String, String, u64), Value>,
    /// Newest last.
    messages: Vec<Value>,
    /// Number of key envelopes received.
    delivered: usize,
    /// Refuses the key envelope with this number.
    fail_at: Option<usize>,
    /// Leaves out the evidence for keys.
    no_proof: bool,
    /// No post-quantum keys.
    old: bool,
    activation: Option<u64>,
    vaults: Vaults,
}

type Shared = Arc<Mutex<Node>>;

impl Node {
    fn answer(&mut self, request: &Request) -> (u16, Value) {
        let mut line = request.line.split(' ');
        let (method, target) = (line.next().unwrap(), line.next().unwrap());
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let query: HashMap<_, _> = query.split('&').filter_map(|p| p.split_once('=')).collect();
        let parts: Vec<_> = path.trim_start_matches("/api/v1/").split('/').collect();
        let caller = request.head.lines().find_map(|l| l.strip_prefix("x-ogmara-address: "));
        match (method, parts.as_slice()) {
            ("GET", ["health"]) => {
                let features = if self.old { vec![] } else { vec!["pq_kem_v1", "key_vault_v2"] };
                (200, json!({ "status": "ok", "version": "0", "peers": 0, "node_id": "n1", "network": "testnet",
                    "features": features, "pq_kem_activation_ms": self.activation.unwrap_or(ACTIVATION) }))
            }
            ("GET", ["users", who, "enc-keys"]) => {
                (200, json!({ "address": who, "keys": self.devices.get(*who).cloned().unwrap_or_default() }))
            }
            ("GET", ["dm", _, "messages"]) => (200, json!({ "messages": self.messages, "has_more": false })),
            ("GET", ["keys", scope, "max-epoch"]) => {
                let own = self.keys.keys().filter(|k| k.0 == *scope && k.1 == caller.unwrap() && k.2 == caller.unwrap());
                (200, json!({ "max_epoch": own.map(|k| k.4).max() }))
            }
            ("GET", ["keys", scope]) => {
                let epoch: Option<u64> = query.get("epoch").map(|e| e.parse().unwrap());
                let found = self.keys.iter().filter(|(k, _)| {
                    k.0 == *scope && k.1 == query["author"] && k.2 == caller.unwrap() && k.3 == query["device_id"]
                        && epoch.is_none_or(|e| e == k.4)
                });
                let Some((name, row)) = found.max_by_key(|(k, _)| k.4) else {
                    return (200, json!({ "epoch": null, "envelope": null }));
                };
                let mut row = row.clone();
                if self.no_proof {
                    row["signed_envelope"] = Value::Null;
                }
                (200, json!({ "epoch": name.4, "envelope": row }))
            }
            ("GET", ["key-vault"]) => self.vaults.get(false),
            ("GET", ["key-vault-v2"]) => self.vaults.get(true),
            ("POST", _) => self.receive(&request.body),
            _ => (404, json!({})),
        }
    }

    fn receive(&mut self, body: &[u8]) -> (u16, Value) {
        let posted = Posted::read(body);
        let Posted { kind, author, timestamp, payload, .. } = posted.clone();
        match kind.as_str() {
            "DeviceEncBinding" => self.devices.entry(author).or_default().push(posted.device_row()),
            "DeviceEncRevoke" => {
                let key = text(field(&payload, "enc_pub"));
                self.devices.get_mut(&author).unwrap().retain(|row| row["enc_pub"] != key);
            }
            "ChannelKeyEnvelope" => {
                self.delivered += 1;
                if self.fail_at == Some(self.delivered) {
                    return (500, json!({}));
                }
                let name = (
                    hex::encode(bytes(field(&payload, "key_scope"))),
                    author,
                    text(field(&payload, "target")),
                    text(field(&payload, "device_id")),
                    field(&payload, "epoch").as_u64().unwrap(),
                );
                assert!(field(&payload, "key_ts").as_u64().unwrap() <= timestamp);
                let status = if self.keys.contains_key(&name) { "already_present" } else { "stored" };
                self.keys.entry(name).or_insert(posted.key_row(body));
                return (200, json!({ "msg_id": "00", "key_status": status }));
            }
            "KeyVaultSync" | "KeyVaultSyncV2" => self.vaults.receive(&posted),
            _ => self.messages.push(posted.message()),
        }
        (200, json!({ "msg_id": "00" }))
    }
}

async fn start() -> (String, Shared) {
    let node = Shared::default();
    let shared = node.clone();
    (serve(move |request| shared.lock().unwrap().answer(request)).await, node)
}

struct User {
    client: OgmaraClient,
    keys: DeviceKeys,
    dms: DirectMessages,
    address: String,
}

impl User {
    /// With published keys.
    async fn new(url: &str, seed: u8) -> Self {
        let user = Self::unpublished(url, seed);
        assert!(matches!(user.client.publish_device_keys(&user.keys).await.unwrap(), DeviceKeysStatus::Published));
        user
    }

    fn unpublished(url: &str, seed: u8) -> Self {
        let signer = WalletSigner::from_private_key(&[seed; 32]).unwrap();
        let (keys, address) = (DeviceKeys::generate(&signer), signer.address().to_string());
        let client = OgmaraClient::new(config(url.into())).unwrap().with_signer(signer);
        let dms = DirectMessages::new(&client, keys.clone()).unwrap();
        Self { client, keys, dms, address }
    }

    async fn send(&self, to: &User, text: &str) -> Result<Value, SdkError> {
        self.dms.send(&self.client, &to.address, &text.into()).await
    }

    async fn read(&self, with: &User) -> Vec<MessageBody> {
        let messages = self.dms.messages(&self.client, &with.address, None, 50).await.unwrap();
        messages.into_iter().map(|m| m.body).collect()
    }
}

fn says(text: &str) -> MessageBody {
    MessageBody::Content { content: text.into(), verified: true }
}

fn epochs(node: &Shared) -> Vec<u64> {
    let mut epochs: Vec<_> = node.lock().unwrap().keys.keys().map(|k| k.4).collect();
    epochs.sort();
    epochs.dedup();
    epochs
}

#[tokio::test]
async fn both_sides_read_everything_also_after_a_restart() {
    let (url, node) = start().await;
    let (a, b) = (User::new(&url, 1).await, User::new(&url, 2).await);
    a.send(&b, "one").await.unwrap();
    b.send(&a, "two").await.unwrap();
    a.send(&b, "three").await.unwrap();
    let all = [says("one"), says("two"), says("three")];
    assert_eq!(a.read(&b).await, all);
    assert_eq!(b.read(&a).await, all);
    assert_eq!(epochs(&node), [1, 2], "one key for each side");

    // Without its state the device finds its key on the node ...
    let again = DirectMessages::new(&a.client, DeviceKeys::from_bytes(&a.keys.to_bytes()).unwrap()).unwrap();
    again.send(&a.client, &b.address, &"four".into()).await.unwrap();
    assert_eq!(epochs(&node), [1, 2]);
    // ... and with it, it needs none there.
    let restored = DirectMessages::restore(&a.client, a.keys.clone(), &again.export().unwrap()).unwrap();
    node.lock().unwrap().keys.clear();
    restored.send(&a.client, &b.address, &"five".into()).await.unwrap();
    assert_eq!(b.read(&a).await[3..], [says("four"), says("five")]);
    assert!(DirectMessages::restore(&b.client, b.keys.clone(), &again.export().unwrap()).is_err());
    assert!(DirectMessages::restore(&a.client, a.keys.clone(), b"x").is_err());
}

#[tokio::test]
async fn the_node_sees_nothing_of_the_content() {
    let (url, node) = start().await;
    let (a, b) = (User::new(&url, 1).await, User::new(&url, 2).await);
    let file = media::encrypt_file(b"file").unwrap();
    let content = MessageContent {
        text: "secret-text".into(),
        reply_to: Some([9; 32]),
        media: vec![media::MediaDescriptor {
            cid: "bafy".into(),
            size: 4,
            mime: "image/png".into(),
            name: Some("secret.png".into()),
            key: file.key,
            nonce: file.nonce,
            tcid: Some("bafythumb".into()),
            tnonce: Some([3; 24]),
        }],
    };
    a.dms.send(&a.client, &b.address, &content).await.unwrap();
    assert_eq!(b.read(&a).await, [MessageBody::Content { content: content.clone(), verified: true }]);
    let shown = format!("{content:?} {:?}", a.keys);
    assert!(!shown.contains("key: ") && !shown.contains("nonce"), "{shown}");

    let payload: Vec<u8> = serde_json::from_value(node.lock().unwrap().messages[0]["payload"].clone()).unwrap();
    let payload = rmpv::decode::read_value(&mut &payload[..]).unwrap();
    let names: Vec<_> = payload.as_map().unwrap().iter().map(|(k, _)| k.as_str().unwrap()).collect();
    assert_eq!(names, ["recipient", "conversation_id", "content", "nonce", "key_epoch", "reply_to", "attachments"]);
    assert!(field(&payload, "reply_to").is_nil());
    let attachment = &field(&payload, "attachments").as_array().unwrap()[0];
    assert_eq!(text(field(attachment, "mime_type")), "application/octet-stream");
    assert!(field(attachment, "filename").is_nil() && field(attachment, "thumbnail_cid").is_nil());
    assert_eq!(bytes(field(&payload, "conversation_id")), dm::conversation_id(&b.address, &a.address));
}

#[tokio::test]
async fn an_edited_message_is_read_like_any_other() {
    let (url, node) = start().await;
    let (a, b) = (User::new(&url, 1).await, User::new(&url, 2).await);
    a.send(&b, "old").await.unwrap();
    a.dms.edit(&a.client, &b.address, &[5; 32], &"new".into()).await.unwrap();
    // The live event.
    assert_eq!(b.read(&a).await[1], says("new"));

    // Stored, the node writes the fields of the edit into the message, with the
    // bytes as arrays.
    {
        let mut node = node.lock().unwrap();
        let edit: Vec<u8> = serde_json::from_value(node.messages[1]["payload"].clone()).unwrap();
        let edit = rmpv::decode::read_value(&mut &edit[..]).unwrap();
        assert_eq!(text(field(&edit, "content")), "");
        let numbers = |name| Mp::Array(bytes(field(&edit, name)).iter().map(|b| Mp::from(*b)).collect());
        let id = dm::conversation_id(&b.address, &a.address);
        let projected = Mp::Map(vec![
            ("recipient".into(), b.address.as_str().into()),
            ("conversation_id".into(), Mp::Array(id.iter().map(|b| Mp::from(*b)).collect())),
            ("content".into(), numbers("enc_content")),
            ("nonce".into(), numbers("enc_nonce")),
            ("key_epoch".into(), field(&edit, "key_epoch").clone()),
        ]);
        let mut payload = Vec::new();
        rmpv::encode::write_value(&mut payload, &projected).unwrap();
        node.messages[0]["payload"] = json!(payload);
        node.messages[1]["deleted"] = json!(true);
        node.messages[1]["payload"] = json!(null);
    }
    assert_eq!(b.read(&a).await, [says("new"), MessageBody::Deleted]);
}

#[tokio::test]
async fn new_devices_get_the_current_key() {
    let (url, _node) = start().await;
    let (a, b) = (User::new(&url, 1).await, User::new(&url, 2).await);
    a.send(&b, "one").await.unwrap();
    // The same wallet on another device.
    let b2 = User::new(&url, 2).await;
    assert_eq!(b2.read(&a).await, [MessageBody::KeyMissing]);
    // Not yet: it looks for new devices only every 10 seconds.
    a.dms.share_key(&a.client, &b.address).await.unwrap();
    let a = DirectMessages::restore(&a.client, a.keys.clone(), &a.dms.export().unwrap()).map(|dms| User { dms, ..a }).unwrap();
    a.dms.share_key(&a.client, &b.address).await.unwrap();
    let b2 = User { dms: DirectMessages::new(&b2.client, b2.keys.clone()).unwrap(), ..b2 };
    assert_eq!(b2.read(&a).await, [says("one")]);
}

#[tokio::test]
async fn a_device_that_lost_its_keys_gets_a_new_one() {
    let (url, node) = start().await;
    let (a, mut b) = (User::new(&url, 1).await, User::new(&url, 2).await);
    a.send(&b, "one").await.unwrap();
    let mut bytes = DeviceKeys::generate(&WalletSigner::from_private_key(&[9; 32]).unwrap()).to_bytes();
    bytes[1..33].copy_from_slice(&b.keys.to_bytes()[1..33]);
    b.keys = DeviceKeys::from_bytes(&bytes).unwrap();
    b.dms = DirectMessages::new(&b.client, b.keys.clone()).unwrap();
    assert!(matches!(b.client.publish_device_keys(&b.keys).await.unwrap(), DeviceKeysStatus::Published));
    // Also after a restart of A, which then does not know who has the key.
    let restored = DirectMessages::restore(&a.client, a.keys.clone(), &a.dms.export().unwrap()).unwrap();
    let a = User { dms: restored, ..a };
    a.send(&b, "two").await.unwrap();
    a.send(&b, "three").await.unwrap();
    assert_eq!(epochs(&node), [1, 2]);
    assert_eq!(b.read(&a).await, [MessageBody::Unreadable, says("two"), says("three")]);
    assert_eq!(b.read(&a).await[0], MessageBody::Unreadable);
}

#[tokio::test]
async fn nobody_can_write_in_the_name_of_this_wallet() {
    let (url, node) = start().await;
    let (a, b) = (User::new(&url, 1).await, User::new(&url, 2).await);
    a.send(&b, "one").await.unwrap();
    assert_eq!(a.read(&b).await, [says("one")]);
    // The other side has the key too, but not the signature.
    node.lock().unwrap().messages[0]["timestamp"] = json!(1);
    assert_eq!(a.read(&b).await, [MessageBody::Content { content: "one".into(), verified: false }]);
}

#[tokio::test]
async fn a_failed_delivery_is_finished_later() {
    let (url, node) = start().await;
    let (a, b) = (User::new(&url, 1).await, User::new(&url, 2).await);
    let b2 = User::new(&url, 2).await;
    // The own device and the first device of B get a key, the second does not.
    node.lock().unwrap().fail_at = Some(3);
    assert!(a.send(&b, "lost").await.is_err());
    // The next message delivers what is missing.
    a.send(&b, "one").await.unwrap();
    assert_eq!(epochs(&node), [1]);
    assert_eq!(b.read(&a).await, [says("one")]);
    assert_eq!(b2.read(&a).await, [says("one")]);
}

#[tokio::test]
async fn a_key_the_recipient_cannot_get_is_not_used() {
    let (url, node) = start().await;
    let (a, b) = (User::new(&url, 1).await, User::new(&url, 2).await);
    node.lock().unwrap().fail_at = Some(2);
    assert!(a.send(&b, "lost").await.is_err());
    let devices = node.lock().unwrap().devices.insert(b.address.clone(), vec![]).unwrap();
    assert!(matches!(a.send(&b, "x").await, Err(SdkError::RecipientHasNoKeys)));
    let mut unsigned = devices.clone();
    unsigned[0]["bound"] = json!(false);
    node.lock().unwrap().devices.insert(b.address.clone(), unsigned);
    assert!(matches!(a.send(&b, "x").await, Err(SdkError::RecipientNeedsUpdate)));
    node.lock().unwrap().devices.insert(b.address.clone(), devices);
    a.send(&b, "x").await.unwrap();
    assert_eq!(b.read(&a).await, [says("x")]);
}

#[tokio::test]
async fn two_devices_that_start_at_once_end_with_different_keys() {
    let (url, node) = start().await;
    let (a, a2, b) = (User::new(&url, 1).await, User::new(&url, 1).await, User::new(&url, 2).await);
    let (one, two) = tokio::join!(a.send(&b, "x"), a2.send(&b, "x"));
    assert!(one.is_ok() && two.is_ok(), "{one:?} {two:?}");
    let read = b.read(&a).await;
    assert_eq!(read, [says("x"), says("x")], "{:?}", epochs(&node));
}

#[tokio::test]
async fn parallel_messages_share_one_key() {
    let (url, node) = start().await;
    let (a, b) = (User::new(&url, 1).await, User::new(&url, 2).await);
    let sent = tokio::join!(a.send(&b, "x"), a.send(&b, "x"), a.send(&b, "x"));
    assert!(sent.0.is_ok() && sent.1.is_ok() && sent.2.is_ok());
    assert_eq!(epochs(&node), [1]);
    a.dms.renew_key(&a.client, &b.address).await.unwrap();
    a.send(&b, "y").await.unwrap();
    assert_eq!(epochs(&node), [1, 2]);
    assert_eq!(b.read(&a).await[3], says("y"));
}

#[tokio::test]
async fn says_why_a_recipient_cannot_be_reached() {
    let (url, node) = start().await;
    let (a, b) = (User::new(&url, 1).await, User::unpublished(&url, 2));
    assert!(matches!(a.send(&b, "x").await, Err(SdkError::RecipientHasNoKeys)));
    b.client.publish_device_keys(&b.keys).await.map(|_| ()).unwrap();
    // Without the signature of the wallet it could be a key of the node.
    let good = node.lock().unwrap().devices[&b.address].clone();
    for (name, value) in [("bound", json!(false)), ("revoked", json!(true)), ("ts", json!(5)), ("device_id", json!("ab".repeat(32)))] {
        node.lock().unwrap().devices.get_mut(&b.address).unwrap()[0][name] = value;
        assert!(matches!(a.send(&b, "x").await, Err(SdkError::RecipientNeedsUpdate)), "{name}");
        node.lock().unwrap().devices.insert(b.address.clone(), good.clone());
    }
    assert!(epochs(&node).is_empty(), "nothing was delivered");
    a.send(&b, "x").await.unwrap();

    let long = MessageContent::from("x".repeat(dm::MAX_DM_CONTENT));
    for (to, content) in [(&a.address, &"x".into()), (&"klv1x".to_string(), &"x".into()), (&b.address, &"".into()), (&b.address, &long)] {
        assert!(matches!(a.dms.send(&a.client, to, content).await, Err(SdkError::InvalidInput(_))));
    }
    assert!(matches!(b.dms.send(&a.client, &b.address, &"x".into()).await, Err(SdkError::InvalidInput(_))));
}

#[tokio::test]
async fn wraps_post_quantum_wherever_possible() {
    let (url, node) = start().await;
    let (a, b) = (User::new(&url, 1).await, User::new(&url, 2).await);
    a.send(&b, "x").await.unwrap();
    assert!(node.lock().unwrap().keys.values().all(|k| k["wrap_alg"] == 1));

    // An old node and a device without such a key still work until the deadline.
    node.lock().unwrap().old = true;
    let c = User::new(&url, 3).await;
    a.send(&c, "y").await.unwrap();
    assert!(node.lock().unwrap().keys.iter().filter(|(k, _)| k.2 == c.address).all(|(_, k)| k["wrap_alg"].is_null()));
    assert_eq!(c.read(&a).await[1], says("y"));

    node.lock().unwrap().activation = Some(1);
    a.dms.renew_key(&a.client, &c.address).await.unwrap_err();
}

#[tokio::test]
async fn a_hostile_node_cannot_plant_keys() {
    let (url, node) = start().await;
    let (a, b) = (User::new(&url, 1).await, User::new(&url, 2).await);
    a.send(&b, "one").await.unwrap();

    // Without evidence it is readable, but marked, and never used for sending.
    node.lock().unwrap().no_proof = true;
    assert_eq!(b.read(&a).await, [MessageBody::Content { content: "one".into(), verified: false }]);
    let restarted = DirectMessages::new(&a.client, a.keys.clone()).unwrap();
    restarted.send(&a.client, &b.address, &"two".into()).await.unwrap();
    assert_eq!(epochs(&node), [1, 2], "a key of its own");
    node.lock().unwrap().no_proof = false;

    // A key that B made is no key of A.
    {
        let mut node = node.lock().unwrap();
        let scope = hex::encode(dm::conversation_id(&a.address, &b.address));
        let row = node.keys.iter().find(|(k, _)| k.2 == b.address && k.4 == 2).unwrap().1.clone();
        node.keys.insert((scope, b.address.clone(), b.address.clone(), b.keys.device_id(), 2), row);
        let mut forged = node.messages[1].clone();
        forged["author"] = json!(b.address);
        node.messages = vec![forged];
    }
    // The payload names B as the recipient, so B cannot be the author.
    assert_eq!(b.read(&a).await, [MessageBody::Unreadable]);
}

#[tokio::test]
async fn publishing_replaces_only_keys_of_the_same_device() {
    let (url, node) = start().await;
    let a = User::new(&url, 1).await;
    let other = User::new(&url, 1).await;
    assert!(matches!(a.client.publish_device_keys(&a.keys).await.unwrap(), DeviceKeysStatus::AlreadyPublished));
    assert_eq!(node.lock().unwrap().devices[&a.address].len(), 2);

    // Same device ID, new secrets.
    let mut renewed = other.keys.to_bytes().to_vec();
    renewed[1..33].copy_from_slice(&a.keys.to_bytes()[1..33]);
    let renewed = DeviceKeys::from_bytes(&renewed).unwrap();
    node.lock().unwrap().devices.get_mut(&a.address).unwrap().pop();
    assert!(matches!(a.client.publish_device_keys(&renewed).await.unwrap(), DeviceKeysStatus::Published));
    let rows = node.lock().unwrap().devices[&a.address].clone();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["enc_pub"], renewed.enc_public_key());

    // Same X25519 key with another post-quantum key.
    let mut mixed = renewed.to_bytes().to_vec();
    mixed[70] ^= 1;
    let mixed = DeviceKeys::from_bytes(&mixed).unwrap();
    assert!(matches!(a.client.publish_device_keys(&mixed).await, Err(SdkError::InvalidInput(_))));
    assert!(DeviceKeys::from_bytes(&mixed.to_bytes()[1..]).is_err());
}

#[tokio::test]
async fn a_device_needs_the_signature_of_its_wallet() {
    let (url, node) = start().await;
    let wallet = WalletSigner::from_private_key(&[1; 32]).unwrap();
    let device = WalletSigner::from_device_key(&[4; 32], wallet.address()).unwrap();
    let keys = DeviceKeys::generate(&device);
    assert_eq!(keys.device_id(), hex::encode(device.public_key().as_bytes()));
    let client = OgmaraClient::new(config(url.clone())).unwrap().with_signer(device);
    let DeviceKeysStatus::NeedsWalletSignature(request) = client.publish_device_keys(&keys).await.unwrap() else {
        panic!("published without the wallet");
    };
    assert!(request.text().starts_with("ogmara-enc-bind-v2:testnet:"));
    assert!(client.publish_signed_device_keys(&request, &"00".repeat(64)).await.is_err());
    assert!(node.lock().unwrap().devices.is_empty());
    let foreign = DeviceKeys::generate(&wallet);
    assert!(matches!(DirectMessages::new(&client, foreign), Err(SdkError::InvalidInput(_))));
    assert!(client.revoke_enc_key(&keys.enc_public_key()).await.is_err());
}

#[tokio::test]
async fn a_new_device_reads_old_messages_with_the_vault() {
    let (url, node) = start().await;
    let (a, b) = (User::new(&url, 1).await, User::new(&url, 2).await);
    a.send(&b, "one").await.unwrap();
    b.send(&a, "two").await.unwrap();
    assert_eq!(a.read(&b).await.len(), 2);
    let vault = KeyVault::unlock(&WalletSigner::from_private_key(&[1; 32]).unwrap()).unwrap();
    let channels = EncryptedChannels::new(&a.client, a.keys.clone()).unwrap();
    let nothing = vault.back_up(&a.client, &a.dms, &channels).await.unwrap();
    assert!(!nothing.is_stored() && node.lock().unwrap().vaults.written == 0);
    assert_eq!(vault.create(&a.client, &a.dms, &channels).await.unwrap().new_keys, 2);

    // The old device is gone, with all that the node had for it.
    node.lock().unwrap().keys.clear();
    let c = User::new(&url, 1).await;
    assert_eq!(c.read(&b).await, [MessageBody::KeyMissing, MessageBody::KeyMissing]);
    let channels = EncryptedChannels::new(&c.client, c.keys.clone()).unwrap();
    assert_eq!(vault.restore(&c.client, &c.dms, &channels).await.unwrap().new_keys, 2);
    assert_eq!(vault.restore(&c.client, &c.dms, &channels).await.unwrap().new_keys, 0);
    let read = |text: &str| MessageBody::Content { content: text.into(), verified: false };
    assert_eq!(c.read(&b).await, [read("one"), read("two")]);
    // Its first own key comes after those from the vault.
    c.send(&b, "three").await.unwrap();
    assert!(epochs(&node).iter().all(|e| *e > 2));
    assert_eq!(b.read(&a).await[2], says("three"));
    assert_eq!(vault.back_up(&c.client, &c.dms, &channels).await.unwrap().new_keys, 1);

    // Also the stored state has what came from the vault.
    let again = DirectMessages::restore(&c.client, c.keys.clone(), &c.dms.export().unwrap()).unwrap();
    node.lock().unwrap().vaults = Vaults::default();
    assert_eq!(vault.create(&c.client, &again, &channels).await.unwrap().new_keys, 3);
}
