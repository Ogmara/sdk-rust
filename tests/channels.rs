//! Encrypted channels and invitations against a simulated node that keeps members
//! and keys like l2-node does, or misbehaves on request.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ogmara_sdk::*;
use serde_json::{json, Value};

mod common;
use common::*;

/// The key that the nodes chose for an epoch.
struct Winner {
    key_ts: u64,
    commitment: String,
    settled: bool,
    /// By wallet and device.
    rows: HashMap<(String, String), Value>,
}

#[derive(Default)]
struct Channel {
    kind: u64,
    encrypted: bool,
    creator: String,
    create: Option<String>,
    members: BTreeSet<String>,
    moderators: HashMap<String, String>,
    joins: HashMap<String, String>,
    removals: HashMap<String, Vec<String>>,
    floor: u64,
    keys: BTreeMap<u64, Winner>,
    messages: Vec<Value>,
}

#[derive(Default)]
struct Node {
    /// Published devices by wallet.
    devices: HashMap<String, Vec<Value>>,
    channels: BTreeMap<u64, Channel>,
    notifications: Vec<(String, Value)>,
    /// Channels that are only on another node.
    elsewhere: HashSet<u64>,
    fetched: Vec<Value>,
    /// Claims that there is no key yet.
    denies_keys: bool,
    /// Knows no evidence for members.
    denies_proofs: bool,
    /// Answers that it has no evidence for them.
    lacks_proofs: bool,
    /// Keeps the next key, but the answer gets lost.
    loses_answer: bool,
    /// Has too many questions for keys.
    busy: bool,
    asked_keys: usize,
    recorded_at: Option<u64>,
    vaults: Vaults,
    /// Answers questions for the vault like this.
    vault_error: Option<u16>,
}

type Shared = Arc<Mutex<Node>>;

fn refuse(status: u16, reason: &str) -> (u16, Value) {
    (status, json!({ "error": reason }))
}

impl Node {
    fn answer(&mut self, request: &Request) -> (u16, Value) {
        let mut line = request.line.split(' ');
        let (method, target) = (line.next().unwrap(), line.next().unwrap());
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let query: HashMap<_, _> = query.split('&').filter_map(|p| p.split_once('=')).collect();
        let parts: Vec<_> = path.trim_start_matches("/api/v1/").split('/').collect();
        let caller = request.head.lines().find_map(|l| l.strip_prefix("x-ogmara-address: ")).unwrap_or_default();
        if let ["channels", id, ..] = parts.as_slice() {
            let id: u64 = id.parse().unwrap();
            if self.elsewhere.contains(&id) && parts.get(2) != Some(&"federate") {
                return refuse(404, "channel not found");
            }
        }
        match (method, parts.as_slice()) {
            ("GET", ["health"]) => (200, json!({ "status": "ok", "version": "0", "peers": 0, "node_id": "n1",
                "network": "testnet", "features": ["pq_kem_v1", "key_vault_v2"], "pq_kem_activation_ms": 1_799_366_400_000_u64 })),
            ("GET", ["users", who, "enc-keys"]) => {
                (200, json!({ "address": who, "keys": self.devices.get(*who).cloned().unwrap_or_default() }))
            }
            ("GET", ["notifications"]) => {
                let own = self.notifications.iter().filter(|(to, _)| to == caller).map(|(_, n)| n);
                (200, json!({ "notifications": own.collect::<Vec<_>>() }))
            }
            ("GET", ["channels", id]) => {
                let c = &self.channels[&id.parse().unwrap()];
                let id: u64 = id.parse().unwrap();
                (200, json!({ "channel": { "channel_id": id, "slug": "s", "channel_type": c.kind, "creator": c.creator,
                    "created_at": 1, "member_count": c.members.len(), "encryption_enabled": c.encrypted,
                    "key_epoch_floor": c.floor }, "moderators": c.moderators.keys().collect::<Vec<_>>(),
                    "pinned_messages": [] }))
            }
            ("GET", ["channels", id, "members"]) => {
                let c = &self.channels[&id.parse().unwrap()];
                if !c.members.contains(caller) {
                    return refuse(404, "not found");
                }
                let page: usize = query["page"].parse().unwrap();
                let limit: usize = query["limit"].parse().unwrap();
                let members = c.members.iter().skip((page - 1) * limit).take(limit);
                let members: Vec<_> = members.map(|a| json!({ "address": a, "joined_at": 1, "role": "member" })).collect();
                (200, json!({ "members": members, "total": c.members.len(), "page": page }))
            }
            ("GET", ["channels", id, "key-commitment"]) => {
                let c = &self.channels[&id.parse().unwrap()];
                let Some((epoch, w)) = c.keys.last_key_value().filter(|_| !self.denies_keys) else {
                    return (200, json!({ "epoch": 0, "state": "none" }));
                };
                (200, json!({ "epoch": epoch, "state": "arbitrated", "key_commitment": w.commitment, "key_ts": w.key_ts,
                    "final": w.settled, "finality_ms": 120_000, "recorded_at": self.recorded_at.unwrap_or(w.key_ts) }))
            }
            ("GET", ["channels", id, "moderators", who, "grant"]) => {
                match self.channels[&id.parse().unwrap()].moderators.get(*who) {
                    Some(grant) => (200, json!({ "grant_envelope": grant })),
                    None => refuse(404, "no grant"),
                }
            }
            ("GET", ["channels", id, "messages"]) => {
                (200, json!({ "messages": self.channels[&id.parse().unwrap()].messages, "has_more": false }))
            }
            ("GET", ["key-vault" | "key-vault-v2"]) if self.vault_error.is_some() => refuse(self.vault_error.unwrap(), "x"),
            ("GET", ["key-vault"]) => self.vaults.get(false),
            ("GET", ["key-vault-v2"]) => self.vaults.get(true),
            ("POST", ["channels", _, "member-proofs"]) if self.denies_proofs => refuse(503, "busy"),
            ("POST", ["channels", id, "member-proofs"]) if self.lacks_proofs => {
                let asked: Value = serde_json::from_slice(&request.body).unwrap();
                let members = asked["addresses"].as_array().unwrap().iter();
                let members = members.map(|a| json!({ "address": a, "basis": "unavailable", "reason": "no_join" }));
                (200, json!({ "channel_id": id.parse::<u64>().unwrap(), "channel_create": null,
                    "members": members.collect::<Vec<_>>() }))
            }
            ("POST", ["channels", id, "member-proofs"]) => {
                let c = &self.channels[&id.parse().unwrap()];
                let asked: Value = serde_json::from_slice(&request.body).unwrap();
                let members = asked["addresses"].as_array().unwrap().iter().map(|a| {
                    let who = a.as_str().unwrap();
                    json!({ "address": who, "basis": "invite", "join": c.joins.get(who), "removals": c.removals.get(who) })
                });
                let grants: HashMap<_, _> = c.moderators.iter().map(|(who, grant)| (who, [grant])).collect();
                (200, json!({ "channel_id": id.parse::<u64>().unwrap(), "channel_create": c.create,
                    "members": members.collect::<Vec<_>>(), "moderator_grants": grants, "moderator_removals": {},
                    "device_claims": {} }))
            }
            ("POST", ["channels", id, "federate"]) => {
                let id: u64 = id.parse().unwrap();
                self.fetched.push(serde_json::from_slice(&request.body).unwrap());
                self.elsewhere.remove(&id);
                (200, json!({ "federated": true, "channel_id": id }))
            }
            ("GET", ["keys", _]) => {
                self.asked_keys += 1;
                if self.busy {
                    return refuse(429, "busy");
                }
                let epoch: u64 = query["epoch"].parse().unwrap();
                assert_eq!(query["author"], "", "keys of channels have no author");
                let slot = (caller.to_string(), query["device_id"].to_string());
                let scope = parts[1];
                let row = self.channels.iter().find(|(id, _)| scope_of(**id) == scope);
                let row = row.and_then(|(_, c)| c.keys.get(&epoch)?.rows.get(&slot));
                match row {
                    Some(row) => (200, json!({ "epoch": epoch, "envelope": row })),
                    None => (200, json!({ "epoch": null, "envelope": null })),
                }
            }
            ("POST", _) => self.receive(&request.body),
            _ => refuse(404, "not found"),
        }
    }

    fn receive(&mut self, body: &[u8]) -> (u16, Value) {
        let p = Posted::read(body);
        let (raw, author) = (b64(body), p.author.clone());
        let ok = (200, json!({ "msg_id": p.msg_id }));
        if p.kind == "DeviceEncBinding" {
            self.devices.entry(author).or_default().push(p.device_row());
            return ok;
        }
        if p.kind == "DeviceEncRevoke" {
            let key = p.text("enc_pub");
            self.devices.get_mut(&author).unwrap().retain(|row| row["enc_pub"] != key);
            return ok;
        }
        if p.kind.starts_with("KeyVault") {
            self.vaults.receive(&p);
            return ok;
        }
        let id = p.number("channel_id");
        let channel = self.channels.entry(id).or_default();
        match p.kind.as_str() {
            "ChannelCreate" => {
                *channel = Channel {
                    kind: p.number("channel_type"),
                    encrypted: field(&p.payload, "encryption_enabled").as_bool().unwrap(),
                    creator: author.clone(),
                    create: Some(raw),
                    members: [author].into(),
                    ..Default::default()
                };
            }
            "ChannelInvite" => {
                let invite = json!({ "type": "channel_invite", "from": author, "channel_id": id.to_string(),
                    "timestamp": p.timestamp, "invite_envelope": raw });
                self.notifications.push((p.text("target_user"), invite));
            }
            "ChannelJoin" => {
                if channel.kind == 2 && field(&p.payload, "invite").is_nil() {
                    return refuse(403, "private channel: invite proof required");
                }
                channel.members.insert(author.clone());
                channel.joins.insert(author, raw);
            }
            "ChannelAddModerator" => {
                channel.moderators.insert(p.text("target_user"), raw);
            }
            "ChannelKick" => {
                let who = p.text("target_user");
                channel.members.remove(&who);
                channel.removals.entry(who).or_default().push(raw);
                channel.floor = channel.keys.keys().last().unwrap() + 1;
            }
            "ChannelKeyEnvelope" => {
                assert_eq!(p.hex("key_scope"), scope_of(id));
                if !channel.members.contains(&author) || !channel.members.contains(&p.text("target")) {
                    return refuse(403, "not a member");
                }
                let (epoch, key_ts, commitment) = (p.number("epoch"), p.number("key_ts"), p.hex("key_commitment"));
                if epoch < channel.floor {
                    return refuse(400, "key_epoch_below_floor");
                }
                let mine = (key_ts, commitment.clone());
                let new = || Winner { key_ts, commitment: commitment.clone(), settled: false, rows: HashMap::new() };
                let winner = channel.keys.entry(epoch).or_insert_with(new);
                let chosen = (winner.key_ts, winner.commitment.clone());
                if mine > chosen || mine < chosen && winner.settled {
                    return refuse(409, "key_commitment_conflict");
                }
                if mine < chosen {
                    *winner = new();
                }
                // The first one stays.
                let slot = (p.text("target"), p.text("device_id"));
                let status = if winner.rows.contains_key(&slot) { "already_present" } else { "stored" };
                winner.rows.entry(slot).or_insert_with(|| p.key_row(body));
                if std::mem::take(&mut self.loses_answer) {
                    return refuse(502, "lost");
                }
                return (200, json!({ "msg_id": p.msg_id, "key_status": status }));
            }
            "ChatMessage" => channel.messages.push(p.message()),
            "ChatEdit" => {
                let mut edit = p.message();
                edit["target_msg_id"] = p.hex("target_id").into();
                channel.messages.push(edit);
            }
            other => panic!("{other}"),
        }
        ok
    }
}

fn scope_of(id: u64) -> String {
    use sha3::{Digest, Keccak256};
    hex::encode(Keccak256::new().chain_update("ogmara-channel-scope-v1").chain_update(id.to_be_bytes()).finalize())
}

async fn start() -> (String, Shared) {
    let node = Shared::default();
    let shared = node.clone();
    (serve(move |request| shared.lock().unwrap().answer(request)).await, node)
}

struct User {
    client: OgmaraClient,
    keys: DeviceKeys,
    channels: EncryptedChannels,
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
        let channels = EncryptedChannels::new(&client, keys.clone()).unwrap();
        Self { client, keys, channels, address }
    }

    async fn prepare(&self, channel: u64) -> ChannelKeyStatus {
        self.channels.prepare(&self.client, channel).await.unwrap()
    }

    async fn send(&self, channel: u64, text: &str) -> Result<Value, SdkError> {
        self.channels.send(&self.client, channel, &text.into()).await
    }

    async fn read(&self, channel: u64) -> Vec<MessageBody> {
        let messages = self.channels.messages(&self.client, channel, None, 50).await.unwrap();
        messages.into_iter().map(|m| m.body).collect()
    }

    async fn share(&self, channel: u64) -> KeyShare {
        self.channels.share_key(&self.client, channel).await.unwrap()
    }

    /// Invite `who`, who then joins.
    async fn bring(&self, channel: u64, who: &User) {
        self.client.invite_user(channel, &who.address, None).await.unwrap();
        let invites = who.client.get_invites().await.unwrap();
        who.client.join_with_invite(invites.iter().find(|i| i.channel_id() == channel).unwrap()).await.unwrap();
    }

    fn after_restart(&self) -> EncryptedChannels {
        EncryptedChannels::restore(&self.client, self.keys.clone(), &self.channels.export().unwrap()).unwrap()
    }
}

fn says(text: &str) -> MessageBody {
    MessageBody::Content { content: text.into(), verified: true }
}

fn settle(node: &Shared, channel: u64) {
    let mut node = node.lock().unwrap();
    node.channels.get_mut(&channel).unwrap().keys.values_mut().for_each(|w| w.settled = true);
}

fn epoch(node: &Shared, channel: u64) -> u64 {
    node.lock().unwrap().channels[&channel].keys.keys().last().copied().unwrap_or(0)
}

/// Public channel 7 of `a`, joined by the others.
async fn public_channel(a: &User, others: &[&User]) -> u64 {
    let create = ChannelCreate { channel_id: 7, slug: "open".into(), encrypted: true, ..Default::default() };
    a.client.create_channel(&create).await.unwrap();
    for user in others {
        user.client.join_channel(7).await.unwrap();
    }
    7
}

fn assert_waits<T: std::fmt::Debug>(result: Result<T, SdkError>) {
    assert!(matches!(result, Err(SdkError::ChannelKeyNotReady(ChannelKeyStatus::Settling { .. }))), "{result:?}");
}

#[tokio::test]
async fn members_of_a_private_channel_share_one_key() {
    let (url, node) = start().await;
    let (a, b, c) = (User::new(&url, 1).await, User::new(&url, 2).await, User::new(&url, 3).await);
    let id = a.client.create_private_channel("team", Some("Team"), None).await.unwrap();
    assert!((1 << 32..1 << 53).contains(&id));

    // Alone there is nobody to agree with.
    a.send(id, "first").await.unwrap();
    a.bring(id, &b).await;
    assert_eq!(b.prepare(id).await, ChannelKeyStatus::WaitingForMember);
    assert_eq!(b.read(id).await, [MessageBody::KeyMissing]);
    assert_eq!(a.share(id).await, KeyShare { delivered: 1, remaining: 0 });
    settle(&node, id);
    b.send(id, "second").await.unwrap();

    // Whoever has the key passes it on, not only the creator.
    a.bring(id, &c).await;
    assert_eq!(b.share(id).await, KeyShare { delivered: 1, remaining: 0 });
    let expected = [says("first"), says("second")];
    assert_eq!(c.read(id).await, expected);
    assert_eq!(a.read(id).await, expected);
    assert_eq!(epoch(&node, id), 1);

    // With and without the stored state.
    node.lock().unwrap().channels.get_mut(&id).unwrap().keys.get_mut(&1).unwrap().rows.clear();
    let restored = b.after_restart();
    restored.send(&b.client, id, &"third".into()).await.unwrap();
    assert_eq!(c.read(id).await[2], says("third"));
    let forgetful = EncryptedChannels::new(&b.client, b.keys.clone()).unwrap();
    assert_eq!(forgetful.prepare(&b.client, id).await.unwrap(), ChannelKeyStatus::WaitingForMember);
}

#[tokio::test]
async fn whoever_was_removed_cannot_read_on() {
    let (url, node) = start().await;
    let (a, b, c) = (User::new(&url, 1).await, User::new(&url, 2).await, User::new(&url, 3).await);
    let id = a.client.create_private_channel("team", None, None).await.unwrap();
    a.bring(id, &b).await;
    a.bring(id, &c).await;
    assert!(matches!(a.prepare(id).await, ChannelKeyStatus::Settling { .. }), "the first key goes to all");
    settle(&node, id);
    a.send(id, "for all").await.unwrap();
    assert_eq!(c.read(id).await, [says("for all")]);

    a.client.kick_user(id, &c.address, None).await.unwrap();
    // The next one who writes needs a new key first, and nothing goes out with the old one.
    assert_waits(b.send(id, "too early").await);
    assert_eq!(epoch(&node, id), 2);
    settle(&node, id);
    b.send(id, "without c").await.unwrap();
    assert_eq!(a.read(id).await, [says("for all"), says("without c")]);
    assert_eq!(c.read(id).await, [says("for all"), MessageBody::KeyMissing]);

    // A node that lists c as a member again gets no key for them out of the others.
    node.lock().unwrap().channels.get_mut(&id).unwrap().members.insert(c.address.clone());
    let b2 = b.after_restart();
    assert_eq!(b2.share_key(&b.client, id).await.unwrap().delivered, 0);
    // Not even if it also hides the removal, which was seen before.
    node.lock().unwrap().channels.get_mut(&id).unwrap().removals.clear();
    let b3 = EncryptedChannels::restore(&b.client, b.keys.clone(), &b2.export().unwrap()).unwrap();
    assert_eq!(b3.share_key(&b.client, id).await.unwrap().delivered, 0);

    // A new invitation counts.
    a.bring(id, &c).await;
    assert_eq!(b.after_restart().share_key(&b.client, id).await.unwrap().delivered, 1);
}

#[tokio::test]
async fn strangers_get_no_key_from_a_hostile_node() {
    let (url, node) = start().await;
    let (a, b, m) = (User::new(&url, 1).await, User::new(&url, 2).await, User::new(&url, 3).await);
    let id = a.client.create_private_channel("team", None, None).await.unwrap();
    a.bring(id, &b).await;
    a.prepare(id).await;
    settle(&node, id);
    // Made up members, without a join or with that of somebody else.
    {
        let mut node = node.lock().unwrap();
        let channel = node.channels.get_mut(&id).unwrap();
        channel.members.insert(m.address.clone());
        let join = channel.joins[&b.address].clone();
        channel.joins.insert(m.address.clone(), join);
    }
    assert_eq!(a.after_restart().share_key(&a.client, id).await.unwrap(), KeyShare::default());

    // A key from the outside is not used for writing, and marked when reading.
    node.lock().unwrap().channels.get_mut(&id).unwrap().keys.clear();
    let mallory = EncryptedChannels::new(&m.client, m.keys.clone()).unwrap();
    node.lock().unwrap().channels.get_mut(&id).unwrap().moderators.insert(m.address.clone(), String::new());
    mallory.prepare(&m.client, id).await.unwrap();
    // It proves its own members, so it does not give the key to b. The node does.
    let fresh = EncryptedChannels::new(&b.client, b.keys.clone()).unwrap();
    assert_eq!(fresh.prepare(&b.client, id).await.unwrap(), ChannelKeyStatus::WaitingForMember);
}

#[tokio::test]
async fn everyone_ends_up_with_the_same_key() {
    let (url, node) = start().await;
    let (a, b) = (User::new(&url, 1).await, User::new(&url, 2).await);
    let id = public_channel(&a, &[&b]).await;
    a.prepare(id).await;
    settle(&node, id);
    a.send(id, "one").await.unwrap();
    b.send(id, "two").await.unwrap();

    // Both make a new one at the same time.
    let (x, y) = tokio::join!(a.channels.renew_key(&a.client, id), b.channels.renew_key(&b.client, id));
    // In a public channel the old key is good enough until then.
    assert_eq!((x.unwrap(), y.unwrap()), (ChannelKeyStatus::Ready, ChannelKeyStatus::Ready));
    a.send(id, "three").await.unwrap();
    settle(&node, id);
    let (a2, b2) = (a.after_restart(), b.after_restart());
    a2.send(&a.client, id, &"four".into()).await.unwrap();
    b2.send(&b.client, id, &"five".into()).await.unwrap();
    let expected = ["one", "two", "three", "four", "five"].map(says);
    assert_eq!(a.read(id).await, expected);
    assert_eq!(b.read(id).await, expected);
}

/// The keys of `user` with new secrets, for the same device.
fn replaced_keys(user: &User) -> DeviceKeys {
    let mut bytes = DeviceKeys::generate(&WalletSigner::from_private_key(&[9; 32]).unwrap()).to_bytes();
    bytes[1..33].copy_from_slice(&user.keys.to_bytes()[1..33]);
    DeviceKeys::from_bytes(&bytes).unwrap()
}

#[tokio::test]
async fn a_device_that_lost_its_keys_can_write_again() {
    let (url, node) = start().await;
    let (a, mut b) = (User::new(&url, 1).await, User::new(&url, 2).await);
    let id = public_channel(&a, &[&b]).await;
    a.prepare(id).await;
    settle(&node, id);
    a.send(id, "one").await.unwrap();
    assert_eq!(b.read(id).await, [says("one")]);

    b.keys = replaced_keys(&b);
    b.channels = EncryptedChannels::new(&b.client, b.keys.clone()).unwrap();
    assert!(b.channels.renew_key(&b.client, id).await.is_err(), "not published");
    assert!(matches!(b.client.publish_device_keys(&b.keys).await.unwrap(), DeviceKeysStatus::Published));
    let a2 = a.after_restart();
    assert_eq!(a2.share_key(&a.client, id).await.unwrap(), KeyShare::default(), "the node keeps the old one");
    assert_eq!(b.read(id).await, [MessageBody::Unreadable]);
    assert_eq!(b.prepare(id).await, ChannelKeyStatus::WaitingForMember);
    assert_eq!(epoch(&node, id), 1);
    // The key is old enough now.
    node.lock().unwrap().channels.get_mut(&id).unwrap().keys.values_mut().for_each(|w| w.key_ts -= 700_000);
    b.prepare(id).await;
    assert_eq!(epoch(&node, id), 2);
    settle(&node, id);
    b.send(id, "two").await.unwrap();
    assert_eq!(b.read(id).await, [MessageBody::Unreadable, says("two")]);
    assert_eq!(a.read(id).await, [says("one"), says("two")]);
}

#[tokio::test]
async fn messages_with_invented_keys_do_not_hide_the_others() {
    let (url, node) = start().await;
    let (a, b) = (User::new(&url, 1).await, User::new(&url, 2).await);
    let id = public_channel(&a, &[&b]).await;
    a.prepare(id).await;
    settle(&node, id);
    a.send(id, "one").await.unwrap();
    {
        let mut node = node.lock().unwrap();
        let messages = &mut node.channels.get_mut(&id).unwrap().messages;
        let real = messages.pop().unwrap();
        for epoch in 100..140 {
            let bytes: Vec<u8> = serde_json::from_value(real["payload"].clone()).unwrap();
            let mut payload = rmpv::decode::read_value(&mut &bytes[..]).unwrap();
            let Mp::Map(fields) = &mut payload else { panic!() };
            fields.iter_mut().find(|(k, _)| k.as_str() == Some("key_epoch")).unwrap().1 = epoch.into();
            let mut bytes = Vec::new();
            rmpv::encode::write_value(&mut bytes, &payload).unwrap();
            let mut fake = real.clone();
            fake["payload"] = json!(bytes);
            messages.push(fake);
        }
        messages.push(real);
        node.asked_keys = 0;
    }
    let read = a.read(id).await;
    assert_eq!((read.len(), &read[0], &read[40]), (41, &MessageBody::KeyMissing, &says("one")));
    assert!(node.lock().unwrap().asked_keys <= 20);
    node.lock().unwrap().busy = true;
    let read = a.after_restart().messages(&a.client, id, None, 50).await.unwrap();
    assert_eq!(read[40].body, says("one"));
    let other = a.channels.messages(&a.client, 0, None, 50).await;
    assert!(other.is_err());
}

#[tokio::test]
async fn an_unproven_key_is_kept_and_backed_up() {
    let (url, node) = start().await;
    let (a, b) = (User::new(&url, 1).await, User::new(&url, 2).await);
    let id = a.client.create_private_channel("team", None, None).await.unwrap();
    a.bring(id, &b).await;
    a.prepare(id).await;
    settle(&node, id);
    a.send(id, "one").await.unwrap();
    node.lock().unwrap().denies_proofs = true;
    let unproven = [MessageBody::Content { content: "one".into(), verified: false }];
    assert_eq!(b.read(id).await, unproven);
    // That key is only minutes old.
    let dms = DirectMessages::new(&b.client, b.keys.clone()).unwrap();
    let vault = KeyVault::unlock(&WalletSigner::from_private_key(&[2; 32]).unwrap()).unwrap();
    assert_eq!(vault.create(&b.client, &dms, &b.channels).await.unwrap().new_keys, 0);
    // The nodes settled on it.
    node.lock().unwrap().denies_proofs = false;
    assert_eq!(b.read(id).await, unproven, "asks again only later");
    b.prepare(id).await;
    assert_eq!(b.read(id).await, [says("one")]);
    assert_eq!(vault.back_up(&b.client, &dms, &b.channels).await.unwrap().new_keys, 1);
}

fn age(node: &Shared, channel: u64) {
    node.lock().unwrap().channels.get_mut(&channel).unwrap().keys.values_mut().for_each(|w| w.key_ts -= 700_000);
}

#[tokio::test]
async fn missing_evidence_does_not_split_a_channel() {
    let (url, node) = start().await;
    let (a, mut b) = (User::new(&url, 1).await, User::new(&url, 2).await);
    let id = a.client.create_private_channel("team", None, None).await.unwrap();
    a.bring(id, &b).await;
    a.prepare(id).await;
    settle(&node, id);
    node.lock().unwrap().lacks_proofs = true;
    // The key is there, but not who it is from.
    assert_eq!(b.prepare(id).await, ChannelKeyStatus::WaitingForMember);
    // The key does not fit, but a new one would reach nobody.
    b.keys = replaced_keys(&b);
    let _ = b.client.publish_device_keys(&b.keys).await.unwrap();
    b.channels = EncryptedChannels::new(&b.client, b.keys.clone()).unwrap();
    age(&node, id);
    assert_eq!(b.prepare(id).await, ChannelKeyStatus::WaitingForMember);
    assert_eq!(epoch(&node, id), 1);
    node.lock().unwrap().lacks_proofs = false;
    b.prepare(id).await;
    assert_eq!(epoch(&node, id), 2);
}

#[tokio::test]
async fn a_key_of_somebody_who_was_removed_is_never_used() {
    let (url, node) = start().await;
    let (a, b, m) = (User::new(&url, 1).await, User::new(&url, 2).await, User::new(&url, 3).await);
    let id = a.client.create_private_channel("team", None, None).await.unwrap();
    a.bring(id, &b).await;
    a.bring(id, &m).await;
    a.prepare(id).await;
    settle(&node, id);
    m.channels.renew_key(&m.client, id).await.unwrap();
    settle(&node, id);
    m.send(id, "hello").await.unwrap();
    assert_eq!(b.read(id).await, [says("hello")], "M is proven now");
    // The node does not act on the removal, but has the evidence.
    a.client.kick_user(id, &m.address, None).await.unwrap();
    {
        let mut node = node.lock().unwrap();
        let channel = node.channels.get_mut(&id).unwrap();
        channel.members.insert(m.address.clone());
        channel.floor = 0;
    }
    m.channels.renew_key(&m.client, id).await.unwrap();
    settle(&node, id);
    m.send(id, "still here").await.unwrap();
    assert_eq!(epoch(&node, id), 3);
    // Reading is one thing, writing another.
    assert_eq!(b.read(id).await.len(), 2);
    assert!(matches!(b.send(id, "secret").await, Err(SdkError::ChannelKeyNotReady(_))));
    let b = User { channels: b.after_restart(), ..b };
    assert!(matches!(b.send(id, "secret").await, Err(SdkError::ChannelKeyNotReady(_))));
    // Nobody is stuck with it for good.
    age(&node, id);
    b.prepare(id).await;
    assert_eq!(epoch(&node, id), 4);
    settle(&node, id);
    b.send(id, "secret").await.unwrap();
    assert_eq!(a.read(id).await.last(), Some(&says("secret")));
    assert_eq!(m.read(id).await.last(), Some(&MessageBody::KeyMissing));
}

#[tokio::test]
async fn a_new_key_is_never_one_that_others_have() {
    // Made by the member who is removed afterwards, or by the one who stays, also if
    // that one does not hear from the node that it arrived.
    for (made_by_m, lost) in [(true, false), (false, false), (false, true)] {
        let (url, node) = start().await;
        let (a, b, m) = (User::new(&url, 1).await, User::new(&url, 2).await, User::new(&url, 3).await);
        let id = a.client.create_private_channel("team", None, None).await.unwrap();
        a.bring(id, &b).await;
        a.bring(id, &m).await;
        a.prepare(id).await;
        settle(&node, id);
        let (maker, other) = if made_by_m { (&m, &b) } else { (&b, &m) };
        maker.prepare(id).await;
        node.lock().unwrap().loses_answer = lost;
        assert_eq!(maker.channels.renew_key(&maker.client, id).await.is_err(), lost);
        maker.share(id).await;
        assert!(matches!(other.prepare(id).await, ChannelKeyStatus::Settling { .. }));
        a.client.kick_user(id, &m.address, None).await.unwrap();
        {
            // This node knows about the removal, but not about that key.
            let mut node = node.lock().unwrap();
            let channel = node.channels.get_mut(&id).unwrap();
            channel.keys.remove(&2);
            channel.floor = 2;
        }
        b.prepare(id).await;
        assert_eq!(epoch(&node, id), 2);
        settle(&node, id);
        b.send(id, "secret").await.unwrap();
        assert_eq!(a.read(id).await, [says("secret")]);
        assert_eq!(m.read(id).await, [MessageBody::Unreadable]);
    }
}

#[tokio::test]
async fn a_hostile_node_cannot_use_up_the_epochs() {
    let (url, node) = start().await;
    let (a, b) = (User::new(&url, 1).await, User::new(&url, 2).await);
    let id = public_channel(&a, &[&b]).await;
    a.prepare(id).await;
    settle(&node, id);
    a.send(id, "one").await.unwrap();
    let claim = |epoch: u64| {
        let winner = Winner { key_ts: 1, commitment: "00".repeat(32), settled: true, rows: HashMap::new() };
        node.lock().unwrap().channels.get_mut(&id).unwrap().keys.insert(epoch, winner);
    };
    claim(4_000_000_000);
    assert!(a.channels.renew_key(&a.client, id).await.is_err());
    node.lock().unwrap().channels.get_mut(&id).unwrap().keys.remove(&4_000_000_000);
    claim(60_000);
    a.channels.renew_key(&a.client, id).await.unwrap();
    settle(&node, id);
    a.prepare(id).await;
    // An honest one never had those.
    node.lock().unwrap().channels.get_mut(&id).unwrap().keys.retain(|epoch, _| *epoch < 100);
    let a = User { channels: a.after_restart(), ..a };
    assert!(a.send(id, "two").await.is_err());
    a.channels.renew_key(&a.client, id).await.unwrap();
    settle(&node, id);
    assert_eq!(epoch(&node, id), 2);
    a.send(id, "two").await.unwrap();
    assert_eq!(b.read(id).await, [says("one"), says("two")]);
}

#[tokio::test]
async fn numbers_from_the_node_do_no_harm() {
    let (url, node) = start().await;
    let a = User::new(&url, 1).await;
    let b = User::new(&url, 2).await;
    let id = public_channel(&a, &[&b]).await;
    node.lock().unwrap().recorded_at = Some(u64::MAX);
    assert!(matches!(a.prepare(id).await, ChannelKeyStatus::Settling { .. }));
}

#[tokio::test]
async fn only_moderators_make_the_first_key() {
    let (url, node) = start().await;
    let (a, b) = (User::new(&url, 1).await, User::new(&url, 2).await);
    let id = public_channel(&a, &[&b]).await;
    assert_eq!(b.prepare(id).await, ChannelKeyStatus::WaitingForModerator);
    assert!(matches!(b.send(id, "x").await, Err(SdkError::ChannelKeyNotReady(ChannelKeyStatus::WaitingForModerator))));
    let permissions = ModeratorPermissions {
        can_mute: true, can_kick: true, can_ban: true, can_pin: true, can_edit_info: true, can_delete_msgs: true,
    };
    a.client.add_moderator(id, &b.address, &permissions).await.unwrap();
    assert_waits(b.send(id, "x").await);
    assert_eq!(epoch(&node, id), 1);
    let start = std::time::Instant::now();
    let result = a.channels.wait_until_ready(&a.client, id, Duration::from_millis(200)).await;
    assert_waits(result);
    assert!(start.elapsed() < Duration::from_secs(2));
    settle(&node, id);
    a.channels.wait_until_ready(&a.client, id, Duration::from_millis(200)).await.unwrap();
}

#[tokio::test]
async fn a_node_that_is_behind_does_not_split_the_members() {
    let (url, node) = start().await;
    let (a, b) = (User::new(&url, 1).await, User::new(&url, 2).await);
    let id = public_channel(&a, &[&b]).await;
    a.prepare(id).await;
    settle(&node, id);
    a.prepare(id).await;
    node.lock().unwrap().denies_keys = true;
    let error = a.channels.prepare(&a.client, id).await.unwrap_err();
    assert!(matches!(&error, SdkError::Protocol(m) if m.contains("newest key")), "{error:?}");
}

#[tokio::test]
async fn needs_an_encrypted_channel_and_published_keys() {
    let (url, _) = start().await;
    let a = User::unpublished(&url, 1);
    let plain = ChannelCreate { channel_id: 8, slug: "plain".into(), ..Default::default() };
    a.client.create_channel(&plain).await.unwrap();
    assert!(matches!(a.send(8, "x").await, Err(SdkError::InvalidInput(m)) if m.contains("not encrypted")));
    let id = public_channel(&a, &[]).await;
    assert!(matches!(a.send(id, "x").await, Err(SdkError::InvalidInput(m)) if m.contains("publish")));
    assert!(a.send(0, "x").await.is_err());
    let other = User::unpublished(&url, 2);
    assert!(a.channels.prepare(&other.client, id).await.is_err(), "the client of another wallet");
}

#[tokio::test]
async fn the_node_sees_only_what_it_needs() {
    let (url, node) = start().await;
    let (a, b) = (User::new(&url, 1).await, User::new(&url, 2).await);
    let id = a.client.create_private_channel("team", None, None).await.unwrap();
    let message = ChannelMessage {
        content: MessageContent { text: format!("secret-text @{}", b.address), reply_to: Some([9; 32]), media: vec![] },
        buttons: vec![ButtonRow { buttons: vec![MessageButton { label: "Yes".into(), command: "/yes".into() }] }],
        ..Default::default()
    };
    a.channels.send(&a.client, id, &message).await.unwrap();
    let sent = node.lock().unwrap().channels[&id].messages[0].clone();
    let raw: Vec<u8> = serde_json::from_value(sent["payload"].clone()).unwrap();
    let payload = rmpv::decode::read_value(&mut &raw[..]).unwrap();
    assert_eq!(text(field(&payload, "content")), "");
    assert_eq!(bytes(field(&payload, "reply_to")), [9; 32]);
    assert_eq!(field(&payload, "mentions").as_array().unwrap(), &[b.address.as_str().into()]);
    assert!(!String::from_utf8_lossy(&raw).contains("secret-text"));
    assert_eq!(a.read(id).await, [MessageBody::Content { content: message.content.clone(), verified: true }]);

    let msg_id: [u8; 32] = hex::decode(sent["msg_id"].as_str().unwrap()).unwrap().try_into().unwrap();
    a.channels.edit(&a.client, id, &msg_id, &"changed".into(), None).await.unwrap();
    assert_eq!(a.read(id).await[1], says("changed"));
    let long = "x".repeat(MAX_ENCRYPTED_CHAT_CONTENT + 1);
    assert!(matches!(a.send(id, &long).await, Err(SdkError::InvalidInput(_))));
}

#[tokio::test]
async fn invitations_go_to_one_wallet() {
    let (url, node) = start().await;
    let (a, b, c) = (User::new(&url, 1).await, User::new(&url, 2).await, User::new(&url, 3).await);
    let id = a.client.create_private_channel("team", None, None).await.unwrap();
    let day = Duration::from_secs(24 * 3600);
    let invite = a.client.invite_user(id, &b.address, Some(day)).await.unwrap();
    assert_eq!((invite.channel_id(), invite.wallet(), invite.inviter()), (id, b.address.as_str(), a.address.as_str()));
    assert_eq!(invite.node(), None, "a local node is no help for others");
    assert!(invite.expires_at() - invite.created_at() <= day.as_millis() as u64 && invite.is_current());
    assert_eq!(b.client.get_invites().await.unwrap(), std::slice::from_ref(&invite));
    assert_eq!(Invite::from_bytes(invite.as_bytes()).unwrap(), invite);

    let link = invite.link();
    assert!(link.starts_with(&format!("https://ogmara.org/app/#/join/{id}?inv=")), "{link}");
    assert_eq!(Invite::from_link(&link).unwrap(), invite);
    assert!(Invite::from_link(&link.replace(&id.to_string(), "5")).is_err(), "names another channel");
    assert!(matches!(c.client.join_with_invite(&invite).await, Err(SdkError::InvalidInput(_))));
    for wrong in [Duration::from_secs(1), 15 * day] {
        assert!(a.client.invite_user(id, &b.address, Some(wrong)).await.is_err());
    }

    // On another node: that gets the channel first.
    node.lock().unwrap().elsewhere.insert(id);
    let far = link.replace("?inv=", "?node=https%3A%2F%2Fnode.example.org%2F&inv=");
    let far = Invite::from_link(&far).unwrap();
    assert_eq!(far.node(), Some("https://node.example.org"));
    assert_eq!(Invite::from_link(&far.link()).unwrap(), far);
    b.client.join_with_invite(&far).await.unwrap();
    let fetched = node.lock().unwrap().fetched.clone();
    assert_eq!(fetched, [json!({ "host_url": "https://node.example.org", "invite": b64(invite.as_bytes()) })]);
    assert!(node.lock().unwrap().channels[&id].members.contains(&b.address));

    // Moderators prove that they are.
    let permissions = ModeratorPermissions {
        can_mute: false, can_kick: false, can_ban: false, can_pin: false, can_edit_info: false, can_delete_msgs: false,
    };
    a.client.add_moderator(id, &b.address, &permissions).await.unwrap();
    b.bring(id, &c).await;
    a.send(id, "hi").await.unwrap_err();
    settle(&node, id);
    a.send(id, "hi").await.unwrap();
    assert_eq!(c.read(id).await, [says("hi")]);
}

#[test]
fn can_be_used_from_several_threads() {
    fn sendable<T: Send>(_: T) {}
    let signer = WalletSigner::from_private_key(&[1; 32]).unwrap();
    let keys = DeviceKeys::generate(&signer);
    let client = OgmaraClient::new(config("http://localhost:1".into())).unwrap().with_signer(signer);
    let channels = EncryptedChannels::new(&client, keys).unwrap();
    sendable(channels.send(&client, 1, &"x".into()));
    sendable(channels.messages(&client, 1, None, 1));
    sendable(channels.share_key(&client, 1));
}

/// The wallet of the vectors from sdk-js, and its vault there.
fn vault_of_sdk_js() -> ([u8; 32], Value) {
    let seed = hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60").unwrap();
    let all: Value = serde_json::from_str(include_str!("fixtures/pq-vectors.json")).unwrap();
    let get = |name: &str| hex::decode(all["vault_v2"][name].as_str().unwrap()).unwrap();
    let vault = json!({ "header": get("header"), "nonce": get("nonce"), "encrypted_vault": get("encrypted_vault"),
        "format_version": 2 });
    (seed.try_into().unwrap(), vault)
}

#[tokio::test]
async fn both_vaults_keep_all_keys() {
    let (url, node) = start().await;
    let (seed, second) = vault_of_sdk_js();
    let signer = WalletSigner::from_private_key(&seed).unwrap();
    let client = OgmaraClient::new(config(url.clone())).unwrap().with_signer(signer.clone());
    let keys = DeviceKeys::generate(&signer);
    let _ = client.publish_device_keys(&keys).await.unwrap();
    let (dms, channels) =
        (DirectMessages::new(&client, keys.clone()).unwrap(), EncryptedChannels::new(&client, keys.clone()).unwrap());
    let vault = KeyVault::unlock(&signer).unwrap();
    vault.create(&client, &dms, &channels).await.unwrap();
    assert!(vault.create(&client, &dms, &channels).await.is_err(), "there is one now");

    // An app added the second version, with other keys.
    node.lock().unwrap().vaults.v2 = Some(second.clone());
    let id = client.create_private_channel("team", None, None).await.unwrap();
    channels.send(&client, id, &"old".into()).await.unwrap();
    let report = vault.back_up(&client, &dms, &channels).await.unwrap();
    assert_eq!((report.v1, report.v2, report.new_keys), (VaultStatus::Open, VaultStatus::Open, 3));
    assert_eq!(node.lock().unwrap().vaults.v2.as_ref().unwrap()["header"], second["header"], "everything still opens it");
    let written = node.lock().unwrap().vaults.written;
    assert_eq!(vault.back_up(&client, &dms, &channels).await.unwrap().new_keys, 0);
    assert_eq!(node.lock().unwrap().vaults.written, written, "nothing new, nothing sent");

    // A new device reads with either of them.
    let full = node.lock().unwrap().vaults.clone();
    for (v1, v2) in [(full.v1.clone(), None), (None, full.v2.clone())] {
        node.lock().unwrap().vaults = Vaults { v1, v2, ..Default::default() };
        let keys = DeviceKeys::generate(&signer);
        let (dms, channels) =
            (DirectMessages::new(&client, keys.clone()).unwrap(), EncryptedChannels::new(&client, keys.clone()).unwrap());
        assert_eq!(vault.restore(&client, &dms, &channels).await.unwrap().new_keys, 3);
        let old = MessageBody::Content { content: "old".into(), verified: false };
        let restored = EncryptedChannels::restore(&client, keys, &channels.export().unwrap()).unwrap();
        assert_eq!(restored.messages(&client, id, None, 50).await.unwrap()[0].body, old);

        // A node that has an older one, or lost it, gets everything back.
        node.lock().unwrap().vaults = Vaults { v2: Some(second.clone()), ..Default::default() };
        assert_eq!(vault.back_up(&client, &dms, &channels).await.unwrap().new_keys, 1);
        assert!(node.lock().unwrap().vaults.v1.is_none(), "only what was there is written");
    }
}

#[tokio::test]
async fn a_vault_it_cannot_read_stays_as_it_is() {
    let (url, node) = start().await;
    let a = User::new(&url, 1).await;
    let dms = DirectMessages::new(&a.client, a.keys.clone()).unwrap();
    let vault = KeyVault::unlock(&WalletSigner::from_private_key(&[1; 32]).unwrap()).unwrap();
    let id = a.client.create_private_channel("team", None, None).await.unwrap();
    a.send(id, "x").await.unwrap();
    // That of another wallet.
    node.lock().unwrap().vaults.v2 = Some(vault_of_sdk_js().1);
    let report = vault.back_up(&a.client, &dms, &a.channels).await.unwrap();
    assert_eq!((report.v1, report.v2), (VaultStatus::Missing, VaultStatus::Unreadable));
    assert!(!report.is_stored());
    assert!(vault.create(&a.client, &dms, &a.channels).await.is_err());
    // An error never means that there is none, not even another 404.
    for status in [404, 500, 502] {
        node.lock().unwrap().vault_error = Some(status);
        assert!(vault.back_up(&a.client, &dms, &a.channels).await.is_err());
        assert!(vault.create(&a.client, &dms, &a.channels).await.is_err());
    }
    assert_eq!(node.lock().unwrap().vaults.written, 0);
    {
        let mut node = node.lock().unwrap();
        node.vault_error = None;
        node.vaults = Vaults { forgetful: true, ..Default::default() };
    }
    let error = vault.create(&a.client, &dms, &a.channels).await.unwrap_err();
    assert!(matches!(&error, SdkError::Protocol(m) if m.contains("did not keep")), "{error:?}");
    let b = User::new(&url, 2).await;
    assert!(vault.restore(&b.client, &dms, &a.channels).await.is_err(), "another wallet");
}
