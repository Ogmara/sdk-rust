//! Encrypted direct messages (protocol §8.2).
//!
//! ```rust,no_run
//! # use ogmara_sdk::*;
//! # async fn example(client: OgmaraClient, keys: DeviceKeys) -> Result<(), SdkError> {
//! // `keys` are published, see `DeviceKeys`.
//! let dms = DirectMessages::new(&client, keys)?;
//! dms.send(&client, "klv1...", &"Hello!".into()).await?;
//!
//! // Oldest first.
//! for message in dms.messages(&client, "klv1...", None, 50).await? {
//!     if let MessageBody::Content { content, .. } = &message.body {
//!         println!("{}: {}", message.envelope.author, content.text);
//!     }
//! }
//! # Ok(())
//! # }
//! ```
//!
//! How it works: each side has its own random key for a conversation, wrapped for
//! every device of both. [`DirectMessages`] makes, delivers, fetches and keeps
//! these keys. The node sees who writes to whom, when, how much, and the
//! addresses and sizes of attached files, but not what is written.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use tracing::{debug, warn};
use zeroize::Zeroizing;

use crate::auth::address_to_public_key;
use crate::client::encode_path;
use crate::key_delivery::{
    Delivery, DeviceName, KeySlot, Misses, ReceivedKey, Scope, SecretKey, Target, WrapGate, MAX_EPOCH, MAX_EPOCH_LEAP,
};
use crate::posts::{now_ms, validate_emoji};
use crate::proof::{is_signed_by, Bytes};
use crate::sealed::{self, Prepared};
use crate::types::{encode_secret, id_as_bytes, optional_id_as_bytes, slice_as_bytes};
use crate::{
    encode_payload, Attachment, DecryptedMessage, DeviceKeys, DmConversation, Envelope, MessageBody, MessageContent, MessageType,
    MessagesResponse, OgmaraClient, SdkError, SignedEnvelope,
};

/// Longest encrypted content of a direct message, in bytes.
pub const MAX_DM_CONTENT: usize = 10_000;
/// How long to wait before looking for new devices of a conversation again.
const COVER_PAUSE: Duration = Duration::from_secs(10);
/// Attempts to agree on a new key when another own device makes one as well.
const MAX_ATTEMPTS: u32 = 5;
/// Further keys that are kept for one name.
const MAX_OTHERS: usize = 8;
const STATE_FORMAT: u8 = 1;

/// Names a conversation: the same for both sides.
pub fn conversation_id(a: &str, b: &str) -> [u8; 32] {
    let (first, second) = if a <= b { (a, b) } else { (b, a) };
    Keccak256::new().chain_update(first).chain_update(second).finalize().into()
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct KeyName {
    conversation: [u8; 32],
    /// Wallet that encrypts with this key.
    author: String,
    epoch: u64,
}

struct StoredKey {
    key: SecretKey,
    key_ts: Option<u64>,
    verified: bool,
    /// This device may encrypt with it: made here, or proven to be from another
    /// own device. A node could try to plant any other key.
    sendable: bool,
    /// Is in the key vault, stored there by a device that had proof.
    backup: bool,
}

#[derive(Default)]
struct State {
    keys: HashMap<KeyName, StoredKey>,
    /// Further keys under the same name, only for reading. Normally there are none.
    others: HashMap<KeyName, Vec<SecretKey>>,
    /// Highest epoch for which keys were handed out, by conversation. Counts also
    /// if that failed halfway: some devices then have a key for this epoch.
    used_epoch: HashMap<[u8; 32], u64>,
    /// Devices that have the own key of (conversation, epoch).
    covered: HashMap<([u8; 32], u64), HashSet<DeviceName>>,
    covered_at: HashMap<([u8; 32], u64), Instant>,
    misses: Misses<KeyName>,
    /// Held while the own key of a conversation is chosen.
    turns: HashMap<[u8; 32], Arc<tokio::sync::Mutex<()>>>,
}

impl State {
    /// Another key for `name`. Returns whether it is new.
    fn keep_other(&mut self, name: KeyName, key: &SecretKey) -> bool {
        if self.keys.get(&name).is_some_and(|known| known.key == *key) {
            return false;
        }
        let others = self.others.entry(name).or_default();
        let new = !others.contains(key) && others.len() < MAX_OTHERS;
        if new {
            others.push(key.clone());
        }
        new
    }
}

/// The encrypted conversations of one wallet on one device.
///
/// Make one and keep it: it remembers the keys. It works with every
/// [`OgmaraClient`] that signs for the same wallet, so you can change the node.
/// All methods take `&self` and may run at the same time.
///
/// After a restart it finds its keys on the node again. Store [`Self::export`] to
/// be independent of that. Without it a hostile node can also make this device go on
/// with an older key, which a device you revoked may have.
pub struct DirectMessages {
    wallet: String,
    network: String,
    device: DeviceKeys,
    state: Mutex<State>,
}

impl std::fmt::Debug for DirectMessages {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DirectMessages({})", self.wallet)
    }
}

#[derive(Serialize)]
struct DmPayload<'a> {
    recipient: &'a str,
    #[serde(serialize_with = "id_as_bytes")]
    conversation_id: [u8; 32],
    #[serde(serialize_with = "slice_as_bytes")]
    content: &'a [u8],
    #[serde(serialize_with = "slice_as_bytes")]
    nonce: &'a [u8],
    key_epoch: u64,
    /// Always `None`: the node need not know. The real one is encrypted.
    #[serde(serialize_with = "optional_id_as_bytes")]
    reply_to: Option<[u8; 32]>,
    attachments: &'a [Attachment],
}

#[derive(Serialize)]
struct DmEditPayload<'a> {
    #[serde(serialize_with = "id_as_bytes")]
    target_id: [u8; 32],
    recipient: &'a str,
    channel_id: Option<u64>,
    content: &'static str,
    edited_at: u64,
    #[serde(serialize_with = "slice_as_bytes")]
    enc_content: &'a [u8],
    #[serde(serialize_with = "slice_as_bytes")]
    enc_nonce: &'a [u8],
    key_epoch: u64,
}

#[derive(Serialize)]
struct DmTargetPayload<'a> {
    #[serde(serialize_with = "id_as_bytes")]
    target_id: [u8; 32],
    recipient: &'a str,
    #[serde(serialize_with = "id_as_bytes")]
    conversation_id: [u8; 32],
    #[serde(skip_serializing_if = "Option::is_none")]
    emoji: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    remove: Option<bool>,
}

/// A message or an edit, whichever fields it has.
#[derive(Deserialize)]
struct ReadPayload {
    recipient: String,
    #[serde(default)]
    conversation_id: Option<Bytes>,
    content: TextOrBytes,
    #[serde(default)]
    nonce: Option<Bytes>,
    #[serde(default)]
    enc_content: Option<Bytes>,
    #[serde(default)]
    enc_nonce: Option<Bytes>,
    #[serde(default)]
    key_epoch: Option<u64>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum TextOrBytes {
    Text(String),
    Bytes(Bytes),
}

#[derive(Serialize, Deserialize)]
struct Export {
    format: u8,
    wallet: String,
    network: String,
    keys: Vec<ExportedKey>,
    /// The same without anything but the key.
    others: Vec<ExportedKey>,
    used_epochs: Vec<([u8; 32], u64)>,
}

#[derive(Serialize, Deserialize)]
struct ExportedKey {
    conversation: [u8; 32],
    author: String,
    epoch: u64,
    key: [u8; 32],
    key_ts: Option<u64>,
    verified: bool,
    sendable: bool,
    backup: bool,
}

impl Drop for ExportedKey {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.key);
    }
}

impl DirectMessages {
    /// For the wallet and network of `client`. Publish `device` first, see
    /// [`DeviceKeys`]: otherwise others cannot write to this device.
    pub fn new(client: &OgmaraClient, device: DeviceKeys) -> Result<Self, SdkError> {
        let signer = client.signer()?;
        device.check_signer(signer)?;
        Ok(Self {
            wallet: signer.wallet_address().into(),
            network: client.network()?.into(),
            device,
            state: Default::default(),
        })
    }

    /// Like [`Self::new`], with the keys from [`Self::export`].
    pub fn restore(client: &OgmaraClient, device: DeviceKeys, exported: &[u8]) -> Result<Self, SdkError> {
        let dms = Self::new(client, device)?;
        let export: Export = rmp_serde::from_slice(exported)
            .map_err(|_| SdkError::InvalidInput("not exported direct message keys".into()))?;
        if export.format != STATE_FORMAT || export.wallet != dms.wallet || export.network != dms.network {
            return Err(SdkError::InvalidInput("the exported keys belong to another wallet or network".into()));
        }
        let mut state = dms.state();
        for k in &export.keys {
            let name = KeyName { conversation: k.conversation, author: k.author.clone(), epoch: k.epoch };
            let key = StoredKey {
                key: Zeroizing::new(k.key),
                key_ts: k.key_ts,
                verified: k.verified,
                sendable: k.sendable && k.key_ts.is_some() && k.author == dms.wallet,
                backup: k.backup,
            };
            state.keys.insert(name, key);
        }
        for k in &export.others {
            let name = KeyName { conversation: k.conversation, author: k.author.clone(), epoch: k.epoch };
            state.others.entry(name).or_default().push(Zeroizing::new(k.key));
        }
        state.used_epoch.extend(export.used_epochs);
        drop(state);
        Ok(dms)
    }

    /// All keys as bytes, to store them. SECRET: whoever has them can read the
    /// conversations. Store them again after sending, reading and
    /// [`Self::renew_key`].
    pub fn export(&self) -> Result<Zeroizing<Vec<u8>>, SdkError> {
        let state = self.state();
        let keys = state.keys.iter().map(|(name, key)| ExportedKey {
            conversation: name.conversation,
            author: name.author.clone(),
            epoch: name.epoch,
            key: *key.key,
            key_ts: key.key_ts,
            verified: key.verified,
            sendable: key.sendable,
            backup: key.backup,
        });
        let others = state.others.iter().flat_map(|(name, keys)| {
            keys.iter().map(|key| ExportedKey {
                conversation: name.conversation,
                author: name.author.clone(),
                epoch: name.epoch,
                key: **key,
                key_ts: None,
                verified: false,
                sendable: false,
                backup: false,
            })
        });
        let export = Export {
            format: STATE_FORMAT,
            wallet: self.wallet.clone(),
            network: self.network.clone(),
            keys: keys.collect(),
            others: others.collect(),
            used_epochs: state.used_epoch.iter().map(|(id, epoch)| (*id, *epoch)).collect(),
        };
        encode_secret(&export)
    }

    /// Encrypt and send a message to a wallet (`klv1...`).
    ///
    /// Calling this again after an error can send it twice, unlike
    /// [`Self::build_message`] and [`OgmaraClient::send_dm_envelope`].
    pub async fn send(
        &self,
        client: &OgmaraClient,
        recipient: &str,
        content: &MessageContent,
    ) -> Result<serde_json::Value, SdkError> {
        let envelope = self.build_message(client, recipient, content).await?;
        client.send_dm_envelope(recipient, &envelope.bytes).await
    }

    /// Encrypt and sign a message without sending it. Delivers the key for it if
    /// necessary. Send it with [`OgmaraClient::send_dm_envelope`].
    ///
    /// Errors that need the recipient to act: [`SdkError::RecipientHasNoKeys`] and
    /// [`SdkError::RecipientNeedsUpdate`].
    pub async fn build_message(
        &self,
        client: &OgmaraClient,
        recipient: &str,
        content: &MessageContent,
    ) -> Result<SignedEnvelope, SdkError> {
        let prepared = Prepared::new(content, MAX_DM_CONTENT)?;
        let conversation_id = self.conversation(client, recipient)?;
        let (key, key_epoch) = self.key_for_sending(client, conversation_id, recipient).await?;
        let (content, nonce) = prepared.seal(&key, &conversation_id, key_epoch)?;
        let payload = encode_payload(&DmPayload {
            recipient,
            conversation_id,
            content: &content,
            nonce: &nonce,
            key_epoch,
            reply_to: None,
            attachments: &prepared.attachments,
        })?;
        client.sign_raw_envelope(client.signer()?, MessageType::DIRECT_MESSAGE, &payload).await
    }

    /// Replace the content of one of your own messages, within 30 minutes. Needs a
    /// wallet registered on-chain.
    ///
    /// `content` replaces everything, also `reply_to` and `media`: change the
    /// content that you decrypted and pass it on.
    pub async fn edit(
        &self,
        client: &OgmaraClient,
        recipient: &str,
        msg_id: &[u8; 32],
        content: &MessageContent,
    ) -> Result<serde_json::Value, SdkError> {
        let prepared = Prepared::new(content, MAX_DM_CONTENT)?;
        let conversation_id = self.conversation(client, recipient)?;
        let (key, key_epoch) = self.key_for_sending(client, conversation_id, recipient).await?;
        let (content, nonce) = prepared.seal(&key, &conversation_id, key_epoch)?;
        let payload = DmEditPayload {
            target_id: *msg_id,
            recipient,
            channel_id: None,
            content: "",
            edited_at: now_ms(),
            enc_content: &content,
            enc_nonce: &nonce,
            key_epoch,
        };
        client.submit(reqwest::Method::POST, &dm_path(recipient), MessageType::DIRECT_MESSAGE_EDIT, &payload).await
    }

    /// Messages with `peer`, oldest first: the newest ones, or those before the
    /// message `before`. At most 100. Contains deleted ones.
    ///
    /// If a key cannot be fetched, the message is there with
    /// [`MessageBody::KeyMissing`].
    pub async fn messages(
        &self,
        client: &OgmaraClient,
        peer: &str,
        before: Option<&[u8; 32]>,
        limit: u32,
    ) -> Result<Vec<DecryptedMessage>, SdkError> {
        let id = self.conversation(client, peer)?;
        let answer = client.get_dm_messages(peer, before, limit).await?;
        let mut messages = Vec::with_capacity(answer.messages.len());
        let mut ask = true;
        for envelope in answer.messages {
            let body = match self.read(client, &envelope, Some(id), ask).await {
                Ok(body) => body,
                Err(e) => {
                    warn!(error = %e, "could not fetch the key of a message");
                    ask = false;
                    self.read(client, &envelope, Some(id), ask).await?
                }
            };
            messages.push(DecryptedMessage { envelope, body });
        }
        Ok(messages)
    }

    /// Read a message from [`OgmaraClient::get_dm_messages`] or
    /// [`crate::WsEvent::Dm`]. In the second case it can also be an edit: the
    /// result is then the new content of the message `target_msg_id`.
    ///
    /// An error means that the key could not be fetched; try again.
    pub async fn decrypt(&self, client: &OgmaraClient, envelope: &Envelope) -> Result<MessageBody, SdkError> {
        self.check_wallet(client)?;
        self.read(client, envelope, None, true).await
    }

    /// `expected`: the conversation it should be from. `ask`: whether the node may be
    /// asked for the key.
    async fn read(
        &self,
        client: &OgmaraClient,
        envelope: &Envelope,
        expected: Option<[u8; 32]>,
        ask: bool,
    ) -> Result<MessageBody, SdkError> {
        if envelope.deleted {
            return Ok(MessageBody::Deleted);
        }
        if !matches!(envelope.msg_type, MessageType::DIRECT_MESSAGE | MessageType::DIRECT_MESSAGE_EDIT) {
            return Ok(MessageBody::Unreadable);
        }
        let Ok(payload) = rmp_serde::from_slice::<ReadPayload>(&envelope.payload) else {
            return Ok(MessageBody::Unreadable);
        };
        let author = envelope.author.as_str();
        let id = conversation_id(author, &payload.recipient);
        let peer = if author == self.wallet { &payload.recipient } else { &envelope.author };
        let ours = author == self.wallet || payload.recipient == self.wallet;
        if !ours || expected.is_some_and(|expected| expected != id) || payload.conversation_id.is_some_and(|given| given.array() != Some(id)) {
            return Ok(MessageBody::Unreadable);
        }

        let epoch = payload.key_epoch.unwrap_or(0);
        let (content, nonce) = match (payload.enc_content, payload.content) {
            (Some(content), _) => (content.0, payload.enc_nonce),
            (None, TextOrBytes::Bytes(content)) => (content.0, payload.nonce),
            (None, TextOrBytes::Text(text)) => return Ok(MessageBody::Unencrypted(text)),
        };
        if epoch == 0 {
            return Ok(String::from_utf8(content).map_or(MessageBody::Unreadable, MessageBody::Unencrypted));
        }
        let Some(nonce) = nonce.and_then(|n| n.array()) else { return Ok(MessageBody::Unreadable) };
        if epoch > MAX_EPOCH {
            return Ok(MessageBody::Unreadable);
        }

        let name = KeyName { conversation: id, author: author.into(), epoch };
        // The other side has the key as well and could, together with the node, put
        // messages in here that this wallet never wrote.
        let trusted = author != self.wallet || is_signed_by(envelope, &self.network, client.signer()?);
        let open = |key: &SecretKey, verified: bool| {
            let content = sealed::open(key, &id, epoch, &content, &nonce)?;
            Some(MessageBody::Content { content, verified: verified && trusted })
        };
        let (known, others, ask, unusable) = {
            let state = self.state();
            let known = state.keys.get(&name).map(|k| (k.key.clone(), k.verified));
            let ask = ask && state.misses.may_ask(&name, |n| n.conversation == id);
            (known, state.others.get(&name).cloned().unwrap_or_default(), ask, state.misses.is_unusable(&name))
        };
        let body = known.as_ref().and_then(|(key, verified)| open(key, *verified));
        let proven = known.as_ref().is_some_and(|(_, verified)| *verified);
        let body = body.or_else(|| others.iter().find_map(|key| open(key, false)));
        // For one that is not proven, the evidence may exist by now.
        if !ask || proven {
            let missing = if known.is_some() || unusable { MessageBody::Unreadable } else { MessageBody::KeyMissing };
            return Ok(body.unwrap_or(missing));
        }
        let slot = match client.fetch_key(&self.device, Scope::Dm { id, peer }, author, Some(epoch)).await {
            Ok(slot) => slot,
            Err(e) => return body.ok_or(e),
        };
        let readable = match slot {
            // Kept only if it fits: a wrong one must not replace a later right one.
            KeySlot::Key(received) => match open(&received.key, received.author.is_some()) {
                Some(body) => {
                    if received.author.is_none() {
                        self.state().misses.note_doubt(name.clone());
                    }
                    self.keep_for_reading(name, received);
                    return Ok(body);
                }
                None => false,
            },
            KeySlot::Unusable => false,
            KeySlot::Empty => known.is_none(),
        };
        let mut state = self.state();
        match body {
            Some(body) => {
                state.misses.note_doubt(name);
                Ok(body)
            }
            None => {
                state.misses.note(name, !readable);
                Ok(if readable { MessageBody::KeyMissing } else { MessageBody::Unreadable })
            }
        }
    }

    /// Give your current key to devices that `peer` or you added meanwhile, so
    /// that they can read what you wrote with it. [`Self::send`] does this too.
    /// Worth calling when a message from `peer` arrives.
    pub async fn share_key(&self, client: &OgmaraClient, peer: &str) -> Result<(), SdkError> {
        let id = self.conversation(client, peer)?;
        let turn = self.turn(&id);
        let _turn = turn.lock().await;
        let Some((key, key_ts, epoch)) = self.sending_key(&id) else { return Ok(()) };
        if self.cover(client, id, peer, &key, key_ts, epoch).await? {
            self.make_key(client, id, peer).await?;
        }
        Ok(())
    }

    /// Use a new key from now on, e.g. after you revoked a device: that one keeps
    /// what it has but does not get the new key. Affects only your own messages.
    ///
    /// Call it on each of your other devices, too, as they go on with their key. Store
    /// [`Self::export`] right afterwards: an older one brings the old key back.
    pub async fn renew_key(&self, client: &OgmaraClient, peer: &str) -> Result<(), SdkError> {
        let id = self.conversation(client, peer)?;
        let turn = self.turn(&id);
        let _turn = turn.lock().await;
        self.make_key(client, id, peer).await.map(|_| ())
    }

    // --- Internal ---

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Keys of one wallet must never be used by the client of another.
    pub(crate) fn check_wallet(&self, client: &OgmaraClient) -> Result<(), SdkError> {
        let signer = client.signer()?;
        if signer.wallet_address() != self.wallet || client.network()? != self.network {
            return Err(SdkError::InvalidInput("the client belongs to another wallet or network".into()));
        }
        self.device.check_signer(signer)
    }

    fn conversation(&self, client: &OgmaraClient, peer: &str) -> Result<[u8; 32], SdkError> {
        self.check_wallet(client)?;
        address_to_public_key(peer, false)?;
        if peer == self.wallet {
            return Err(SdkError::InvalidInput("cannot write to yourself".into()));
        }
        Ok(conversation_id(&self.wallet, peer))
    }

    fn turn(&self, id: &[u8; 32]) -> Arc<tokio::sync::Mutex<()>> {
        self.state().turns.entry(*id).or_default().clone()
    }

    /// Keys for the key vault: conversation, epoch, author, key, and whether it is
    /// proven, here or on another device. Several for the same name are possible; the one to prefer comes first.
    pub(crate) fn for_backup(&self) -> Vec<([u8; 32], u64, String, SecretKey, bool)> {
        let state = self.state();
        let others = state.others.iter().flat_map(|(n, keys)| keys.iter().map(move |key| (n, key, false)));
        let keys = state.keys.iter().map(|(n, k)| (n, &k.key, k.verified || k.backup)).chain(others);
        keys.map(|(n, key, proven)| (n.conversation, n.epoch, n.author.clone(), key.clone(), proven)).collect()
    }

    /// Keep keys from the key vault that are not here yet. Only for reading.
    pub(crate) fn add_backup<'a>(&self, keys: impl Iterator<Item = ([u8; 32], u64, &'a str, &'a SecretKey, bool)>) -> usize {
        let mut state = self.state();
        let mut added = 0;
        for (conversation, epoch, author, key, backup) in keys {
            let name = KeyName { conversation, author: author.into(), epoch };
            match state.keys.get_mut(&name) {
                Some(known) if known.key == *key => known.backup |= backup,
                Some(_) => added += usize::from(state.keep_other(name, key)),
                None => {
                    let key = StoredKey { key: key.clone(), key_ts: None, verified: false, sendable: false, backup };
                    state.keys.insert(name, key);
                    added += 1;
                }
            }
        }
        added
    }

    fn own(&self, conversation: [u8; 32], epoch: u64) -> KeyName {
        KeyName { conversation, author: self.wallet.clone(), epoch }
    }

    /// The key fits a message. Never replaces one with which this device encrypts.
    fn keep_for_reading(&self, name: KeyName, received: ReceivedKey) {
        let mut state = self.state();
        let ReceivedKey { key, key_ts, author, .. } = received;
        if state.keys.get(&name).is_some_and(|k| k.sendable || k.verified && author.is_none()) {
            state.keep_other(name, &key);
            return;
        }
        let backup = state.keys.get(&name).is_some_and(|k| k.backup && k.key == key);
        let new = StoredKey { key, key_ts, verified: author.is_some(), sendable: false, backup };
        if let Some(old) = state.keys.insert(name.clone(), new) {
            state.keep_other(name, &old.key);
        }
    }

    /// The newest own key that may be used for sending: key, `key_ts`, epoch.
    fn sending_key(&self, id: &[u8; 32]) -> Option<(SecretKey, u64, u64)> {
        let state = self.state();
        let own = state.keys.iter().filter(|(n, k)| n.conversation == *id && n.author == self.wallet && k.sendable);
        own.max_by_key(|(name, _)| name.epoch).and_then(|(name, k)| Some((k.key.clone(), k.key_ts?, name.epoch)))
    }

    /// Whether the key was made before post-quantum keys became mandatory. It then
    /// may have been delivered in a form that is no longer good enough.
    fn is_outdated(&self, key_ts: u64) -> bool {
        crate::pq_required_at(&self.network, now_ms()) && !crate::pq_required_at(&self.network, key_ts)
    }

    async fn key_for_sending(
        &self,
        client: &OgmaraClient,
        id: [u8; 32],
        peer: &str,
    ) -> Result<(SecretKey, u64), SdkError> {
        let turn = self.turn(&id);
        let _turn = turn.lock().await;
        if let Some((key, key_ts, epoch)) = self.sending_key(&id) {
            if self.is_outdated(key_ts) {
                return self.make_key(client, id, peer).await;
            }
            let result = match self.cover(client, id, peer, &key, key_ts, epoch).await {
                Ok(true) => self.make_key(client, id, peer).await.map(Some),
                Ok(false) => Ok(None),
                Err(e) => Err(e),
            };
            return Ok(result.unwrap_or_else(|e| {
                // Those who have the key can read the message anyway.
                warn!(error = %e, "could not look for new devices of the conversation");
                None
            }).unwrap_or((key, epoch)));
        }
        // Another own device may have made one, or this one before a restart.
        let slot = client.fetch_key(&self.device, Scope::Dm { id, peer }, &self.wallet, None).await?;
        match slot {
            KeySlot::Key(ReceivedKey { key, epoch, key_ts: Some(key_ts), author: Some(_) })
                if !self.is_outdated(key_ts) && key_ts <= now_ms() =>
            {
                // It may have been left behind before the recipient got it.
                if self.cover_now(client, id, peer, &key, key_ts, epoch, true).await? {
                    return self.make_key(client, id, peer).await;
                }
                self.use_key(id, epoch, &key, key_ts);
                Ok((key, epoch))
            }
            _ => self.make_key(client, id, peer).await,
        }
    }

    /// Encrypt with this key from now on.
    fn use_key(&self, id: [u8; 32], epoch: u64, key: &SecretKey, key_ts: u64) {
        let stored = StoredKey { key: key.clone(), key_ts: Some(key_ts), verified: true, sendable: true, backup: false };
        let mut state = self.state();
        let name = self.own(id, epoch);
        if let Some(old) = state.keys.insert(name.clone(), stored) {
            state.keep_other(name, &old.key);
        }
        state.covered_at.insert((id, epoch), Instant::now());
    }

    /// Give the own key to devices that do not have it yet. `true`: that is no longer
    /// possible for one of them, it needs a new one. Only while holding the turn.
    async fn cover(
        &self,
        client: &OgmaraClient,
        id: [u8; 32],
        peer: &str,
        key: &SecretKey,
        key_ts: u64,
        epoch: u64,
    ) -> Result<bool, SdkError> {
        // Nodes refuse a key from the future; another own device's clock is ahead.
        if key_ts > now_ms() || self.is_outdated(key_ts) {
            return Ok(false);
        }
        {
            let mut state = self.state();
            if state.covered_at.get(&(id, epoch)).is_some_and(|at| at.elapsed() < COVER_PAUSE) {
                return Ok(false);
            }
            state.covered_at.insert((id, epoch), Instant::now());
        }
        let result = self.cover_now(client, id, peer, key, key_ts, epoch, false).await;
        if result.is_err() {
            self.state().covered_at.remove(&(id, epoch));
        }
        result
    }

    /// Returns the same as [`Self::cover`]. `must_reach`: fail if no device of `peer` can have the key afterwards.
    #[allow(clippy::too_many_arguments)]
    async fn cover_now(
        &self,
        client: &OgmaraClient,
        id: [u8; 32],
        peer: &str,
        key: &SecretKey,
        key_ts: u64,
        epoch: u64,
        must_reach: bool,
    ) -> Result<bool, SdkError> {
        let (theirs, listed) = client.key_targets(peer).await?;
        if must_reach && listed == 0 {
            return Err(SdkError::RecipientHasNoKeys);
        }
        let mine = client.key_targets(&self.wallet).await?.0;
        let done = self.state().covered.get(&(id, epoch)).cloned().unwrap_or_default();
        let mut missing: Vec<_> = theirs.into_iter().chain(mine).collect();
        missing.retain(|t| !done.contains(&t.name()) && t.device != *self.device.id());
        if !missing.is_empty() {
            let gate = client.wrap_gate().await?;
            for target in &missing {
                let sent = self.deliver(client, Scope::Dm { id, peer }, key, key_ts, epoch, target, gate).await?;
                if sent.is_some_and(|sent| sent.locked_out) {
                    return Ok(true);
                }
            }
        }
        let reached = || self.state().covered.get(&(id, epoch)).is_some_and(|c| c.iter().any(|(w, ..)| w == peer));
        if must_reach && !reached() {
            return Err(SdkError::RecipientNeedsUpdate);
        }
        Ok(false)
    }

    /// Deliver the key to one device and remember that.
    #[allow(clippy::too_many_arguments)]
    async fn deliver(
        &self,
        client: &OgmaraClient,
        scope: Scope<'_>,
        key: &SecretKey,
        key_ts: u64,
        epoch: u64,
        target: &Target,
        gate: WrapGate,
    ) -> Result<Option<Delivery>, SdkError> {
        let sent = client.deliver_key(key, key_ts, epoch, scope, target, gate).await?;
        if sent.as_ref().is_some_and(|sent| !sent.locked_out) {
            self.state().covered.entry((*scope.id(), epoch)).or_default().insert(target.name());
        }
        Ok(sent)
    }

    /// Make a new own key and deliver it. Only while holding the turn.
    async fn make_key(&self, client: &OgmaraClient, id: [u8; 32], peer: &str) -> Result<(SecretKey, u64), SdkError> {
        let scope = Scope::Dm { id, peer };
        // Checks that this is the configured node.
        client.node_binding().await?;
        let gate = client.wrap_gate().await?;
        let (mut theirs, listed) = client.key_targets(peer).await?;
        if listed == 0 {
            return Err(SdkError::RecipientHasNoKeys);
        }
        theirs.retain(|t| t.is_reachable(gate));
        if theirs.is_empty() {
            return Err(SdkError::RecipientNeedsUpdate);
        }
        let mut mine = client.key_targets(&self.wallet).await?.0;
        mine.retain(|t| t.device != *self.device.id() && t.is_reachable(gate));
        mine.push(client.own_target(&self.device)?);
        mine.sort_by_key(|t| t.device);

        for attempt in 0..MAX_ATTEMPTS {
            if attempt > 0 {
                // Of different length for each device, or they would meet again.
                let pause = 100 + u64::from(u16::from_be_bytes(crate::random_bytes())) % 900;
                tokio::time::sleep(Duration::from_millis(pause)).await;
            }
            // A fresh epoch, above everything either side used: the node keeps the
            // first key of an epoch, so a second one would reach only some devices.
            // Every failed question ends this, as the answer could be that epoch.
            let on_node = client.latest_own_epoch(&self.device, scope).await?;
            let peers = client.latest_epoch(&self.device, scope, peer).await?;
            let epoch = {
                let state = self.state();
                let names = |sure: bool| {
                    let of_it = state.keys.iter().filter(|(n, _)| n.conversation == id);
                    let of_it = of_it.filter(move |(n, k)| (n.author == self.wallet && k.verified) == sure);
                    of_it.map(|(n, _)| n.epoch)
                };
                let used = state.used_epoch.get(&id).copied().unwrap_or(0).max(names(true).max().unwrap_or(0));
                // Epochs grow by one. A node or the other side must not be able to
                // use them up; theirs need not even be lower than the own ones.
                let limit = used.saturating_add(MAX_EPOCH_LEAP);
                let others = names(false).chain([peers]).filter(|e| *e <= limit).max().unwrap_or(0);
                (on_node <= limit).then_some(on_node.max(others).max(used).saturating_add(1))
            };
            let Some(epoch) = epoch.filter(|epoch| *epoch <= MAX_EPOCH) else {
                return Err(SdkError::Protocol("the conversation has an impossible key epoch".into()));
            };

            let key: SecretKey = Zeroizing::new(crate::random_bytes());
            let key_ts = now_ms();
            self.state().used_epoch.insert(id, epoch);
            // Another own device may be doing the same. All start with the same
            // device, so exactly one of them wins there and goes on. If it stops
            // halfway, whoever finds the key next delivers the rest (`cover_now`).
            let Some(sent) = self.deliver(client, scope, &key, key_ts, epoch, &mine[0], gate).await? else {
                return Err(SdkError::Protocol("the node refuses keys for the own devices".into()));
            };
            if !client.holds_wrap(&mine[0], scope, epoch, &sent.wrapped).await? {
                debug!(epoch, "another own device was faster, trying again");
                self.state().covered.remove(&(id, epoch));
                continue;
            }
            let mut reached = false;
            for target in theirs.iter().chain(&mine[1..]) {
                let sent = self.deliver(client, scope, &key, key_ts, epoch, target, gate).await?;
                reached |= sent.is_some() && target.wallet == peer;
            }
            if !reached {
                return Err(SdkError::RecipientNeedsUpdate);
            }
            self.use_key(id, epoch, &key, key_ts);
            debug!(epoch, "new key for a conversation");
            return Ok((key, epoch));
        }
        Err(SdkError::Protocol("could not agree on a key with your other devices, try again".into()))
    }
}

fn dm_path(peer: &str) -> String {
    format!("/api/v1/dm/{}", encode_path(peer))
}

impl OgmaraClient {
    /// POST /api/v1/dm/{address} — send a message from
    /// [`DirectMessages::build_message`]. After an error send the same bytes
    /// again, see [`Self::send_envelope`].
    pub async fn send_dm_envelope(&self, recipient: &str, envelope: &[u8]) -> Result<serde_json::Value, SdkError> {
        self.post_envelope(&dm_path(recipient), envelope).await
    }

    /// GET /api/v1/dm/conversations — newest first.
    pub async fn get_dm_conversations(&self, page: u32, limit: u32) -> Result<Vec<DmConversation>, SdkError> {
        #[derive(Deserialize)]
        struct Answer {
            conversations: Vec<DmConversation>,
        }
        let answer: Answer =
            self.get_authenticated(&format!("/api/v1/dm/conversations?page={page}&limit={limit}")).await?;
        Ok(answer.conversations)
    }

    /// GET /api/v1/dm/{address}/messages — still encrypted, oldest first; see
    /// [`DirectMessages::messages`].
    pub async fn get_dm_messages(
        &self,
        peer: &str,
        before: Option<&[u8; 32]>,
        limit: u32,
    ) -> Result<MessagesResponse, SdkError> {
        let before = before.map(|id| format!("&before={}", hex::encode(id))).unwrap_or_default();
        self.get_authenticated(&format!("{}/messages?limit={limit}{before}", dm_path(peer))).await
    }

    /// GET /api/v1/dm/unread — number of unread messages by conversation, see
    /// [`conversation_id`] (hex). Without those that have none.
    pub async fn get_dm_unread(&self) -> Result<HashMap<String, u64>, SdkError> {
        #[derive(Deserialize)]
        struct Answer {
            unread: HashMap<String, u64>,
        }
        Ok(self.get_authenticated::<Answer>("/api/v1/dm/unread").await?.unread)
    }

    /// POST /api/v1/dm/{address}/read — everything up to now is read.
    pub async fn mark_dm_read(&self, peer: &str) -> Result<(), SdkError> {
        self.post_empty(&format!("{}/read", dm_path(peer))).await
    }

    /// Delete one of your own direct messages for both sides. Needs a wallet
    /// registered on-chain. `peer` is the other side of the conversation.
    pub async fn delete_dm(&self, peer: &str, msg_id: &[u8; 32]) -> Result<serde_json::Value, SdkError> {
        self.submit_dm(MessageType::DIRECT_MESSAGE_DELETE, peer, msg_id, None).await
    }

    /// Add your reaction to a direct message, or remove it. Not encrypted: the
    /// node sees the emoji.
    pub async fn react_to_dm(
        &self,
        peer: &str,
        msg_id: &[u8; 32],
        emoji: &str,
        remove: bool,
    ) -> Result<serde_json::Value, SdkError> {
        validate_emoji(emoji).map_err(SdkError::InvalidInput)?;
        self.submit_dm(MessageType::DIRECT_MESSAGE_REACTION, peer, msg_id, Some((emoji, remove))).await
    }

    async fn submit_dm(
        &self,
        msg_type: u8,
        peer: &str,
        msg_id: &[u8; 32],
        reaction: Option<(&str, bool)>,
    ) -> Result<serde_json::Value, SdkError> {
        address_to_public_key(peer, false)?;
        let payload = DmTargetPayload {
            target_id: *msg_id,
            recipient: peer,
            conversation_id: conversation_id(self.signer()?.wallet_address(), peer),
            emoji: reaction.map(|(emoji, _)| emoji),
            remove: reaction.map(|(_, remove)| remove),
        };
        self.submit(reqwest::Method::POST, &dm_path(peer), msg_type, &payload).await
    }
}
