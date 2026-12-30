//! Encrypted channels (protocol §8.1): private ones, and public ones that were
//! created with encryption, which is the default in the apps.
//!
//! ```rust,no_run
//! # use std::time::Duration;
//! # use ogmara_sdk::*;
//! # async fn example(client: OgmaraClient, keys: DeviceKeys) -> Result<(), SdkError> {
//! // `keys` are published, see `DeviceKeys`.
//! let channels = EncryptedChannels::new(&client, keys)?;
//! let channel = 1234;
//! channels.wait_until_ready(&client, channel, Duration::from_secs(180)).await?;
//! channels.send(&client, channel, &"Hello!".into()).await?;
//!
//! // Oldest first.
//! for message in channels.messages(&client, channel, None, 50).await? {
//!     if let MessageBody::Content { content, .. } = &message.body {
//!         println!("{}: {}", message.envelope.author, content.text);
//!     }
//! }
//! # Ok(())
//! # }
//! ```
//!
//! How it works: all members share one random key, wrapped for each of their
//! devices. Any member who has the key passes it on to new ones. Whenever somebody
//! leaves a private channel or is removed, the next member who writes makes a new
//! key. If several do at the same time, the nodes agree on one of them within two
//! minutes. Nobody can write in the channel until then; see [`ChannelKeyStatus`].
//!
//! A private channel is only on nodes that a member uses it on, and others answer
//! 404. So always use the same node, or get the channel to another one with
//! [`OgmaraClient::join_with_invite`] or [`OgmaraClient::fetch_private_channel`].
//!
//! The members of a private channel are proven by signatures. But a node can hide
//! that somebody was removed; then that member gets the next key too. A new member
//! only gets the current key, so older messages can stay unreadable for them.
//!
//! The node sees who writes, when and how much, answers, mentions and buttons, but
//! not the text and the files. **In a public channel anyone can join and gets the
//! key.** Encryption only makes it harder there to collect messages in bulk.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};
use zeroize::Zeroizing;

use crate::channels::PRIVATE_CHANNEL_ID_FLOOR;
use crate::client::extract_mentions;
use crate::key_delivery::{channel_scope, key_commitment, DeviceName, KeySlot, Misses, ReceivedKey, SecretKey, MAX_EPOCH, MAX_EPOCH_LEAP};
use crate::key_vault::{channel_key_name, KeyList};
use crate::member_proof::Removals;
use crate::posts::{now_ms, MAX_MENTIONS};
use crate::proof::Bytes;
use crate::sealed::{self, Prepared};
use crate::types::{encode_secret, id_as_bytes, optional_id_as_bytes, slice_as_bytes};
use crate::{
    encode_payload, validate_buttons, Attachment, ButtonRow, ChannelMembersResponse, ContentRating,
    DecryptedMessage, DeviceKeys, Envelope, MessageBody, MessageContent, MessageType, MessagesResponse,
    OgmaraClient, SdkError, SignedEnvelope, CHANNEL_TYPE_PRIVATE,
};

/// Longest encrypted content of a channel message, in bytes.
pub const MAX_ENCRYPTED_CHAT_CONTENT: usize = 8192;

/// How long the key of a public channel is used without asking the node again. That
/// of a private one is checked every time, as somebody may have been removed.
const CHECK_PAUSE: Duration = Duration::from_secs(10);
/// How long to wait before checking whether the channel is ready now.
const POLL_PAUSE: Duration = Duration::from_secs(10);
/// How often [`EncryptedChannels::send`] looks for new members.
const SHARE_PAUSE: Duration = Duration::from_secs(60);
/// Members looked at, and keys delivered, in one go. Nodes take 60 keys per minute.
const SHARE_BATCH: usize = 50;
/// How many members are looked at at the same time.
const SHARE_PARALLEL: usize = 8;
/// How long a member is left alone after a look at their devices.
const MEMBER_PAUSE: Duration = Duration::from_secs(300);
/// The same if there is no proof of the membership or no device yet.
const NEW_MEMBER_PAUSE: Duration = Duration::from_secs(60);
/// Most members of one channel that are considered.
const MAX_MEMBERS: u64 = 5000;
const MEMBERS_PER_PAGE: u32 = 200;
/// How long a proven membership counts when reading.
const PROVEN_PAUSE: Duration = Duration::from_secs(600);
/// Nodes accept keys up to this many epochs above their highest one.
const MAX_EPOCHS_AHEAD: u64 = 256;
/// A key that no node confirmed is not used for a new attempt after this time: it
/// could win against one that others use already.
const MAX_UNCONFIRMED_AGE_MS: u64 = 60_000;
/// How long nodes take to settle on a key, if they do not say.
const SETTLE_MS: u64 = 120_000;
/// Different keys that are kept for one epoch.
const MAX_KEYS_PER_EPOCH: usize = 4;
const MAX_ATTEMPTS: u32 = 4;
/// Age of a key after which a device that got a wrong wrap of it makes another key.
/// Limits how often that can happen in a channel.
const LOCKED_OUT_MS: u64 = 600_000;
const STATE_FORMAT: u8 = 1;

/// Whether this device can write in an encrypted channel now, see
/// [`EncryptedChannels::prepare`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChannelKeyStatus {
    Ready,
    /// There is a new key, and the nodes still have to settle on it.
    Settling { ready_in: Duration },
    /// The channel has a key which this device did not get yet. A member who has it
    /// has to be online, or another device of yours. If nobody has it any more, see
    /// [`EncryptedChannels::renew_key`].
    ///
    /// Also if this device replaced its [`DeviceKeys`], as nodes keep only one wrap
    /// of a key per device. It then makes a new key itself, at the earliest 10
    /// minutes after the last one. If no other member of a private channel can be proven
    /// it does not: call [`EncryptedChannels::renew_key`].
    WaitingForMember,
    /// Nobody has written here yet. The first key comes from the creator or a
    /// moderator.
    WaitingForModerator,
}

impl std::fmt::Display for ChannelKeyStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ready => f.write_str("ready"),
            Self::Settling { ready_in } => {
                write!(f, "the channel has a new key, ready in {} seconds", ready_in.as_secs())
            }
            Self::WaitingForMember => f.write_str("waiting for a member who has the key"),
            Self::WaitingForModerator => f.write_str("waiting for the creator or a moderator to make a key"),
        }
    }
}

/// A message for an encrypted channel.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChannelMessage {
    /// Text and files are encrypted. `reply_to` is not: nodes sort answers by it.
    pub content: MessageContent,
    /// Wallets to notify, not encrypted. Those written as `@klv1...` in the text are
    /// added.
    pub mentions: Vec<String>,
    /// Not encrypted: put nothing secret in there.
    pub buttons: Vec<ButtonRow>,
    pub content_rating: ContentRating,
    /// This message is the press of a button, so that apps hide it.
    pub via_button: bool,
}

impl From<MessageContent> for ChannelMessage {
    fn from(content: MessageContent) -> Self {
        Self { content, ..Default::default() }
    }
}

impl From<&str> for ChannelMessage {
    fn from(text: &str) -> Self {
        MessageContent::from(text).into()
    }
}

impl From<String> for ChannelMessage {
    fn from(text: String) -> Self {
        MessageContent::from(text).into()
    }
}

/// Result of [`EncryptedChannels::share_key`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KeyShare {
    /// Devices that got the key now.
    pub delivered: usize,
    /// Members whose devices were not looked at yet. Call it again for them, at
    /// most once a minute.
    pub remaining: usize,
}

/// Channel and epoch.
type EpochName = (u64, u64);

#[derive(Clone)]
struct StoredKey {
    key: SecretKey,
    /// Missing for keys from before nodes chose between them. They are never used
    /// for sending.
    key_ts: Option<u64>,
    /// Made here, or proven to be from a member.
    verified: bool,
    /// Good enough for writing, too: the proof was not one from before, when the member
    /// could still have been removed.
    fresh: bool,
    /// The nodes will not choose another one any more.
    settled: bool,
    /// Made here as the first key of a channel without other members. There is
    /// nobody who could make another one, so it is used at once.
    alone: bool,
}

/// What names a key among several for the same epoch.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Pair {
    key_ts: u64,
    commitment: [u8; 32],
}

impl StoredKey {
    fn pair(&self, (channel_id, epoch): EpochName) -> Option<Pair> {
        let key_ts = self.key_ts?;
        Some(Pair { key_ts, commitment: key_commitment(channel_scope(channel_id).id(), epoch, key_ts, &self.key) })
    }
}

/// Key to encrypt with.
#[derive(Clone)]
struct SendingKey {
    key: SecretKey,
    key_ts: u64,
    epoch: u64,
}

/// To whom the key of an epoch was given.
#[derive(Default)]
struct Shared {
    key_ts: u64,
    devices: HashSet<DeviceName>,
    /// When the devices of a member were looked at, and how long that is enough.
    looks: HashMap<String, (Instant, Duration)>,
}

impl Shared {
    /// Those of `members` to look at now, the most urgent first: whoever was never
    /// looked at, then whoever waits longest. Many members without devices must not
    /// keep the others from their turn.
    fn whose_turn(&self, mut members: Vec<String>) -> Vec<String> {
        members.retain(|m| self.looks.get(m).is_none_or(|(at, pause)| at.elapsed() >= *pause));
        let known: HashSet<_> = self.devices.iter().map(|(wallet, ..)| wallet).collect();
        members.sort_by_cached_key(|m| (self.looks.get(m).map(|(at, _)| *at), known.contains(m)));
        members
    }
}

#[derive(Default)]
struct State {
    keys: HashMap<EpochName, Vec<StoredKey>>,
    /// From the key vault, only for reading.
    backup: KeyList,
    /// Who made the private channels, as proven the first time. A node cannot name
    /// somebody else later.
    creators: HashMap<u64, String>,
    removals: Removals,
    /// Proven members, only for reading.
    proven: HashMap<(u64, String), Instant>,
    current: HashMap<u64, (SendingKey, Instant)>,
    shared: HashMap<EpochName, Shared>,
    shared_at: HashMap<u64, Instant>,
    /// `key_ts` of keys made here that no node has confirmed: nobody else has them.
    unconfirmed: HashMap<EpochName, u64>,
    misses: Misses<EpochName>,
    /// Held while the key of a channel is chosen or passed on.
    turns: HashMap<u64, Arc<tokio::sync::Mutex<()>>>,
}

/// The encrypted channels of one wallet on one device.
///
/// Make one and keep it: it remembers the keys. It works with every
/// [`OgmaraClient`] that signs for the same wallet, so you can change the node.
/// All methods take `&self` and may run at the same time.
///
/// After a restart it finds the newest keys on the node again. Store
/// [`Self::export`] to be independent of that and to keep what is known about
/// private channels and their members.
pub struct EncryptedChannels {
    wallet: String,
    network: String,
    device: DeviceKeys,
    state: Mutex<State>,
}

impl std::fmt::Debug for EncryptedChannels {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "EncryptedChannels({})", self.wallet)
    }
}

#[derive(Serialize)]
struct MessagePayload<'a> {
    channel_id: u64,
    content: &'static str,
    content_rating: ContentRating,
    #[serde(serialize_with = "optional_id_as_bytes")]
    reply_to: Option<[u8; 32]>,
    mentions: &'a [String],
    attachments: &'a [Attachment],
    #[serde(serialize_with = "slice_as_bytes")]
    enc_content: &'a [u8],
    #[serde(serialize_with = "slice_as_bytes")]
    enc_nonce: &'a [u8],
    key_epoch: u64,
    buttons: &'a [ButtonRow],
    via_button: bool,
}

#[derive(Serialize)]
struct EditPayload<'a> {
    #[serde(serialize_with = "id_as_bytes")]
    target_id: [u8; 32],
    channel_id: u64,
    content: &'static str,
    edited_at: u64,
    #[serde(serialize_with = "slice_as_bytes")]
    enc_content: &'a [u8],
    #[serde(serialize_with = "slice_as_bytes")]
    enc_nonce: &'a [u8],
    key_epoch: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    buttons: Option<&'a [ButtonRow]>,
}

/// A message or an edit, whichever fields it has.
#[derive(Deserialize)]
struct ReadPayload {
    channel_id: u64,
    #[serde(default)]
    content: String,
    #[serde(default)]
    reply_to: Option<Bytes>,
    #[serde(default)]
    enc_content: Option<Bytes>,
    #[serde(default)]
    enc_nonce: Option<Bytes>,
    #[serde(default)]
    key_epoch: Option<u64>,
}

#[derive(Deserialize)]
struct ChannelAnswer {
    channel: ChannelRecord,
    #[serde(default)]
    moderators: Vec<String>,
}

#[derive(Deserialize)]
struct ChannelRecord {
    channel_type: u8,
    #[serde(default)]
    creator: String,
    #[serde(default)]
    encryption_enabled: Option<bool>,
    /// Lowest epoch that nobody who left has the key of.
    #[serde(default)]
    key_epoch_floor: Option<u64>,
}

/// What the node says about the newest key of a channel.
#[derive(Deserialize)]
struct KeyAnswer {
    epoch: u64,
    state: String,
    #[serde(default)]
    key_commitment: Option<String>,
    #[serde(default)]
    key_ts: Option<u64>,
    #[serde(default)]
    recorded_at: Option<u64>,
    #[serde(rename = "final", default)]
    settled: bool,
    #[serde(default)]
    finality_ms: Option<u64>,
}

/// What this device has to know about a channel.
struct Channel {
    id: u64,
    /// Members have to be proven, and the key changes when somebody leaves.
    private: bool,
    /// This wallet may make the first key.
    may_start: bool,
    floor: u64,
}

#[derive(Serialize, Deserialize)]
struct Export {
    format: u8,
    wallet: String,
    network: String,
    keys: Vec<ExportedKey>,
    creators: Vec<(u64, String)>,
    removals: Vec<(u64, String, u64)>,
    shared: Vec<ExportedShare>,
    backup: KeyList,
}

/// Channel, epoch, `key_ts`, and the wallets and devices that have the key.
type ExportedShare = (u64, u64, u64, Vec<DeviceName>);

#[derive(Serialize, Deserialize)]
struct ExportedKey {
    channel_id: u64,
    epoch: u64,
    key: [u8; 32],
    key_ts: Option<u64>,
    verified: bool,
    fresh: bool,
    settled: bool,
    alone: bool,
}

impl Drop for ExportedKey {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.key);
    }
}

/// Whether the node refused a key with this reason.
fn refused(error: &SdkError, reasons: &[&str]) -> bool {
    matches!(error, SdkError::Api { message, .. } if reasons.iter().any(|r| message.contains(r)))
}

impl EncryptedChannels {
    /// For the wallet and network of `client`. Publish `device` first, see
    /// [`DeviceKeys`]: otherwise this device gets no keys.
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

    /// Like [`Self::new`], with what [`Self::export`] returned.
    pub fn restore(client: &OgmaraClient, device: DeviceKeys, exported: &[u8]) -> Result<Self, SdkError> {
        let channels = Self::new(client, device)?;
        let export: Export = rmp_serde::from_slice(exported)
            .map_err(|_| SdkError::InvalidInput("not exported channel keys".into()))?;
        if export.format != STATE_FORMAT || export.wallet != channels.wallet || export.network != channels.network {
            return Err(SdkError::InvalidInput("the exported keys belong to another wallet or network".into()));
        }
        let mut state = channels.state();
        for k in &export.keys {
            state.keys.entry((k.channel_id, k.epoch)).or_default().push(StoredKey {
                key: Zeroizing::new(k.key),
                key_ts: k.key_ts,
                verified: k.verified,
                fresh: k.fresh,
                settled: k.settled,
                alone: k.alone,
            });
        }
        state.creators.extend(export.creators);
        state.backup = export.backup;
        state.removals.extend(export.removals.into_iter().map(|(id, wallet, at)| ((id, wallet), at)));
        for (channel_id, epoch, key_ts, devices) in export.shared {
            let devices = devices.into_iter().collect();
            state.shared.insert((channel_id, epoch), Shared { key_ts, devices, looks: HashMap::new() });
        }
        drop(state);
        Ok(channels)
    }

    /// All keys and what goes with them as bytes, to store them. SECRET: whoever has
    /// them can read the channels. Store them again after sending and reading.
    pub fn export(&self) -> Result<Zeroizing<Vec<u8>>, SdkError> {
        let state = self.state();
        let keys = state.keys.iter().flat_map(|((channel_id, epoch), keys)| {
            keys.iter().map(|k| ExportedKey {
                channel_id: *channel_id,
                epoch: *epoch,
                key: *k.key,
                key_ts: k.key_ts,
                verified: k.verified,
                fresh: k.fresh,
                settled: k.settled,
                alone: k.alone,
            })
        });
        let shared = state.shared.iter().map(|((id, epoch), s)| (*id, *epoch, s.key_ts, s.devices.iter().cloned().collect()));
        let export = Export {
            format: STATE_FORMAT,
            wallet: self.wallet.clone(),
            network: self.network.clone(),
            keys: keys.collect(),
            creators: state.creators.iter().map(|(id, wallet)| (*id, wallet.clone())).collect(),
            removals: state.removals.iter().map(|((id, wallet), at)| (*id, wallet.clone(), *at)).collect(),
            shared: shared.collect(),
            backup: state.backup.clone(),
        };
        encode_secret(&export)
    }

    /// Get the channel ready for writing: fetches its key, or makes one if it is up
    /// to this wallet. [`Self::send`] does this too, so it is only needed to know
    /// the status beforehand.
    pub async fn prepare(&self, client: &OgmaraClient, channel_id: u64) -> Result<ChannelKeyStatus, SdkError> {
        self.check(client, channel_id)?;
        let turn = self.turn(channel_id);
        let _turn = turn.lock().await;
        Ok(self.choose_key(client, channel_id, false).await?.0)
    }

    /// Call [`Self::prepare`] until the channel is ready. Fails with
    /// [`SdkError::ChannelKeyNotReady`] after `timeout`; a new key takes about two
    /// minutes.
    pub async fn wait_until_ready(
        &self,
        client: &OgmaraClient,
        channel_id: u64,
        timeout: Duration,
    ) -> Result<(), SdkError> {
        let start = Instant::now();
        loop {
            let status = self.prepare(client, channel_id).await?;
            let pause = match status {
                ChannelKeyStatus::Ready => return Ok(()),
                ChannelKeyStatus::Settling { ready_in } => ready_in + Duration::from_secs(1),
                _ => POLL_PAUSE,
            };
            let left = timeout.saturating_sub(start.elapsed());
            if left.is_zero() {
                return Err(SdkError::ChannelKeyNotReady(status));
            }
            tokio::time::sleep(pause.min(left)).await;
        }
    }

    /// Encrypt and send a message.
    ///
    /// Fails with [`SdkError::ChannelKeyNotReady`] if this device cannot write there
    /// yet; nothing was sent then. Calling this again after another error can send
    /// it twice, unlike [`Self::build_message`] and [`OgmaraClient::send_envelope`].
    pub async fn send(
        &self,
        client: &OgmaraClient,
        channel_id: u64,
        message: &ChannelMessage,
    ) -> Result<serde_json::Value, SdkError> {
        let envelope = self.build_message(client, channel_id, message).await?;
        let answer = client.send_envelope(&envelope.bytes).await?;
        let due = self.state().shared_at.get(&channel_id).is_none_or(|at| at.elapsed() >= SHARE_PAUSE);
        if due {
            if let Err(e) = self.share_key(client, channel_id).await {
                // Those who have the key can read the message anyway.
                warn!(error = %e, channel_id, "could not pass the channel key on");
            }
        }
        Ok(answer)
    }

    /// Encrypt and sign a message without sending it. Send it with
    /// [`OgmaraClient::send_envelope`], and call [`Self::share_key`] from time to
    /// time so that new members can read it.
    pub async fn build_message(
        &self,
        client: &OgmaraClient,
        channel_id: u64,
        message: &ChannelMessage,
    ) -> Result<SignedEnvelope, SdkError> {
        validate_buttons(&message.buttons).map_err(SdkError::InvalidInput)?;
        let content = &message.content;
        let mut mentions = message.mentions.clone();
        mentions.extend(extract_mentions(&content.text).into_iter().filter(|m| !message.mentions.contains(m)));
        if mentions.len() > MAX_MENTIONS {
            return Err(SdkError::InvalidInput("too many mentions".into()));
        }
        let (prepared, key) = self.prepare_content(client, channel_id, content).await?;
        let (enc_content, enc_nonce) = prepared.seal(&key.key, channel_scope(channel_id).id(), key.epoch)?;
        let payload = encode_payload(&MessagePayload {
            channel_id,
            content: "",
            content_rating: message.content_rating,
            reply_to: content.reply_to,
            mentions: &mentions,
            attachments: &prepared.attachments,
            enc_content: &enc_content,
            enc_nonce: &enc_nonce,
            key_epoch: key.epoch,
            buttons: &message.buttons,
            via_button: message.via_button,
        })?;
        client.sign_raw_envelope(client.signer()?, MessageType::CHAT_MESSAGE, &payload).await
    }

    /// Replace the content of one of your own encrypted messages. Needs a wallet
    /// registered on-chain.
    ///
    /// `content` replaces the text and `media`: change the content that you
    /// decrypted and pass it on. `reply_to` always stays as it was. `buttons`:
    /// `None` keeps them, an empty list removes them.
    pub async fn edit(
        &self,
        client: &OgmaraClient,
        channel_id: u64,
        msg_id: &[u8; 32],
        content: &MessageContent,
        buttons: Option<&[ButtonRow]>,
    ) -> Result<serde_json::Value, SdkError> {
        validate_buttons(buttons.unwrap_or_default()).map_err(SdkError::InvalidInput)?;
        let (prepared, key) = self.prepare_content(client, channel_id, content).await?;
        let (enc_content, enc_nonce) = prepared.seal(&key.key, channel_scope(channel_id).id(), key.epoch)?;
        let payload = EditPayload {
            target_id: *msg_id,
            channel_id,
            content: "",
            edited_at: now_ms(),
            enc_content: &enc_content,
            enc_nonce: &enc_nonce,
            key_epoch: key.epoch,
            buttons,
        };
        client.submit_message(MessageType::CHAT_EDIT, &payload).await
    }

    /// Messages of a channel, oldest first: the newest ones, or those before the
    /// message `before`. At most 100. Contains deleted ones.
    ///
    /// If a key cannot be fetched, the message is there with
    /// [`MessageBody::KeyMissing`].
    pub async fn messages(
        &self,
        client: &OgmaraClient,
        channel_id: u64,
        before: Option<&[u8; 32]>,
        limit: u32,
    ) -> Result<Vec<DecryptedMessage>, SdkError> {
        self.check(client, channel_id)?;
        let before = before.map(hex::encode);
        let answer: MessagesResponse =
            client.get_channel_messages(channel_id, limit, before.as_deref(), None).await?;
        let mut messages = Vec::with_capacity(answer.messages.len());
        let mut ask = true;
        for envelope in answer.messages {
            let body = match self.read(client, &envelope, Some(channel_id), ask).await {
                Ok(body) => body,
                Err(e) => {
                    warn!(error = %e, channel_id, "could not fetch the key of a message");
                    ask = false;
                    self.read(client, &envelope, Some(channel_id), ask).await?
                }
            };
            messages.push(DecryptedMessage { envelope, body });
        }
        Ok(messages)
    }

    /// Read a message from [`OgmaraClient::get_channel_messages`] or
    /// [`crate::WsEvent::Message`]. In the second case it can also be an edit: the
    /// result is then the new content of the message `target_msg_id`, without
    /// `reply_to`.
    ///
    /// An error means that the key could not be fetched; try again.
    pub async fn decrypt(&self, client: &OgmaraClient, envelope: &Envelope) -> Result<MessageBody, SdkError> {
        self.check_wallet(client)?;
        self.read(client, envelope, None, true).await
    }

    /// `expected`: the channel it should be from. `ask`: whether the node may be asked
    /// for the key.
    async fn read(
        &self,
        client: &OgmaraClient,
        envelope: &Envelope,
        expected: Option<u64>,
        ask: bool,
    ) -> Result<MessageBody, SdkError> {
        if envelope.deleted {
            return Ok(MessageBody::Deleted);
        }
        if !matches!(envelope.msg_type, MessageType::CHAT_MESSAGE | MessageType::CHAT_EDIT) {
            return Ok(MessageBody::Unreadable);
        }
        let Ok(payload) = rmp_serde::from_slice::<ReadPayload>(&envelope.payload) else {
            return Ok(MessageBody::Unreadable);
        };
        if expected.is_some_and(|expected| expected != payload.channel_id) {
            return Ok(MessageBody::Unreadable);
        }
        let Some(content) = payload.enc_content else { return Ok(MessageBody::Unencrypted(payload.content)) };
        let (Some(nonce), Some(epoch @ 1..=MAX_EPOCH)) =
            (payload.enc_nonce.and_then(|n| n.array()), payload.key_epoch)
        else {
            return Ok(MessageBody::Unreadable);
        };
        let scope = channel_scope(payload.channel_id);
        let reply_to = payload.reply_to.and_then(|id| id.array());
        let open = |key: &SecretKey, verified| {
            let mut content = sealed::open(key, scope.id(), epoch, &content.0, &nonce)?;
            content.reply_to = reply_to;
            Some(MessageBody::Content { content, verified })
        };

        let name = (payload.channel_id, epoch);
        let (known, backup, ask, unusable) = {
            let state = self.state();
            let ask = ask && state.misses.may_ask(&name, |n| n.0 == name.0);
            let known = state.keys.get(&name).cloned().unwrap_or_default();
            (known, state.backup.of_channel(scope.id(), epoch), ask, state.misses.is_unusable(&name))
        };
        // A proven key first: the same one may also be there without proof.
        if let Some(body) = known.iter().filter(|k| k.verified).find_map(|k| open(&k.key, true)) {
            return Ok(body);
        }
        let unproven = known.iter().filter(|k| !k.verified).map(|k| &k.key);
        let body = unproven.chain(&backup).find_map(|key| open(key, false));
        // For one that is not proven, the evidence may exist by now.
        if !ask {
            let have = !known.is_empty() || !backup.is_empty() || unusable;
            return Ok(body.unwrap_or(if have { MessageBody::Unreadable } else { MessageBody::KeyMissing }));
        }
        let slot = match client.fetch_key(&self.device, scope, "", Some(epoch)).await {
            Ok(slot) => slot,
            Err(e) => return body.ok_or(e),
        };
        let unusable = !matches!(slot, KeySlot::Empty) || !known.is_empty() || !backup.is_empty();
        // Kept only if it fits: any member can deliver wrong ones.
        if let KeySlot::Key(received) = slot {
            if let Some(unproven) = open(&received.key, false) {
                let stored = self.judge(client, payload.channel_id, received, false).await.unwrap_or_else(|(key, e)| {
                    debug!(error = %e, "could not check who a channel key is from");
                    key
                });
                let body = if stored.verified { open(&stored.key, true) } else { None };
                if body.is_none() {
                    self.state().misses.note_doubt(name);
                }
                self.keep(name, stored);
                return Ok(body.unwrap_or(unproven));
            }
        }
        let mut state = self.state();
        if let Some(body) = body {
            state.misses.note_doubt(name);
            return Ok(body);
        }
        state.misses.note(name, unusable);
        Ok(if unusable { MessageBody::Unreadable } else { MessageBody::KeyMissing })
    }

    /// Give the key of the channel to members and devices that do not have it yet.
    /// Every member should do this now and then, best when somebody joined
    /// ([`crate::WsEvent::ChannelMembersChanged`]). [`Self::send`] does it at most
    /// once a minute.
    ///
    /// Does nothing if this device does not have the key itself. Looks at up to 50
    /// members in one go, see [`KeyShare::remaining`].
    pub async fn share_key(&self, client: &OgmaraClient, channel_id: u64) -> Result<KeyShare, SdkError> {
        self.check(client, channel_id)?;
        let turn = self.turn(channel_id);
        let _turn = turn.lock().await;
        self.state().shared_at.insert(channel_id, Instant::now());
        match self.choose_key(client, channel_id, false).await? {
            (_, Some(key), private) => self.share(client, channel_id, private, &key).await,
            _ => Ok(KeyShare::default()),
        }
    }

    /// Use a new key from now on. The next messages need it, also those of others,
    /// so nobody can write for about two minutes.
    ///
    /// Every call makes another one. Not needed after somebody left a private channel
    /// or was removed. It helps after you revoked a device, and if nobody has the
    /// current key any more; the messages written with that one stay unreadable.
    ///
    /// Also after the error that the node does not have the newest key, but only if
    /// other nodes give the same one: then a node lied to this device before.
    pub async fn renew_key(&self, client: &OgmaraClient, channel_id: u64) -> Result<ChannelKeyStatus, SdkError> {
        self.check(client, channel_id)?;
        let turn = self.turn(channel_id);
        let _turn = turn.lock().await;
        Ok(self.choose_key(client, channel_id, true).await?.0)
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

    /// Keys for the key vault, under the names there. Without new ones that may still
    /// lose against another one.
    pub(crate) fn for_backup(&self) -> KeyList {
        let state = self.state();
        let safe = |k: &&StoredKey| {
            let old = k.key_ts.is_none_or(|ts| ts.saturating_add(2 * SETTLE_MS) < now_ms());
            k.settled || k.alone || old
        };
        let own = state.keys.iter().flat_map(|((channel_id, epoch), keys)| {
            let name = channel_key_name(channel_scope(*channel_id).id(), *epoch);
            // Marked if only the node vouches for it.
            let name = move |k: &StoredKey| if k.verified { name.clone() } else { format!("{name}#ns1") };
            keys.iter().filter(safe).map(move |k| (name(k), k.key.clone()))
        });
        let mut list = state.backup.clone();
        list.add(&KeyList(own.collect()));
        list
    }

    /// Keep keys from the key vault. Returns how many are new here.
    pub(crate) fn add_backup(&self, keys: &KeyList) -> usize {
        self.state().backup.add(keys)
    }

    fn check(&self, client: &OgmaraClient, channel_id: u64) -> Result<(), SdkError> {
        if channel_id == 0 {
            return Err(SdkError::InvalidInput("channel_id must not be 0".into()));
        }
        self.check_wallet(client)
    }

    fn turn(&self, channel_id: u64) -> Arc<tokio::sync::Mutex<()>> {
        self.state().turns.entry(channel_id).or_default().clone()
    }

    /// Whether the key was made before post-quantum keys became mandatory. It then
    /// may have been delivered in a form that is no longer good enough.
    fn is_outdated(&self, key_ts: u64) -> bool {
        crate::pq_required_at(&self.network, now_ms()) && !crate::pq_required_at(&self.network, key_ts)
    }

    async fn prepare_content(
        &self,
        client: &OgmaraClient,
        channel_id: u64,
        content: &MessageContent,
    ) -> Result<(Prepared, SendingKey), SdkError> {
        // It has its own place in the message.
        let content = MessageContent { reply_to: None, ..content.clone() };
        let prepared = Prepared::new(&content, MAX_ENCRYPTED_CHAT_CONTENT)?;
        self.check(client, channel_id)?;
        let turn = self.turn(channel_id);
        let _turn = turn.lock().await;
        let recent = self.state().current.get(&channel_id).cloned();
        if let Some((key, _)) = recent.filter(|(_, at)| at.elapsed() < CHECK_PAUSE) {
            return Ok((prepared, key));
        }
        match self.choose_key(client, channel_id, false).await? {
            (ChannelKeyStatus::Ready, Some(key), _) => Ok((prepared, key)),
            (status, ..) => Err(SdkError::ChannelKeyNotReady(status)),
        }
    }

    /// Remember a key. One that is there already only gains in trust.
    fn keep(&self, name: EpochName, new: StoredKey) {
        let mut state = self.state();
        let keys = state.keys.entry(name).or_default();
        if let Some(k) = keys.iter_mut().find(|k| k.key == new.key && (k.key_ts == new.key_ts || !k.verified)) {
            if new.verified && !k.verified {
                *k = new;
            } else {
                k.settled |= new.settled;
                k.fresh |= new.verified && new.fresh;
            }
            return;
        }
        if keys.len() >= MAX_KEYS_PER_EPOCH {
            let Some(worst) = keys.iter().position(|k| !k.verified).or(keys.iter().position(|k| !k.settled)) else {
                return;
            };
            keys.remove(worst);
        }
        keys.push(new);
    }

    /// Find out whether a key that was picked up is really from a member. On an
    /// error the key comes back as not verified. `now`: a proof from before is not
    /// enough, as it is about writing.
    async fn judge(
        &self,
        client: &OgmaraClient,
        channel_id: u64,
        received: ReceivedKey,
        now: bool,
    ) -> Result<StoredKey, (StoredKey, SdkError)> {
        let ReceivedKey { key, key_ts, author, .. } = received;
        let mut stored = StoredKey { key, key_ts, verified: false, fresh: true, settled: false, alone: false };
        let Some(author) = author else { return Ok(stored) };
        if !self.is_private(channel_id) || author == self.wallet {
            stored.verified = true;
            return Ok(stored);
        }
        let name = (channel_id, author);
        if !now && self.state().proven.get(&name).is_some_and(|at| at.elapsed() < PROVEN_PAUSE) {
            (stored.verified, stored.fresh) = (true, false);
            return Ok(stored);
        }
        match self.proven_members(client, channel_id, std::slice::from_ref(&name.1)).await {
            Ok(proven) => {
                stored.verified = !proven.is_empty();
                if stored.verified {
                    let mut state = self.state();
                    state.proven.retain(|_, at| at.elapsed() < PROVEN_PAUSE);
                    state.proven.insert(name, Instant::now());
                }
                Ok(stored)
            }
            Err(e) => Err((stored, e)),
        }
    }

    /// By its ID, which no node can change, or because it was proven before.
    fn is_private(&self, channel_id: u64) -> bool {
        channel_id >= PRIVATE_CHANNEL_ID_FLOOR || self.state().creators.contains_key(&channel_id)
    }

    async fn proven_members(
        &self,
        client: &OgmaraClient,
        channel_id: u64,
        wallets: &[String],
    ) -> Result<Vec<String>, SdkError> {
        let (creator, mut removals) = {
            let state = self.state();
            let removals = state.removals.iter().filter(|((id, _), _)| *id == channel_id);
            (state.creators.get(&channel_id).cloned(), removals.map(|(k, v)| (k.clone(), *v)).collect::<Removals>())
        };
        let result = client.proven_members(channel_id, creator, wallets, &mut removals).await;
        let mut state = self.state();
        for (name, at) in removals {
            state.proven.remove(&name);
            let known = state.removals.entry(name).or_default();
            *known = at.max(*known);
        }
        let mut found = result?;
        if let Some(creator) = found.creator {
            state.creators.entry(channel_id).or_insert(creator);
        }
        // Whoever was removed meanwhile, in an answer to another question.
        found.proven.retain(|w| wallets.contains(w));
        Ok(found.proven)
    }

    async fn channel(&self, client: &OgmaraClient, channel_id: u64) -> Result<(Channel, KeyAnswer), SdkError> {
        let paths = (format!("/api/v1/channels/{channel_id}"), format!("/api/v1/channels/{channel_id}/key-commitment"));
        let (record, newest) = tokio::try_join!(
            client.get_authenticated::<ChannelAnswer>(&paths.0),
            client.get_authenticated::<KeyAnswer>(&paths.1),
        )?;
        let ChannelAnswer { channel, moderators } = record;
        let rotates = self.is_private(channel_id);
        let private = rotates || channel.channel_type == CHANNEL_TYPE_PRIVATE;
        if !private && channel.encryption_enabled != Some(true) {
            return Err(SdkError::InvalidInput("this channel is not encrypted, use OgmaraClient::send_message".into()));
        }
        // Only for private ones: a node must not make people change the key of a
        // public channel.
        let floor = if rotates { channel.key_epoch_floor.unwrap_or(0) } else { 0 };
        if newest.epoch > MAX_EPOCH || floor > newest.epoch + MAX_EPOCHS_AHEAD {
            return Err(SdkError::Protocol("the channel has an impossible key epoch".into()));
        }
        let may_start = channel.creator == self.wallet || moderators.contains(&self.wallet);
        Ok((Channel { id: channel_id, private, may_start, floor }, newest))
    }

    /// Whether a new key for a private channel could be passed on to anyone.
    async fn reaches_somebody(&self, client: &OgmaraClient, channel_id: u64) -> Result<bool, SdkError> {
        let members = client.channel_members_page(channel_id, 1).await?.members;
        let others = members.into_iter().map(|m| m.address).filter(|a| *a != self.wallet && a.starts_with("klv1"));
        let others: Vec<_> = others.take(MEMBERS_PER_PAGE as usize).collect();
        Ok(!others.is_empty() && !self.proven_members(client, channel_id, &others).await?.is_empty())
    }

    /// The stored key that the nodes chose, if this device has it.
    fn stored(&self, name: EpochName, pair: Pair) -> Option<StoredKey> {
        let state = self.state();
        state.keys.get(&name)?.iter().find(|k| k.verified && k.fresh && k.pair(name) == Some(pair)).cloned()
    }

    /// Settle on the key to write with. Also returns whether the channel is private,
    /// and the key even if it is not ready for writing. Only while holding the turn.
    async fn choose_key(
        &self,
        client: &OgmaraClient,
        channel_id: u64,
        renew: bool,
    ) -> Result<(ChannelKeyStatus, Option<SendingKey>, bool), SdkError> {
        self.state().current.remove(&channel_id);
        let mut first_epoch = None;
        for _ in 0..MAX_ATTEMPTS {
            let (channel, newest) = self.channel(client, channel_id).await?;
            let private = channel.private;
            let floor = channel.floor;
            let epoch = newest.epoch;
            let name = (channel_id, epoch);
            // Until there is a new one, from here or from somebody else.
            let renew = renew && *first_epoch.get_or_insert(epoch) == epoch;

            // Another node was ahead of this one. Making a key here would split the
            // members into two groups.
            if renew {
                let ahead = |n: &EpochName| n.0 == channel_id && n.1 > epoch;
                let mut state = self.state();
                let ahead = state.keys.iter_mut().filter(|(n, _)| ahead(n));
                ahead.for_each(|(_, keys)| keys.iter_mut().for_each(|k| k.settled = false));
            }
            let known = |s: &State| {
                let settled = s.keys.iter().filter(|(n, keys)| n.0 == channel_id && keys.iter().any(|k| k.verified && k.settled));
                settled.map(|(n, _)| n.1).max().unwrap_or(0)
            };
            if known(&self.state()) > epoch {
                return Err(SdkError::Protocol("this node does not have the newest key of the channel yet, see renew_key".into()));
            }

            let next = match newest.state.as_str() {
                "none" if epoch == 0 => {
                    if !channel.may_start {
                        return Ok((ChannelKeyStatus::WaitingForModerator, None, private));
                    }
                    floor.max(1)
                }
                // From before nodes chose between keys: it may differ among members.
                "legacy" => {
                    if !private && !channel.may_start && !renew {
                        return Ok((ChannelKeyStatus::WaitingForModerator, None, private));
                    }
                    floor.max(epoch + 1)
                }
                "arbitrated" if epoch > 0 => {
                    let commitment = newest.key_commitment.and_then(|c| hex::decode(c).ok()?.try_into().ok());
                    let (Some(commitment), Some(key_ts)) = (commitment, newest.key_ts) else {
                        return Err(SdkError::Protocol("the node's answer about the channel key is incomplete".into()));
                    };
                    let pair = Pair { key_ts, commitment };
                    let mut mine = self.stored(name, pair);
                    let mut locked_out = false;
                    if mine.is_none() && epoch >= floor {
                        let slot = client.fetch_key(&self.device, channel_scope(channel_id), "", Some(epoch)).await?;
                        // The node keeps only one wrap per device, so nobody can help
                        // if it is wrong: for older keys of this device, or from a
                        // hostile member.
                        locked_out = matches!(slot, KeySlot::Unusable);
                        if let KeySlot::Key(received) = slot {
                            let author = received.author.clone();
                            let key = self.judge(client, channel_id, received, true).await.map_err(|(_, e)| e)?;
                            // Not if only the proof is missing, as it may still come. But
                            // for somebody who was removed it never will.
                            let removed = author.is_some_and(|a| self.state().removals.contains_key(&(channel_id, a)));
                            locked_out = key.pair(name) != Some(pair) || !key.verified && removed;
                            self.keep(name, key);
                            mine = self.stored(name, pair);
                        }
                    }
                    if let (Some(key), true) = (&mut mine, newest.settled) {
                        key.settled = true;
                        self.keep(name, key.clone());
                    }
                    locked_out &= newest.settled && now_ms().saturating_sub(key_ts) > LOCKED_OUT_MS;
                    // A key that nobody else can get would lock out all others.
                    if locked_out && private {
                        locked_out = self.reaches_somebody(client, channel_id).await?;
                    }
                    let outdated = private && mine.as_ref().is_some_and(|k| k.settled) && self.is_outdated(key_ts);
                    if !renew && !outdated && !locked_out && epoch >= floor {
                        let ready_in = newest.recorded_at.map_or(SETTLE_MS, |at| {
                            at.saturating_add(newest.finality_ms.unwrap_or(SETTLE_MS)).saturating_sub(now_ms()).clamp(1000, SETTLE_MS)
                        });
                        return Ok(self.use_key(&channel, epoch, mine, newest.settled, Duration::from_millis(ready_in)));
                    }
                    floor.max(epoch + 1)
                }
                _ => return Err(SdkError::Protocol("the node's answer about the channel key makes no sense".into())),
            };
            let sure = {
                let state = self.state();
                let verified = state.keys.iter().filter(|(n, keys)| n.0 == channel_id && keys.iter().any(|k| k.verified));
                verified.map(|(n, _)| n.1).max().unwrap_or(0)
            };
            if next > sure.saturating_add(MAX_EPOCH_LEAP) {
                return Err(SdkError::Protocol("the channel has an impossible key epoch".into()));
            }
            self.make_key(client, &channel, next).await?;
        }
        Err(SdkError::Protocol("could not agree on a key for the channel, try again".into()))
    }

    /// The nodes chose the key `mine` for `epoch`, the newest one. `None` if this
    /// device does not have it. `settled`: they will not change their mind.
    fn use_key(
        &self,
        channel: &Channel,
        epoch: u64,
        mine: Option<StoredKey>,
        settled: bool,
        ready_in: Duration,
    ) -> (ChannelKeyStatus, Option<SendingKey>, bool) {
        let usable = |k: &StoredKey, epoch| Some(SendingKey { key: k.key.clone(), key_ts: k.key_ts?, epoch });
        let ready = |key: SendingKey| {
            if !channel.private {
                self.state().current.insert(channel.id, (key.clone(), Instant::now()));
            }
            (ChannelKeyStatus::Ready, Some(key), channel.private)
        };
        let key = mine.as_ref().and_then(|k| usable(k, epoch));
        if let (Some(key), true) = (&key, settled || mine.is_some_and(|k| k.alone) && epoch == 1) {
            return ready(key.clone());
        }
        if !channel.private && !settled {
            // Nobody has to be kept out, so the previous key is as good meanwhile.
            let older = {
                let state = self.state();
                let keys = state.keys.iter().filter(|(n, _)| n.0 == channel.id && n.1 < epoch);
                let keys = keys.flat_map(|(n, keys)| keys.iter().map(|k| (n.1, k)));
                let best = keys.filter(|(_, k)| k.verified && k.settled).max_by_key(|(epoch, _)| *epoch);
                best.and_then(|(epoch, k)| usable(k, epoch))
            };
            if let Some(older) = older {
                return ready(older);
            }
        }
        match key {
            Some(_) => (ChannelKeyStatus::Settling { ready_in }, key, channel.private),
            None => (ChannelKeyStatus::WaitingForMember, None, channel.private),
        }
    }

    /// Make a key for `epoch` and pass it on, unless somebody else was faster or the
    /// node wants another epoch. Only while holding the turn.
    async fn make_key(&self, client: &OgmaraClient, channel: &Channel, epoch: u64) -> Result<(), SdkError> {
        if epoch > MAX_EPOCH {
            return Err(SdkError::Protocol("the channel has an impossible key epoch".into()));
        }
        let name = (channel.id, epoch);
        // Checks that this is the configured node.
        client.node_binding().await?;
        let gate = client.wrap_gate().await?;
        // Others need the entry to give this device their keys.
        let own = client.key_targets(&self.wallet).await?.0;
        let me = client.own_target(&self.device)?;
        if !own.iter().any(|t| t.name() == me.name()) {
            return Err(SdkError::InvalidInput("publish the device keys first, see DeviceKeys".into()));
        }
        let first = client.channel_members_page(channel.id, 1).await?;
        let alone = epoch == 1 && first.total == 1 && first.members.iter().all(|m| m.address == self.wallet);

        // The answer to the last attempt may have got lost: then this one succeeds.
        let recent = |k: &&StoredKey| {
            k.verified && !k.settled && k.key_ts.is_some_and(|ts| now_ms().saturating_sub(ts) < MAX_UNCONFIRMED_AGE_MS)
        };
        let again = {
            let state = self.state();
            let made = state.unconfirmed.get(&name).copied();
            let keys = state.keys.get(&name).filter(|_| made.is_some());
            keys.and_then(|keys| keys.iter().find(|k| k.key_ts == made && recent(k))).cloned()
        };
        let mut new = again.unwrap_or_else(|| StoredKey {
            key: Zeroizing::new(crate::random_bytes()),
            key_ts: Some(now_ms()),
            verified: true,
            fresh: true,
            settled: false,
            alone: false,
        });
        new.alone = alone;
        let key_ts = new.key_ts.unwrap_or_default();
        self.forget(name, &new.key);
        self.keep(name, new.clone());
        self.state().unconfirmed.insert(name, key_ts);

        let scope = channel_scope(channel.id);
        match client.deliver_key(&new.key, key_ts, epoch, scope, &me, gate).await {
            Ok(Some(_)) => {}
            Ok(None) => return Err(SdkError::Protocol("the node refuses keys for this device".into())),
            // Somebody else's key won, or time passed. Look again what the node has.
            Err(e)
                if refused(&e, &["key_commitment_conflict", "key_ts_stale", "key_epoch_below_floor", "key_epoch_evicted"]) =>
            {
                debug!(channel_id = channel.id, epoch, "the node has another key for the channel");
                self.forget(name, &new.key);
                return Ok(());
            }
            // It may have arrived, so the key is kept.
            Err(e) => return Err(e),
        }
        debug!(channel_id = channel.id, epoch, "new key for a channel");
        let key = SendingKey { key: new.key, key_ts, epoch };
        {
            let mut state = self.state();
            let shared = Shared { key_ts, devices: HashSet::from([me.name()]), looks: HashMap::new() };
            state.shared.retain(|(id, _), _| *id != channel.id);
            state.shared.insert(name, shared);
            state.unconfirmed.remove(&name);
            state.shared_at.insert(channel.id, Instant::now());
        }
        if let Err(e) = self.share(client, channel.id, channel.private, &key).await {
            warn!(error = %e, channel_id = channel.id, "could not pass the new channel key on to everyone");
        }
        Ok(())
    }

    fn forget(&self, name: EpochName, key: &SecretKey) {
        if let Some(keys) = self.state().keys.get_mut(&name) {
            keys.retain(|k| k.key != *key);
        }
    }

    /// Give the key to members that do not have it yet, as far as one go allows.
    async fn share(
        &self,
        client: &OgmaraClient,
        channel_id: u64,
        private: bool,
        key: &SendingKey,
    ) -> Result<KeyShare, SdkError> {
        if private && self.is_outdated(key.key_ts) {
            return Ok(KeyShare::default());
        }
        let name = (channel_id, key.epoch);
        let mut members: Vec<String> = Vec::new();
        for page in 1.. {
            let answer = client.channel_members_page(channel_id, page).await?;
            // A device that joined before it was linked is no wallet.
            let wallets = answer.members.iter().take(MEMBERS_PER_PAGE as usize).map(|m| &m.address).filter(|a| a.starts_with("klv1"));
            members.extend(wallets.cloned());
            let seen = u64::from(page) * u64::from(MEMBERS_PER_PAGE);
            if answer.members.is_empty() || seen >= answer.total.min(MAX_MEMBERS) {
                break;
            }
        }
        members.sort_unstable();
        members.dedup();
        members.retain(|m| *m != self.wallet);

        let (mut batch, remaining) = {
            let mut state = self.state();
            // From here on others have it.
            state.unconfirmed.remove(&name);
            state.shared.retain(|(id, epoch), _| *id != channel_id || *epoch >= key.epoch);
            let shared = state.shared.entry(name).or_default();
            if shared.key_ts != key.key_ts {
                *shared = Shared { key_ts: key.key_ts, ..Default::default() };
            }
            shared.looks.retain(|m, _| members.binary_search(m).is_ok());
            members = shared.whose_turn(members);
            let rest = members.split_off(members.len().min(SHARE_BATCH));
            (members, rest.len())
        };
        let mut unproven: HashSet<_> = batch.iter().cloned().collect();
        if private && !batch.is_empty() {
            batch = self.proven_members(client, channel_id, &batch).await?;
        }
        batch.iter().for_each(|m| {
            unproven.remove(m);
        });
        batch.push(self.wallet.clone());
        self.note_look(name, unproven, NEW_MEMBER_PAUSE);

        let mut share = KeyShare { delivered: 0, remaining };
        let (mut gate, mut sent) = (None, 0);
        let scope = channel_scope(channel_id);
        let count = batch.len();
        let devices = futures_util::stream::iter(batch)
            .map(|wallet| async move { client.key_targets(&wallet).await.map(|(targets, _)| (wallet, targets)) });
        let mut devices = devices.buffer_unordered(SHARE_PARALLEL).enumerate();
        while let Some((at, looked)) = devices.next().await {
            let (wallet, targets) = looked?;
            let pause = if targets.is_empty() { NEW_MEMBER_PAUSE } else { MEMBER_PAUSE };
            for target in targets {
                let device = target.name();
                let has_it = self.state().shared.get(&name).is_some_and(|s| s.devices.contains(&device));
                if has_it || target.device == *self.device.id() {
                    continue;
                }
                let gate = match gate {
                    Some(gate) => gate,
                    None => *gate.insert(client.wrap_gate().await?),
                };
                if sent >= SHARE_BATCH {
                    share.remaining += count - at;
                    return Ok(share);
                }
                sent += 1;
                match client.deliver_key(&key.key, key.key_ts, key.epoch, scope, &target, gate).await {
                    Ok(Some(delivery)) => {
                        share.delivered += usize::from(!delivery.already_there);
                        if let Some(shared) = self.state().shared.get_mut(&name) {
                            shared.devices.insert(device);
                        }
                    }
                    Ok(None) => debug!(wallet, "a device needs an update to get channel keys"),
                    // Enough for this minute. The rest is for the next time.
                    Err(SdkError::Api { status: 429, .. }) => {
                        share.remaining += count - at;
                        return Ok(share);
                    }
                    Err(e) if refused(&e, &["key_commitment_conflict", "key_ts_stale"]) => {
                        self.state().current.remove(&channel_id);
                        return Err(e);
                    }
                    // Something about this one device, e.g. it just left.
                    Err(SdkError::Api { status: 400 | 403 | 404, message }) => {
                        debug!(wallet, message, "the node refused a channel key for a device");
                    }
                    Err(e) => return Err(e),
                }
            }
            self.note_look(name, [wallet], pause);
        }
        Ok(share)
    }

    /// The next look at `members` is due after `pause`.
    fn note_look(&self, name: EpochName, members: impl IntoIterator<Item = String>, pause: Duration) {
        if let Some(shared) = self.state().shared.get_mut(&name) {
            shared.looks.extend(members.into_iter().map(|m| (m, (Instant::now(), pause))));
        }
    }
}

impl OgmaraClient {
    async fn channel_members_page(&self, channel_id: u64, page: u32) -> Result<ChannelMembersResponse, SdkError> {
        self.get_authenticated(&format!(
            "/api/v1/channels/{channel_id}/members?page={page}&limit={MEMBERS_PER_PAGE}"
        ))
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_member_gets_a_turn() {
        let members: Vec<_> = (0..180).map(|n| format!("{n:03}")).collect();
        let mut shared = Shared::default();
        shared.devices.insert((members[0].clone(), [0; 32], [0; 32]));
        let mut seen = HashSet::new();
        for minute in 0..4 {
            let batch: Vec<_> = shared.whose_turn(members.clone()).into_iter().take(SHARE_BATCH).collect();
            assert_eq!(batch.contains(&members[0]), minute == 3, "has the key already");
            seen.extend(batch.iter().cloned());
            // None of them has a device, and a minute passes.
            shared.looks.extend(batch.into_iter().map(|m| (m, (Instant::now(), NEW_MEMBER_PAUSE))));
            shared.looks.values_mut().for_each(|(at, _)| *at -= NEW_MEMBER_PAUSE);
        }
        assert_eq!(seen.len(), members.len());
    }
}
