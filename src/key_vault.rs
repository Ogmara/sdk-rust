//! The key vault: the wallet's backup of its message keys on the nodes (protocol
//! §2.5). With it a new device can read older messages.
//!
//! ```rust,no_run
//! # use ogmara_sdk::*;
//! # async fn example(client: OgmaraClient, signer: WalletSigner, dms: DirectMessages, channels: EncryptedChannels) -> Result<(), SdkError> {
//! let vault = KeyVault::unlock(&signer)?;
//! // On a new device:
//! vault.restore(&client, &dms, &channels).await?;
//! // Now and then, when there are new keys:
//! let backup = vault.back_up(&client, &dms, &channels).await?;
//! if !backup.is_stored() {
//!     println!("No backup here. Ask the user, see `KeyVault::create`.");
//! }
//! # Ok(())
//! # }
//! ```
//!
//! **Never call [`KeyVault::create`] without asking the user.** The node may just not
//! know about a vault yet, and a new one replaces it.
//!
//! All devices and apps of the wallet share one vault. It is encrypted, and only
//! the wallet can open it. Nodes keep two versions: the second one can also be
//! opened with a recovery code, which the apps create. This SDK keeps both up to
//! date but never makes a second version itself, because that would invalidate the
//! recovery code of one it does not know about.
//!
//! After the user changed the recovery code in an app, first make sure that this
//! device's node has the change. If it still has the vault from before, a backup
//! brings the old recovery code back into force.
//!
//! Keys of direct messages for which the node had no evidence are marked as such.
//! This SDK reads with them, but the apps do not yet.
//!
//! The keys of the devices themselves ([`crate::DeviceKeys`]) are not in there.

use std::collections::{HashMap, HashSet};

use reqwest::Method;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use zeroize::Zeroizing;

use crate::auth::{address_to_public_key, WalletSigner};
use crate::crypto::{aead_decrypt, aead_encrypt, hkdf_sha256, random_bytes};
use crate::key_delivery::{SecretKey, MAX_EPOCH};
use crate::posts::now_ms;
use crate::proof::{klever_signed, Bytes};
use crate::types::{encode_secret, slice_as_bytes};
use crate::{
    normalize_wallet_sig, DirectMessages, EncryptedChannels, MessageType, OgmaraClient, SdkError,
    FEATURE_KEY_VAULT_V2,
};

/// The text that opens the vault once the wallet has signed it, see
/// [`KeyVault::unlock_with_signature`]. **The signature is as secret as the keys.**
pub const KEY_VAULT_TEXT: &str = "ogmara-keyvault-v1";

/// Same limit as in the apps. Nodes take 2 MiB.
const MAX_CONTENT: usize = 1_572_864;
/// Size of a key without its name.
const ENTRY_OVERHEAD: usize = 37;
const MAX_HEADER: usize = 64 * 1024;
const MAX_SLOTS: usize = 16;
/// Slot that is opened with the wallet's signature.
const SLOT_SIGNATURE: u8 = 1;
/// First number for a second key of the same channel and epoch. Older apps use
/// those below for themselves.
const FIRST_ALTERNATE: u32 = 5;
const LAST_ALTERNATE: u32 = 64;

/// Opens the key vault of one wallet. Contains secrets.
pub struct KeyVault {
    wallet: String,
    public_key: [u8; 32],
    v1_key: SecretKey,
    v2_slot_key: SecretKey,
}

impl std::fmt::Debug for KeyVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "KeyVault({})", self.wallet)
    }
}

/// What the node has of one version of the vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum VaultStatus {
    /// Nothing, or the node does not support this version. Another node may have
    /// one.
    Missing,
    /// Opened. After [`KeyVault::back_up`] all keys are in there, except
    /// [`VaultReport::left_out`] and those that are only a few minutes old.
    Open,
    /// Cannot be opened with the wallet's signature. It is left as it is.
    Unreadable,
    /// From a newer app. It is left as it is.
    NeedsUpdate,
}

/// Result of [`KeyVault::restore`] and [`KeyVault::back_up`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultReport {
    pub v1: VaultStatus,
    pub v2: VaultStatus,
    /// Keys that were new: for this device, or in the vault.
    pub new_keys: usize,
    /// Keys of this device that did not fit into the vault. Those that others made
    /// only get a part of it, so that nobody can fill it up: 512 of each other side of a
    /// conversation, 2048 of each channel.
    pub left_out: usize,
}

impl VaultReport {
    /// Whether a vault could be opened. If not, nothing was restored or stored.
    pub fn is_stored(&self) -> bool {
        [self.v1, self.v2].contains(&VaultStatus::Open)
    }
}

/// Names and keys in the order in which they were read.
#[derive(Default, Clone)]
pub(crate) struct KeyList(pub Vec<(String, SecretKey)>);

impl KeyList {
    /// Add keys that are missing here, without changing or removing any. Another key
    /// under the same name gets a new one. Returns how many were added.
    pub(crate) fn add(&mut self, other: &KeyList) -> usize {
        self.add_if(other, |_| true)
    }

    /// Like [`Self::add`], but only what `fits`, which gets the name.
    fn add_if(&mut self, other: &KeyList, mut fits: impl FnMut(&str) -> bool) -> usize {
        let mut names = HashSet::new();
        // With whether only a node vouches for it.
        let mut keys: HashMap<String, Vec<(SecretKey, bool)>> = HashMap::new();
        for (name, key) in &self.0 {
            names.insert(name.clone());
            keys.entry(base(name).into()).or_default().push((key.clone(), of_node(name)));
        }
        let before = self.0.len();
        for (name, key) in &other.0 {
            let base = base(name);
            let known = keys.entry(base.into()).or_default();
            let of_node = of_node(name);
            // One that is proven now is added again, as apps may drop the others.
            if !usable(name) || known.iter().any(|(k, only_node)| k == key && *only_node <= of_node) {
                continue;
            }
            if !fits(name) {
                continue;
            }
            let mut name = name.clone();
            if names.contains(&name) {
                let numbered = (FIRST_ALTERNATE..).map(|n| match n {
                    _ if of_node => format!("{base}#ns{n}"),
                    ..=LAST_ALTERNATE => format!("{base}#alt{n}"),
                    _ => format!("{base}#ovf{n}"),
                });
                name = numbered.into_iter().find(|n| !names.contains(n)).unwrap_or(name);
            }
            known.push((key.clone(), of_node));
            names.insert(name.clone());
            self.0.push((name, key.clone()));
        }
        self.0.len() - before
    }

    /// All keys of a channel for one epoch.
    pub(crate) fn of_channel(&self, scope: &[u8; 32], epoch: u64) -> Vec<SecretKey> {
        let wanted = channel_key_name(scope, epoch);
        self.0.iter().filter(|(name, _)| base(name) == wanted).map(|(_, key)| key.clone()).collect()
    }
}

pub(crate) fn channel_key_name(scope: &[u8; 32], epoch: u64) -> String {
    format!("{}:{epoch}", hex::encode(scope))
}

/// Decrypted content of a vault.
#[derive(Default, Clone)]
struct Content {
    /// `{conversation}:{epoch}:{author}`, with `#alt5`, ... for further keys, which
    /// apps keep without using them
    conv: KeyList,
    /// `{channel scope}:{epoch}` with `#pri`, `#alt5`, ... for further keys
    chan: KeyList,
}

impl<'de> Deserialize<'de> for KeyList {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = KeyList;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("keys by name")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<KeyList, A::Error> {
                let mut list = Vec::new();
                while let Some((name, key)) = map.next_entry::<String, Bytes>()? {
                    let key = Zeroizing::new(key.0);
                    let key = key.as_slice().try_into().map_err(|_| serde::de::Error::custom("not a key"))?;
                    list.push((name, Zeroizing::new(key)));
                }
                Ok(KeyList(list))
            }
        }
        deserializer.deserialize_map(Visitor)
    }
}

impl Serialize for KeyList {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        struct Key<'a>(&'a [u8; 32]);
        impl Serialize for Key<'_> {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_bytes(self.0)
            }
        }
        serializer.collect_map(self.0.iter().map(|(name, key)| (name, Key(key))))
    }
}

/// Unknown fields would get lost when writing.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Plain {
    #[serde(default)]
    conv: KeyList,
    #[serde(default)]
    chan: KeyList,
}

/// The part of a channel key's name that says for what it is.
fn base(name: &str) -> &str {
    name.split(['#', '~']).next().unwrap_or(name)
}

/// Most keys of one other side of a conversation. They can make one per message.
const MAX_FOREIGN: usize = 512;
/// Most keys of one channel. A new one takes the nodes two minutes.
const MAX_CHANNEL: usize = 2048;

/// How far the vault may be filled with a key like this.
fn share(name: &str, wallet: &str) -> usize {
    if of_node(name) {
        MAX_CONTENT / 4
    } else if base(name).splitn(3, ':').nth(2) == Some(wallet) {
        // The own ones for direct messages always have room left.
        MAX_CONTENT - 1024
    } else {
        MAX_CONTENT / 4 * 3
    }
}

/// The conversation and author, or the channel.
fn group(name: &str) -> String {
    let mut parts = base(name).splitn(3, ':');
    [parts.next(), parts.nth(1)].map(|part| part.unwrap_or_default()).join(":")
}

/// Whether only a node vouches for the key. Apps drop these first.
fn of_node(name: &str) -> bool {
    name.contains("#ns")
}

impl Content {
    fn read(plain: &[u8]) -> Option<Self> {
        rmp_serde::from_slice(plain).ok().map(|Plain { conv, chan }| Self { conv, chan })
    }

    fn write(&self) -> Result<Zeroizing<Vec<u8>>, SdkError> {
        let plain = Plain { conv: self.conv.clone(), chan: self.chan.clone() };
        let bytes = encode_secret(&plain)?;
        if bytes.len() > MAX_CONTENT {
            return Err(SdkError::InvalidInput("the key vault is full".into()));
        }
        Ok(bytes)
    }

    /// Add what is missing here and fits, without changing or removing anything.
    /// Returns how many keys were added, and how many did not fit.
    fn add(&mut self, other: &Content, wallet: &str) -> (usize, usize) {
        let mut size = 0;
        let mut groups: HashMap<String, usize> = HashMap::new();
        for (name, _) in self.conv.0.iter().chain(&self.chan.0) {
            size += name.len() + ENTRY_OVERHEAD;
            *groups.entry(group(name)).or_default() += 1;
        }
        let mut left_out = 0;
        let mut fits = |name: &str, most: usize| {
            let share = share(name, wallet);
            let count = groups.entry(group(name)).or_default();
            let fits = size < share && (*count < most || share > MAX_CONTENT / 4 * 3);
            if fits {
                // It may get a longer name.
                size += name.len() + ENTRY_OVERHEAD + 10;
                *count += 1;
            } else {
                left_out += 1;
            }
            fits
        };
        // The own ones first, then the newest.
        let sorted = |list: &KeyList| {
            let mut list = list.clone();
            let number = |name: &str| base(name).split(':').nth(1).and_then(epoch);
            list.0.sort_by_cached_key(|(name, _)| std::cmp::Reverse((share(name, wallet), number(name))));
            list
        };
        let conv = self.conv.add_if(&sorted(&other.conv), |name| fits(name, MAX_FOREIGN));
        let chan = self.chan.add_if(&sorted(&other.chan), |name| fits(name, MAX_CHANNEL));
        (conv + chan, left_out)
    }

    /// Whether all of `other` is in here, under any name.
    fn has_all(&self, other: &Content) -> bool {
        self.conv.clone().add(&other.conv) == 0 && self.chan.clone().add(&other.chan) == 0
    }

    /// Conversation, epoch, author, key, and whether a device had proof for it.
    fn conversations(&self) -> impl Iterator<Item = ([u8; 32], u64, &str, &SecretKey, bool)> {
        self.conv.0.iter().filter_map(|(name, key)| {
            let mut parts = name.splitn(3, ':');
            let (id, epoch) = (scope(parts.next()?)?, epoch(parts.next()?)?);
            let author = parts.next().map(base).filter(|a| address_to_public_key(a, false).is_ok())?;
            Some((id, epoch, author, key, !of_node(name)))
        })
    }
}

/// JavaScript apps cannot read a vault with this name in it.
fn usable(name: &str) -> bool {
    name != "__proto__"
}

fn scope(text: &str) -> Option<[u8; 32]> {
    hex::decode(text).ok()?.try_into().ok()
}

fn epoch(text: &str) -> Option<u64> {
    text.parse().ok().filter(|e| (1..=MAX_EPOCH).contains(e))
}

/// How a node hands out a vault, both versions.
#[derive(Deserialize)]
struct Record {
    #[serde(default)]
    header: Vec<u8>,
    nonce: Vec<u8>,
    encrypted_vault: Vec<u8>,
    format_version: u64,
}

#[derive(Serialize)]
struct Payload<'a> {
    #[serde(serialize_with = "slice_as_bytes", skip_serializing_if = "<[u8]>::is_empty")]
    header: &'a [u8],
    #[serde(serialize_with = "slice_as_bytes")]
    nonce: &'a [u8],
    #[serde(serialize_with = "slice_as_bytes")]
    encrypted_vault: &'a [u8],
    format_version: u8,
    updated_at: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    v: u64,
    slots: Vec<Slot>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Slot {
    kind: u8,
    id: Bytes,
    nonce: Bytes,
    wrapped_vrk: Bytes,
}

impl Header {
    /// `None` if it is not what this version knows.
    fn read(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_HEADER {
            return None;
        }
        let header: Self = rmp_serde::from_slice(bytes).ok()?;
        let mut seen = HashSet::new();
        let fits = |s: &Slot| {
            (1..=32).contains(&s.id.0.len()) && s.nonce.0.len() == 24 && s.wrapped_vrk.0.len() == 48
        };
        let valid = header.v == 2
            && (1..=MAX_SLOTS).contains(&header.slots.len())
            && header.slots.iter().all(|s| fits(s) && seen.insert((s.kind, s.id.0.clone())));
        valid.then_some(header)
    }
}

/// A vault that was opened, with what it takes to write it again.
struct Opened {
    content: Content,
    seal: Seal,
}

enum Seal {
    V1,
    /// The header stays exactly as it is, so that everything that opens the vault
    /// goes on doing so.
    V2 { root_key: SecretKey, header: Vec<u8> },
}

fn derive(secret: &[u8], salt: &[u8], info: &[u8]) -> Result<SecretKey, SdkError> {
    let bytes = Zeroizing::new(hkdf_sha256(secret, salt, info, 32)?);
    let mut key = Zeroizing::new([0; 32]);
    key.copy_from_slice(&bytes);
    Ok(key)
}

fn v1_aad() -> Vec<u8> {
    [KEY_VAULT_TEXT.as_bytes(), &[1]].concat()
}

fn v2_body_key(root_key: &SecretKey) -> Result<SecretKey, SdkError> {
    derive(&**root_key, b"", b"ogmara-keyvault-v2-body")
}

fn v2_aad(header: &[u8]) -> Vec<u8> {
    [b"ogmara-keyvault-v2".as_slice(), &Keccak256::digest(header)].concat()
}

impl KeyVault {
    /// Needs the wallet's own key. For a linked device see
    /// [`Self::unlock_with_signature`].
    pub fn unlock(signer: &WalletSigner) -> Result<Self, SdkError> {
        if signer.is_device() {
            return Err(SdkError::InvalidInput(
                "only the wallet can open the key vault: have it sign KEY_VAULT_TEXT and use unlock_with_signature".into(),
            ));
        }
        Self::from_signature(signer.wallet_address(), Zeroizing::new(signer.sign_message(KEY_VAULT_TEXT.as_bytes())))
    }

    /// With the signature of `wallet` for [`KEY_VAULT_TEXT`] in the Klever message
    /// format, as wallet apps return it. Fails if another account signed.
    pub fn unlock_with_signature(wallet: &str, signature: &str) -> Result<Self, SdkError> {
        Self::from_signature(wallet, Zeroizing::new(normalize_wallet_sig(signature)?))
    }

    fn from_signature(wallet: &str, signature: Zeroizing<[u8; 64]>) -> Result<Self, SdkError> {
        let public_key = address_to_public_key(wallet, false)?;
        // Wallet apps sign with the account that is active there. A key from the
        // wrong one would open nothing.
        if !klever_signed(&public_key, KEY_VAULT_TEXT.as_bytes(), &*signature) {
            return Err(SdkError::InvalidInput("the signature is not from this wallet".into()));
        }
        Ok(Self {
            wallet: wallet.into(),
            public_key,
            v1_key: derive(&*signature, b"ogmara-keyvault-salt-v1", b"xchacha20poly1305")?,
            v2_slot_key: derive(&*signature, b"ogmara-keyvault-v2-sig", b"ogmara-vault-kek-v2")?,
        })
    }

    /// Get the keys that this device does not have yet. They are only used for
    /// reading, and messages opened with them are not marked as `verified`.
    pub async fn restore(
        &self,
        client: &OgmaraClient,
        dms: &DirectMessages,
        channels: &EncryptedChannels,
    ) -> Result<VaultReport, SdkError> {
        self.check(client, dms, channels)?;
        let (v1, v2) = self.fetch(client).await?;
        let new_keys = keep([&v2, &v1], dms, channels);
        Ok(VaultReport { v1: status(&v1), v2: status(&v2), new_keys, left_out: 0 })
    }

    /// Add the keys of this device to the vault. Everything that is in there stays,
    /// and nothing is sent if there is nothing new.
    ///
    /// If the node has no vault, nothing happens, see [`VaultReport::is_stored`] and
    /// [`Self::create`]. Do not do this on several devices at exactly the same
    /// time: the last one wins, and the others have to repeat it.
    pub async fn back_up(
        &self,
        client: &OgmaraClient,
        dms: &DirectMessages,
        channels: &EncryptedChannels,
    ) -> Result<VaultReport, SdkError> {
        self.check(client, dms, channels)?;
        let (v1, v2) = self.fetch(client).await?;
        // A node can have an older vault than others, and the newest one wins. So
        // this device remembers what it reads and stores it with its own keys. It
        // also brings what only one version has into the other one.
        keep([&v2, &v1], dms, channels);
        let own = own_keys(dms, channels);
        let (mut new_keys, mut left_out) = (0, 0);
        for opened in [&v2, &v1].into_iter().flatten() {
            let mut content = opened.content.clone();
            let (added, too_many) = content.add(&own, &self.wallet);
            left_out = too_many.max(left_out);
            if added > 0 {
                self.publish(client, &content, &opened.seal).await?;
            }
            new_keys = added.max(new_keys);
        }
        Ok(VaultReport { v1: status(&v1), v2: status(&v2), new_keys, left_out })
    }

    /// Make the first vault of a wallet, with the keys of this device.
    ///
    /// Fails if the node has one already. **It cannot see one that only other nodes
    /// have, for example shortly after the wallet's first contact with this node.
    /// The new one replaces it there**, with all keys in it. So do this only if the
    /// user confirms that no other app or device has made a backup.
    pub async fn create(
        &self,
        client: &OgmaraClient,
        dms: &DirectMessages,
        channels: &EncryptedChannels,
    ) -> Result<VaultReport, SdkError> {
        self.check(client, dms, channels)?;
        if !matches!(self.fetch(client).await?, (Err(VaultStatus::Missing), Err(VaultStatus::Missing))) {
            return Err(SdkError::InvalidInput("the wallet has a key vault already".into()));
        }
        let mut content = Content::default();
        let (new_keys, left_out) = content.add(&own_keys(dms, channels), &self.wallet);
        self.publish(client, &content, &Seal::V1).await?;
        Ok(VaultReport { v1: VaultStatus::Open, v2: VaultStatus::Missing, new_keys, left_out })
    }

    fn check(
        &self,
        client: &OgmaraClient,
        dms: &DirectMessages,
        channels: &EncryptedChannels,
    ) -> Result<(), SdkError> {
        if client.signer()?.wallet_address() != self.wallet {
            return Err(SdkError::InvalidInput("the key vault belongs to another wallet".into()));
        }
        dms.check_wallet(client)?;
        channels.check_wallet(client)
    }

    async fn fetch(&self, client: &OgmaraClient) -> Result<(Result<Opened, VaultStatus>, Result<Opened, VaultStatus>), SdkError> {
        // Checks that this is the configured node and network.
        client.node_binding().await?;
        let v1 = self.fetch_v1(client).await?;
        let v2 = if client.health().await?.supports(FEATURE_KEY_VAULT_V2) {
            self.fetch_v2(client).await?
        } else {
            Err(VaultStatus::Missing)
        };
        Ok((v1, v2))
    }

    async fn fetch_v1(&self, client: &OgmaraClient) -> Result<Result<Opened, VaultStatus>, SdkError> {
        // Any other 404 does not say that there is none.
        match client.get_authenticated::<Record>("/api/v1/key-vault").await {
            Ok(record) => Ok(self.open_v1(&record)),
            Err(SdkError::Api { status: 404, message }) if message == "no key vault found" => Ok(Err(VaultStatus::Missing)),
            Err(e) => Err(e),
        }
    }

    async fn fetch_v2(&self, client: &OgmaraClient) -> Result<Result<Opened, VaultStatus>, SdkError> {
        match client.get_authenticated::<Record>("/api/v1/key-vault-v2").await {
            Ok(record) => self.open_v2(record),
            Err(SdkError::Api { status: 404, message }) if message.contains("dm_sync_head") => Ok(Err(VaultStatus::Missing)),
            Err(e) => Err(e),
        }
    }

    fn open_v1(&self, record: &Record) -> Result<Opened, VaultStatus> {
        let nonce = record.nonce.as_slice().try_into().ok().filter(|_| record.format_version == 1);
        let nonce = nonce.ok_or(VaultStatus::NeedsUpdate)?;
        let plain = aead_decrypt(&self.v1_key, nonce, &record.encrypted_vault, &v1_aad());
        let plain = Zeroizing::new(plain.map_err(|_| VaultStatus::Unreadable)?);
        let content = Content::read(&plain).ok_or(VaultStatus::NeedsUpdate)?;
        Ok(Opened { content, seal: Seal::V1 })
    }

    fn open_v2(&self, record: Record) -> Result<Result<Opened, VaultStatus>, SdkError> {
        let (Some(header), Ok(nonce), 2) =
            (Header::read(&record.header), record.nonce.as_slice().try_into(), record.format_version)
        else {
            return Ok(Err(VaultStatus::NeedsUpdate));
        };
        for slot in &header.slots {
            if slot.kind != SLOT_SIGNATURE || slot.id.0 != self.public_key {
                continue;
            }
            let aad = [b"ogmara-vault-slot-v2".as_slice(), &[slot.kind], &slot.id.0].concat();
            let Some(slot_nonce) = slot.nonce.array() else { continue };
            let Ok(root_key) = aead_decrypt(&self.v2_slot_key, &slot_nonce, &slot.wrapped_vrk.0, &aad) else { continue };
            let root_key = Zeroizing::new(root_key);
            let Ok(root_key) = <[u8; 32]>::try_from(root_key.as_slice()) else { continue };
            let root_key = Zeroizing::new(root_key);
            let body_key = v2_body_key(&root_key)?;
            let Ok(plain) = aead_decrypt(&body_key, nonce, &record.encrypted_vault, &v2_aad(&record.header)) else {
                continue;
            };
            let Some(content) = Content::read(&Zeroizing::new(plain)) else {
                return Ok(Err(VaultStatus::NeedsUpdate));
            };
            return Ok(Ok(Opened { content, seal: Seal::V2 { root_key, header: record.header } }));
        }
        Ok(Err(VaultStatus::Unreadable))
    }

    /// Encrypt and store, and check that the node has it.
    async fn publish(&self, client: &OgmaraClient, content: &Content, seal: &Seal) -> Result<(), SdkError> {
        let plain = content.write()?;
        let nonce: [u8; 24] = random_bytes();
        let (msg_type, format_version, header, encrypted_vault) = match seal {
            Seal::V1 => (MessageType::KEY_VAULT_SYNC, 1, [].as_slice(), aead_encrypt(&self.v1_key, &nonce, &plain, &v1_aad())?),
            Seal::V2 { root_key, header } => {
                let sealed = aead_encrypt(&*v2_body_key(root_key)?, &nonce, &plain, &v2_aad(header))?;
                (MessageType::KEY_VAULT_SYNC_V2, 2, header.as_slice(), sealed)
            }
        };
        let payload =
            Payload { header, nonce: &nonce, encrypted_vault: &encrypted_vault, format_version, updated_at: now_ms() };
        let _: serde_json::Value = client.submit(Method::POST, "/api/v1/messages", msg_type, &payload).await?;
        let stored = match seal {
            Seal::V1 => self.fetch_v1(client).await?,
            Seal::V2 { .. } => self.fetch_v2(client).await?,
        };
        // Another device may have written at the same time.
        if !stored.is_ok_and(|s| s.content.has_all(content)) {
            return Err(SdkError::Protocol(
                "the node did not keep the key backup, try again; in a few minutes if this device's clock is slow".into(),
            ));
        }
        Ok(())
    }
}

fn status(vault: &Result<Opened, VaultStatus>) -> VaultStatus {
    vault.as_ref().err().copied().unwrap_or(VaultStatus::Open)
}

/// Everything for the vault that this device has.
fn own_keys(dms: &DirectMessages, channels: &EncryptedChannels) -> Content {
    let conv = dms.for_backup().into_iter();
    let conv = conv.map(|(id, epoch, author, key, proven)| {
        let mark = if proven { "" } else { "#ns1" };
        (format!("{}:{epoch}:{author}{mark}", hex::encode(id)), key)
    });
    Content { conv: KeyList(conv.collect()), chan: channels.for_backup() }
}

/// Keep what was read on this device. Returns how many keys were new.
fn keep(vaults: [&Result<Opened, VaultStatus>; 2], dms: &DirectMessages, channels: &EncryptedChannels) -> usize {
    let contents = vaults.into_iter().flatten().map(|opened| &opened.content);
    contents.map(|c| dms.add_backup(c.conversations()) + channels.add_backup(&c.chan)).sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn vectors() -> Value {
        let all: Value = serde_json::from_str(include_str!("../tests/fixtures/pq-vectors.json")).unwrap();
        all["vault_v2"].clone()
    }

    fn bytes(value: &Value) -> Vec<u8> {
        hex::decode(value.as_str().unwrap()).unwrap()
    }

    fn vault(v: &Value) -> KeyVault {
        let hrp = bech32::Hrp::parse("klv").unwrap();
        let wallet = bech32::encode::<bech32::Bech32>(hrp, &bytes(&v["wallet_pubkey"])).unwrap();
        KeyVault::unlock_with_signature(&wallet, v["signature"].as_str().unwrap()).unwrap()
    }

    fn record(v: &Value) -> Record {
        Record {
            header: bytes(&v["header"]),
            nonce: bytes(&v["nonce"]),
            encrypted_vault: bytes(&v["encrypted_vault"]),
            format_version: 2,
        }
    }

    fn list(entries: &[(&str, u8)]) -> KeyList {
        KeyList(entries.iter().map(|(name, key)| (name.to_string(), Zeroizing::new([*key; 32]))).collect())
    }

    fn names(list: &KeyList) -> Vec<(&str, u8)> {
        list.0.iter().map(|(name, key)| (name.as_str(), key[0])).collect()
    }

    #[test]
    fn opens_the_vectors_of_sdk_js() {
        let v = vectors();
        let vault = vault(&v);
        assert_eq!(vault.v1_key.to_vec(), bytes(&v["v1_backup_key"]));
        assert_eq!(vault.v2_slot_key.to_vec(), bytes(&v["sig_kek"]));
        let opened = vault.open_v2(record(&v)).unwrap().unwrap_or_else(|_| panic!());
        for (part, list) in [("conv", &opened.content.conv), ("chan", &opened.content.chan)] {
            let expected = v["keyring"][part].as_object().unwrap();
            assert_eq!(list.0.len(), expected.len());
            assert!(list.0.iter().all(|(name, key)| key.to_vec() == bytes(&expected[name])));
        }
        assert_eq!(opened.content.conversations().count(), 1);
        let scope = [0xcd; 32];
        assert_eq!(opened.content.chan.of_channel(&scope, 3).len(), 1);
        assert_eq!(opened.content.write().unwrap().to_vec(), bytes(&v["plaintext"]), "written like sdk-js does");
        let Seal::V2 { root_key, header } = opened.seal else { panic!() };
        assert_eq!((root_key.to_vec(), header), (bytes(&v["vrk"]), bytes(&v["header"])));
    }

    #[test]
    fn leaves_alone_what_it_does_not_know() {
        let v = vectors();
        let vault = vault(&v);
        let cases = v["needs_update"].as_array().unwrap().iter().map(|c| (c, "header"));
        let cases = cases.chain(v["needs_update_body"].as_array().unwrap().iter().map(|c| (c, "encrypted_vault")));
        for (case, field) in cases {
            let mut changed = v.clone();
            changed[field] = case[field].clone();
            let opened = vault.open_v2(record(&changed)).unwrap();
            assert_eq!(status(&opened), VaultStatus::NeedsUpdate, "{}", case["name"]);
        }
        let mut broken = record(&v);
        broken.encrypted_vault[0] ^= 1;
        assert_eq!(status(&vault.open_v2(broken).unwrap()), VaultStatus::Unreadable);
        let mut newer = record(&v);
        newer.format_version = 3;
        assert_eq!(status(&vault.open_v2(newer).unwrap()), VaultStatus::NeedsUpdate);
    }

    #[test]
    fn needs_the_signature_of_the_wallet() {
        let (a, b) = (WalletSigner::from_private_key(&[1; 32]).unwrap(), WalletSigner::from_private_key(&[2; 32]).unwrap());
        let signature = hex::encode(a.sign_message(KEY_VAULT_TEXT.as_bytes()));
        assert!(KeyVault::unlock_with_signature(a.address(), &signature).is_ok());
        assert!(KeyVault::unlock_with_signature(b.address(), &signature).is_err());
        assert!(KeyVault::unlock(&WalletSigner::from_device_key(&[3; 32], a.address()).unwrap()).is_err());
    }

    #[test]
    fn nobody_can_fill_the_vault() {
        let many = |name: &dyn Fn(u32) -> String, count: u32| {
            let key = |n: u32| {
                let mut key = [0; 32];
                key[..4].copy_from_slice(&n.to_be_bytes());
                Zeroizing::new(key)
            };
            KeyList((1..=count).map(|n| (name(n), key(n))).collect())
        };
        let id = |n: u32| hex::encode([n as u8; 32]);
        let wallet = "klv1".repeat(15);
        let mut content = Content::default();
        // One other side with a new key for every message.
        let greedy = Content { conv: many(&|n| format!("{}:{n}:{}", id(1), "klv2".repeat(15)), 20_000), ..Default::default() };
        assert_eq!(content.add(&greedy, &wallet), (MAX_FOREIGN, 20_000 - MAX_FOREIGN));
        assert!(content.conv.0[0].0.contains(":20000:"), "the newest");
        // The node, with many conversations.
        let served = Content { conv: many(&|n| format!("{}:{n}:x#ns1", id(n)), 20_000), ..Default::default() };
        content.add(&served, &wallet);
        let size = content.write().unwrap().len();
        assert!(size < MAX_CONTENT / 3, "{size}");
        // Many channels.
        let busy = Content { chan: many(&|n| format!("{}:{n}", id(n)), 20_000), ..Default::default() };
        content.add(&busy, &wallet);
        let own = Content { conv: many(&|n| format!("{}:{n}:{wallet}", id(1)), 1000), ..Default::default() };
        assert_eq!(content.add(&own, &wallet), (1000, 0));
        let too_many = Content { conv: many(&|n| format!("{}:{n}:{wallet}", id(2)), 20_000), ..Default::default() };
        assert!(content.add(&too_many, &wallet).1 > 0);
        assert!(content.write().is_ok(), "always fits");
    }

    #[test]
    fn never_loses_a_key() {
        let mut content = Content {
            conv: list(&[("c:1:a", 1)]),
            chan: list(&[("x:1", 1), ("x:1#pri", 1), ("x:1#alt5", 2), ("odd", 9), ("x:2#ns0", 4)]),
        };
        let before = (names(&content.conv).len(), names(&content.chan).len());
        let other = Content {
            conv: list(&[("c:1:a", 7), ("c:2:a", 2)]),
            chan: list(&[("x:1", 2), ("x:1", 3), ("x:2", 5), ("x:2#ns0", 6), ("odd", 9), ("__proto__", 8)]),
        };
        assert_eq!(content.add(&other, "w"), (5, 0));
        assert_eq!(names(&content.conv), [("c:1:a", 1), ("c:2:a", 2), ("c:1:a#alt5", 7)]);
        assert_eq!(names(&content.chan)[before.1..], [("x:2", 5), ("x:1#alt6", 3), ("x:2#ns5", 6)]);
        assert_eq!(content.add(&other, "w").0, 0, "nothing new the second time");
        assert!(content.has_all(&other));
        let proven = Content { chan: list(&[("x:2", 4)]), ..Default::default() };
        assert_eq!(content.add(&proven, "w").0, 1, "no longer only from a node");
        assert_eq!(content.add(&proven, "w").0, 0);
        for n in 10..200 {
            content.add(&Content { chan: list(&[("x:1", n)]), ..Default::default() }, "w");
        }
        let all: HashSet<_> = names(&content.chan).iter().map(|(name, _)| name.to_string()).collect();
        assert_eq!(all.len(), content.chan.0.len(), "every name once");
        assert!(all.contains("x:1#alt64") && all.contains("x:1#ovf65"));
    }
}
