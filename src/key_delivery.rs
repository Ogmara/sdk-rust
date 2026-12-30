//! Delivers message keys to devices and picks up the own ones (protocol §8.1).
//!
//! Messages are encrypted once, with a random key. That key is then wrapped for
//! every device that may read them and stored on the node as one
//! `ChannelKeyEnvelope` per device. The node keeps the first one for each author,
//! device and epoch.

use std::collections::HashMap;
use std::hash::Hash;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use zeroize::Zeroizing;

use crate::client::{encode_path, encode_query};
use crate::crypto::{unwrap_key, unwrap_key_v2, wrap_key, wrap_key_v2, WrapV2Binding, WrappedKey, WrappedKeyV2};
use crate::device_keys::newest_per_device;
use crate::posts::now_ms;
use crate::proof::{base64_bytes, device_wallet, verify_envelope, Bytes, DeviceClaim, MAX_EVIDENCE_BYTES};
use crate::types::optional_id_as_bytes;
use crate::{
    DeviceEncKey, DeviceKeys, MessageType, OgmaraClient, SdkError, FEATURE_PQ_KEM_V1, WRAP_ALG_XWING,
};

/// A key that is wiped from memory when it is dropped.
pub(crate) type SecretKey = Zeroizing<[u8; 32]>;

/// Highest epoch that is used. They grow by one per new key, so a value near the
/// end of the number range can only come from a hostile node or peer.
pub(crate) const MAX_EPOCH: u64 = 1 << 32;
/// How far a new key may be above those that are known for sure. Otherwise one answer
/// of a hostile node could use up all epochs.
pub(crate) const MAX_EPOCH_LEAP: u64 = 1 << 16;

/// What a key is for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scope<'a> {
    /// A conversation with `peer`.
    Dm { id: [u8; 32], peer: &'a str },
    Channel { id: [u8; 32], channel_id: u64 },
}

/// The scope of an encrypted channel. All its members use the same key.
pub(crate) fn channel_scope(channel_id: u64) -> Scope<'static> {
    let hash = Keccak256::new().chain_update(b"ogmara-channel-scope-v1").chain_update(channel_id.to_be_bytes());
    Scope::Channel { id: hash.finalize().into(), channel_id }
}

/// Names a channel key without giving it away. If members make several keys at the
/// same time, nodes pick one by this and `key_ts`.
pub(crate) fn key_commitment(scope: &[u8; 32], epoch: u64, key_ts: u64, key: &[u8; 32]) -> [u8; 32] {
    Keccak256::new()
        .chain_update(b"ogmara-chankey-commit-v1")
        .chain_update(scope)
        .chain_update(epoch.to_be_bytes())
        .chain_update(key_ts.to_be_bytes())
        .chain_update(key)
        .finalize()
        .into()
}

/// How long to wait before asking for a key again that the node did not have. Twice
/// as long each time, up to the second value.
const MISSING_PAUSE: (Duration, Duration) = (Duration::from_secs(10), Duration::from_secs(80));
/// The same for one that can be read but is not proven.
const DOUBT_PAUSE: Duration = Duration::from_secs(600);
/// Unsuccessful questions per conversation or channel within the first pause. Whoever
/// writes a message chooses which key it names, so others could keep us asking.
const MAX_MISSES: usize = 20;

struct Miss {
    at: Instant,
    pause: Duration,
    unusable: bool,
}

/// Keys that the node was asked for in vain.
pub(crate) struct Misses<Name>(HashMap<Name, Miss>);

impl<Name> Default for Misses<Name> {
    fn default() -> Self {
        Self(HashMap::new())
    }
}

impl<Name: Eq + Hash> Misses<Name> {
    /// `same`: whether a name is of the same conversation or channel.
    pub(crate) fn may_ask(&self, name: &Name, same: impl Fn(&Name) -> bool) -> bool {
        let recent = self.0.iter().filter(|(n, miss)| miss.at.elapsed() < MISSING_PAUSE.0 && same(n)).count();
        recent < MAX_MISSES && self.0.get(name).is_none_or(|miss| miss.at.elapsed() >= miss.pause)
    }

    /// The node has no key, or one that is `unusable` for this device.
    pub(crate) fn note(&mut self, name: Name, unusable: bool) {
        let pause = self.0.get(&name).map_or(MISSING_PAUSE.0, |miss| (miss.pause * 2).min(MISSING_PAUSE.1));
        self.insert(name, Miss { at: Instant::now(), pause, unusable });
    }

    /// The node has the key, but not the evidence who it is from.
    pub(crate) fn note_doubt(&mut self, name: Name) {
        self.insert(name, Miss { at: Instant::now(), pause: DOUBT_PAUSE, unusable: false });
    }

    fn insert(&mut self, name: Name, miss: Miss) {
        self.0.retain(|_, miss| miss.at.elapsed() < DOUBT_PAUSE);
        self.0.insert(name, miss);
    }

    pub(crate) fn is_unusable(&self, name: &Name) -> bool {
        self.0.get(name).is_some_and(|miss| miss.unusable)
    }

    #[cfg(test)]
    fn wait(&mut self, time: Duration) {
        self.0.values_mut().for_each(|miss| miss.at -= time);
    }
}

/// Wallet, device ID, and its X25519 key: a device can replace its keys.
pub(crate) type DeviceName = (String, [u8; 32], [u8; 32]);

impl Target {
    pub(crate) fn name(&self) -> DeviceName {
        (self.wallet.clone(), self.device, self.enc_pub)
    }

    /// Whether the device can get keys at all.
    pub(crate) fn is_reachable(&self, gate: WrapGate) -> bool {
        !gate.pq_required || gate.hybrid && self.kem_pub.is_some()
    }
}

impl Scope<'_> {
    pub(crate) fn id(&self) -> &[u8; 32] {
        match self {
            Self::Dm { id, .. } | Self::Channel { id, .. } => id,
        }
    }

    fn kind(&self) -> u8 {
        match self {
            Self::Dm { .. } => 0,
            Self::Channel { .. } => 1,
        }
    }
}

/// A device that gets a key.
#[derive(Clone)]
pub(crate) struct Target {
    pub wallet: String,
    pub device: [u8; 32],
    enc_pub: [u8; 32],
    kem_pub: Option<Vec<u8>>,
    /// When the wallet signed for these keys.
    since: u64,
}

/// A key that was delivered.
pub(crate) struct Delivery {
    pub wrapped: Vec<u8>,
    /// The node had one for this device already, and keeps that.
    pub already_there: bool,
    /// That one is probably for keys which the device does not have any more. It
    /// can only get another epoch's key.
    pub locked_out: bool,
}

/// How keys may be wrapped on this node right now.
#[derive(Clone, Copy)]
pub(crate) struct WrapGate {
    /// Only post-quantum wraps are allowed.
    pq_required: bool,
    /// The node takes post-quantum wraps.
    hybrid: bool,
}

/// A key that was picked up.
pub(crate) struct ReceivedKey {
    pub key: SecretKey,
    pub epoch: u64,
    pub key_ts: Option<u64>,
    /// Wallet that proves to have delivered it, and for channels also that the key
    /// is the one it named. Otherwise it could be from the node.
    pub author: Option<String>,
}

pub(crate) enum KeySlot {
    Empty,
    /// There is a key, but not one that this device can open.
    Unusable,
    Key(ReceivedKey),
}

#[derive(Serialize)]
struct KeyPayload<'a> {
    #[serde(serialize_with = "crate::types::id_as_bytes")]
    key_scope: [u8; 32],
    scope_kind: u8,
    epoch: u64,
    target: &'a str,
    device_id: String,
    peer: Option<&'a str>,
    channel_id: Option<u64>,
    #[serde(serialize_with = "crate::types::id_as_bytes")]
    eph_pub: [u8; 32],
    #[serde(serialize_with = "crate::types::slice_as_bytes")]
    nonce: &'a [u8],
    #[serde(serialize_with = "crate::types::slice_as_bytes")]
    wrapped: &'a [u8],
    #[serde(serialize_with = "optional_id_as_bytes", skip_serializing_if = "Option::is_none")]
    key_commitment: Option<[u8; 32]>,
    key_ts: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    wrap_alg: Option<u8>,
    #[serde(serialize_with = "crate::types::optional_slice_as_bytes", skip_serializing_if = "Option::is_none")]
    kem_ct: Option<&'a [u8]>,
}

enum Wrap {
    Classic(WrappedKey),
    Hybrid(WrappedKeyV2),
}

/// `None`: the device has no key that may be used, its app needs an update.
fn wrap(key: &[u8; 32], target: &Target, scope: Scope, epoch: u64, gate: WrapGate) -> Result<Option<Wrap>, SdkError> {
    if let Some(kem_pub) = target.kem_pub.as_ref().filter(|_| gate.hybrid) {
        let binding =
            WrapV2Binding { key_scope: *scope.id(), scope_kind: scope.kind(), epoch, device_id: target.device };
        return wrap_key_v2(key, kem_pub, &binding).map(|w| Some(Wrap::Hybrid(w)));
    }
    if gate.pq_required {
        return Ok(None);
    }
    wrap_key(key, &target.enc_pub, scope.id()).map(|w| Some(Wrap::Classic(w)))
}

/// A wrapped key as it was signed (`Bytes`) or as the node lists it (hex).
struct Received {
    eph_pub: Vec<u8>,
    nonce: Vec<u8>,
    wrapped: Vec<u8>,
    wrap_alg: Option<u64>,
    kem_ct: Option<Vec<u8>>,
}

fn unwrap(received: Received, keys: &DeviceKeys, scope: Scope, epoch: u64) -> Option<SecretKey> {
    let nonce = received.nonce.try_into().ok()?;
    let wrapped = received.wrapped;
    // Never tries the other way: that would allow a downgrade.
    let key = match (received.wrap_alg, received.kem_ct) {
        (None, None) => {
            let wrap = WrappedKey { eph_pub: received.eph_pub.try_into().ok()?, nonce, wrapped };
            unwrap_key(&wrap, keys.enc_secret(), scope.id())
        }
        (Some(alg), Some(kem_ct)) if alg == u64::from(WRAP_ALG_XWING) => {
            let binding =
                WrapV2Binding { key_scope: *scope.id(), scope_kind: scope.kind(), epoch, device_id: *keys.id() };
            unwrap_key_v2(&WrappedKeyV2 { kem_ct, nonce, wrapped }, keys.kem_seed(), &binding)
        }
        _ => return None,
    };
    let key = Zeroizing::new(key.ok()?);
    // Known to everyone, so never a real key.
    (*key != [0; 32]).then_some(key)
}

#[derive(Deserialize)]
struct SlotAnswer {
    #[serde(default)]
    epoch: Option<u64>,
    #[serde(default)]
    envelope: Option<Record>,
}

#[derive(Deserialize)]
struct Record {
    eph_pub: String,
    nonce: String,
    wrapped: String,
    epoch: u64,
    #[serde(default)]
    key_ts: Option<u64>,
    #[serde(default)]
    wrap_alg: Option<u64>,
    #[serde(default)]
    kem_ct: Option<String>,
    #[serde(default)]
    signed_envelope: Option<String>,
    #[serde(default)]
    device_claim: Option<DeviceClaim>,
}

/// The signed form of [`KeyPayload`].
#[derive(Deserialize)]
struct SignedKey {
    key_scope: Bytes,
    scope_kind: u8,
    epoch: u64,
    target: String,
    device_id: String,
    #[serde(default)]
    #[allow(dead_code)]
    peer: Option<String>,
    #[serde(default)]
    channel_id: Option<u64>,
    eph_pub: Bytes,
    nonce: Bytes,
    wrapped: Bytes,
    #[serde(default)]
    key_commitment: Option<Bytes>,
    #[serde(default)]
    key_ts: Option<u64>,
    #[serde(default)]
    wrap_alg: Option<u64>,
    #[serde(default)]
    kem_ct: Option<Bytes>,
}

/// The key that a wallet signed for this device, and that wallet, if the evidence
/// is complete.
fn signed_key(
    record: &Record,
    network: &str,
    wallet: &str,
    keys: &DeviceKeys,
    scope: Scope,
) -> Option<(SignedKey, String)> {
    let raw = base64_bytes(record.signed_envelope.as_ref()?, MAX_EVIDENCE_BYTES)?;
    let envelope = verify_envelope(&raw, network, MessageType::CHANNEL_KEY_ENVELOPE)?;
    let author = if envelope.signer.starts_with("klv1") {
        envelope.signer
    } else {
        device_wallet(record.device_claim.as_ref()?, network, &envelope.signer, envelope.timestamp)?
    };
    let key: SignedKey = rmp_serde::from_slice(&envelope.payload).ok()?;
    let fits = key.key_scope.array().as_ref() == Some(scope.id())
        && key.scope_kind == scope.kind()
        && key.epoch == record.epoch
        && key.target == wallet
        && key.device_id.eq_ignore_ascii_case(&keys.device_id())
        && match scope {
            Scope::Dm { .. } => true,
            Scope::Channel { channel_id, .. } => {
                key.channel_id == Some(channel_id) && key.key_ts.is_some_and(|ts| ts <= envelope.timestamp)
            }
        };
    fits.then_some((key, author))
}

/// `author`: who the key is asked from, `None` for a channel.
fn open(
    record: Record,
    network: &str,
    wallet: &str,
    author: Option<&str>,
    keys: &DeviceKeys,
    scope: Scope,
) -> Option<ReceivedKey> {
    let epoch = record.epoch;
    let valid_ts = |ts: Option<u64>| ts.filter(|ts| *ts > 0);
    let signed = signed_key(&record, network, wallet, keys, scope);
    if let Some((signed, signer)) = signed.filter(|(_, signer)| author.is_none_or(|a| a == signer)) {
        let key_ts = valid_ts(signed.key_ts);
        let received = Received {
            eph_pub: signed.eph_pub.0,
            nonce: signed.nonce.0,
            wrapped: signed.wrapped.0,
            wrap_alg: signed.wrap_alg,
            kem_ct: signed.kem_ct.map(|ct| ct.0),
        };
        let key = unwrap(received, keys, scope, epoch)?;
        let proven = match scope {
            Scope::Dm { .. } => true,
            Scope::Channel { id, .. } => key_ts.is_some_and(|ts| {
                signed.key_commitment.and_then(|c| c.array()) == Some(key_commitment(&id, epoch, ts, &key))
            }),
        };
        return Some(ReceivedKey { key, epoch, key_ts, author: proven.then_some(signer) });
    }
    let received = Received {
        eph_pub: hex::decode(record.eph_pub).ok()?,
        nonce: hex::decode(record.nonce).ok()?,
        wrapped: hex::decode(record.wrapped).ok()?,
        wrap_alg: record.wrap_alg,
        kem_ct: record.kem_ct.map(hex::decode).transpose().ok()?,
    };
    let key_ts = valid_ts(record.key_ts);
    unwrap(received, keys, scope, epoch).map(|key| ReceivedKey { key, epoch, key_ts, author: None })
}

impl OgmaraClient {
    /// How keys may be wrapped now. Refuses a node that sees this differently.
    pub(crate) async fn wrap_gate(&self) -> Result<WrapGate, SdkError> {
        let network = self.network()?;
        let health = self.health().await?;
        let pq_required = crate::pq_required_at(network, now_ms());
        let hybrid = health.supports(FEATURE_PQ_KEM_V1);
        if pq_required && !hybrid {
            return Err(SdkError::Protocol("this node cannot store post-quantum keys, it needs an update".into()));
        }
        if !crate::pq_activation_matches(&health, network) {
            return Err(SdkError::Protocol(
                "the node and this SDK disagree on when post-quantum keys are required".into(),
            ));
        }
        Ok(WrapGate { pq_required, hybrid })
    }

    /// The devices of `wallet` that can get a key. The number is that of all its
    /// devices, also those whose entry the wallet did not sign.
    pub(crate) async fn key_targets(&self, wallet: &str) -> Result<(Vec<Target>, usize), SdkError> {
        let network = self.network()?;
        let rows = newest_per_device(self.get_enc_keys(wallet).await?, wallet, network);
        let all = rows.len();
        let target = |row: DeviceEncKey| {
            // Without the wallet's signature the key could be the node's own.
            let since = row.bound_since(wallet, network)?;
            Some(Target {
                wallet: wallet.to_string(),
                device: row.device()?,
                enc_pub: row.enc_key()?,
                kem_pub: row.verified_kem_key(wallet, network),
                since,
            })
        };
        Ok((rows.into_iter().filter_map(target).collect(), all))
    }

    /// This device itself, which needs no entry in the directory.
    pub(crate) fn own_target(&self, keys: &DeviceKeys) -> Result<Target, SdkError> {
        Ok(Target {
            wallet: self.signer()?.wallet_address().to_string(),
            device: *keys.id(),
            enc_pub: crate::x25519_public(keys.enc_secret()),
            kem_pub: Some(crate::xwing_keygen(keys.kem_seed()).to_vec()),
            since: 0,
        })
    }

    /// Wrap `key` for one device and store it on the node. `None` if the device cannot get keys any more:
    /// its app needs an update.
    pub(crate) async fn deliver_key(
        &self,
        key: &SecretKey,
        key_ts: u64,
        epoch: u64,
        scope: Scope<'_>,
        target: &Target,
        gate: WrapGate,
    ) -> Result<Option<Delivery>, SdkError> {
        // The post-quantum rule can start while keys are being delivered.
        let gate = WrapGate { pq_required: gate.pq_required || crate::pq_required_at(self.network()?, now_ms()), ..gate };
        let Some(wrap) = wrap(key, target, scope, epoch, gate)? else { return Ok(None) };
        let (peer, channel_id, commitment) = match scope {
            Scope::Dm { peer, .. } => (Some(peer), None, None),
            Scope::Channel { id, channel_id } => {
                (None, Some(channel_id), Some(key_commitment(&id, epoch, key_ts, key)))
            }
        };
        let (eph_pub, nonce, wrapped, kem_ct) = match &wrap {
            Wrap::Classic(w) => (w.eph_pub, &w.nonce, &w.wrapped, None),
            Wrap::Hybrid(w) => ([0; 32], &w.nonce, &w.wrapped, Some(w.kem_ct.as_slice())),
        };
        let payload = KeyPayload {
            key_scope: *scope.id(),
            scope_kind: scope.kind(),
            epoch,
            target: &target.wallet,
            device_id: hex::encode(target.device),
            peer,
            channel_id,
            eph_pub,
            nonce,
            wrapped,
            key_commitment: commitment,
            key_ts,
            wrap_alg: kem_ct.map(|_| WRAP_ALG_XWING),
            kem_ct,
        };
        match self.submit_message(MessageType::CHANNEL_KEY_ENVELOPE, &payload).await {
            Ok(answer) => {
                let already_there = answer["key_status"] == "already_present";
                let locked_out = already_there && target.since > key_ts;
                Ok(Some(Delivery { wrapped: wrapped.clone(), already_there, locked_out }))
            }
            Err(SdkError::Api { status: 400, message }) if message.contains("key_wrap_pq_required") => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Whether the node stored exactly this one for the own device `target`. It
    /// keeps the first one and answers later ones with success, too.
    pub(crate) async fn holds_wrap(
        &self,
        target: &Target,
        scope: Scope<'_>,
        epoch: u64,
        wrapped: &[u8],
    ) -> Result<bool, SdkError> {
        let answer = self.key_slot(&hex::encode(target.device), scope, &target.wallet, Some(epoch)).await?;
        Ok(answer.envelope.is_some_and(|stored| stored.wrapped.eq_ignore_ascii_case(&hex::encode(wrapped))))
    }

    /// The key of `author` for this device: at `epoch`, or the latest one. Channels
    /// have no author, it is "" for them.
    pub(crate) async fn fetch_key(
        &self,
        keys: &DeviceKeys,
        scope: Scope<'_>,
        author: &str,
        epoch: Option<u64>,
    ) -> Result<KeySlot, SdkError> {
        let answer = self.key_slot(&keys.device_id(), scope, author, epoch).await?;
        let Some(record) = answer.envelope else { return Ok(KeySlot::Empty) };
        let sane = (1..=MAX_EPOCH).contains(&record.epoch)
            && answer.epoch.is_none_or(|e| e == record.epoch)
            && epoch.is_none_or(|e| e == record.epoch);
        let wallet = self.signer()?.wallet_address();
        let author = (!author.is_empty()).then_some(author);
        let key = if sane { open(record, self.network()?, wallet, author, keys, scope) } else { None };
        Ok(key.map_or(KeySlot::Unusable, KeySlot::Key))
    }

    async fn key_slot(
        &self,
        device_id: &str,
        scope: Scope<'_>,
        author: &str,
        epoch: Option<u64>,
    ) -> Result<SlotAnswer, SdkError> {
        let epoch = epoch.map(|e| format!("&epoch={e}")).unwrap_or_default();
        let (id, author) = (hex::encode(scope.id()), encode_query(author));
        self.get_authenticated(&format!("/api/v1/keys/{id}?device_id={device_id}&author={author}{epoch}&proof=1")).await
    }

    /// Highest epoch for which the node has a key of `author` for this device, 0
    /// without one. Counts keys that this device cannot open.
    pub(crate) async fn latest_epoch(&self, keys: &DeviceKeys, scope: Scope<'_>, author: &str) -> Result<u64, SdkError> {
        let answer = self.key_slot(&keys.device_id(), scope, author, None).await?;
        Ok(answer.envelope.map(|e| e.epoch).max(answer.epoch).unwrap_or(0))
    }

    /// Highest epoch of an own key on any of the own devices, 0 without one.
    pub(crate) async fn latest_own_epoch(&self, keys: &DeviceKeys, scope: Scope<'_>) -> Result<u64, SdkError> {
        #[derive(Deserialize)]
        struct Answer {
            max_epoch: Option<u64>,
        }
        let wallet = self.signer()?.wallet_address();
        let here = self.latest_epoch(keys, scope, wallet).await?;
        let path = format!("/api/v1/keys/{}/max-epoch", encode_path(&hex::encode(scope.id())));
        match self.get_authenticated::<Answer>(&path).await {
            Ok(answer) => Ok(here.max(answer.max_epoch.unwrap_or(0))),
            // Before l2-node 0.157.0: ask for each device that is listed.
            Err(SdkError::Api { status: 404, .. }) => {
                let mut highest = here;
                for row in newest_per_device(self.get_enc_keys(wallet).await?, wallet, self.network()?) {
                    let answer = self.key_slot(&row.device_id, scope, wallet, None).await?;
                    highest = highest.max(answer.epoch.unwrap_or(0));
                }
                Ok(highest)
            }
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stops_asking_for_keys_that_do_not_exist() {
        let mut misses = Misses::default();
        let ask = |misses: &mut Misses<(u8, u64)>, scope: u8, names: std::ops::Range<u64>| {
            let mut asked = Vec::new();
            for n in names {
                if misses.may_ask(&(scope, n), |name| name.0 == scope) {
                    misses.note((scope, n), false);
                    asked.push(n);
                }
            }
            asked
        };
        assert_eq!(ask(&mut misses, 1, 0..50), Vec::from_iter(0..20));
        assert_eq!(ask(&mut misses, 2, 0..3), [0, 1, 2], "another channel");
        // Those that were never there step back, so that all get their turn.
        let mut seen = std::collections::HashSet::new();
        for _ in 0..8 {
            misses.wait(Duration::from_secs(11));
            seen.extend(ask(&mut misses, 1, 0..50));
        }
        assert_eq!(seen.len(), 50);
        misses.note_doubt((3, 1));
        misses.wait(Duration::from_secs(500));
        assert!(!misses.may_ask(&(3, 1), |_| false));
    }

    /// From the node's `tests/fixtures/epoch-arbitration/vectors.json`.
    #[test]
    fn names_keys_like_the_node() {
        for (channel_id, epoch, key_ts, key, scope, commitment) in [
            (9000000123, 1, 1, "0000000000000000000000000000000000000000000000000000000000000000", "dfe6a52484ba19fa28dd9ffa9e78d2925957ef2996022f41888e6b96926fc903", "c694295b358eb8b057b774abe59eb01c8238656c8f638dc9457fdcb325c6b686"),
            (9000000123, 2, 1789999999000, "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a", "dfe6a52484ba19fa28dd9ffa9e78d2925957ef2996022f41888e6b96926fc903", "9814dde4685d2c74ef1a9da5e43fd2d1998c95ea6dea1102a2d0345bacdeaf27"),
            (4294967297, 7, 1790000000000, "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "7085627c18f35c684cf3c70bf45ace585fea2da90932c1a52da8992cc9bdc952", "8016166a572c3b83cf9547a51877d8f7bd66ee26ac19d2ca74c74fe55268a5d4"),
        ] {
            let id = *channel_scope(channel_id).id();
            assert_eq!(hex::encode(id), scope);
            let key = hex::decode(key).unwrap().try_into().unwrap();
            assert_eq!(hex::encode(key_commitment(&id, epoch, key_ts, &key)), commitment);
        }
    }
}
