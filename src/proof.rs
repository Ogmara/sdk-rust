//! Checks signed evidence that a node hands out, without trusting the node:
//! signed envelopes and the proof that a device belongs to a wallet.
//!
//! Everything fails closed. A node can always hold evidence back, but it cannot
//! make any up. Same rules as sdk-js `privateChannelProof.ts` and the node.

use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Deserializer};
use sha3::{Digest, Keccak256};

use crate::auth::{address_to_public_key, compute_msg_id, envelope_preimage};
use crate::encryption::klever_message_hash;
use crate::types::{Envelope, MessageType, PROTOCOL_VERSION};
use crate::WalletSigner;

/// Largest envelope that is accepted as evidence.
pub(crate) const MAX_EVIDENCE_BYTES: usize = 16 * 1024;
/// Most delegations or revocations in one device claim. Nodes serve up to 4.
const MAX_DEVICE_ITEMS: usize = 4;

/// Bytes in MessagePack, as `bin` or as an array of numbers. Nodes write some of
/// them as arrays.
#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct Bytes(pub Vec<u8>);

impl<'de> Deserialize<'de> for Bytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Bytes;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("bytes")
            }
            fn visit_bytes<E>(self, v: &[u8]) -> Result<Bytes, E> {
                Ok(Bytes(v.to_vec()))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Bytes, A::Error> {
                // The length in the message is only a claim: don't reserve it.
                let mut out = Vec::new();
                while let Some(byte) = seq.next_element::<u8>()? {
                    out.push(byte);
                }
                Ok(Bytes(out))
            }
        }
        deserializer.deserialize_bytes(Visitor)
    }
}

impl Bytes {
    pub(crate) fn array<const N: usize>(&self) -> Option<[u8; N]> {
        self.0.as_slice().try_into().ok()
    }
}

/// Decode standard base64 of at most `max` bytes.
pub(crate) fn base64_bytes(text: &str, max: usize) -> Option<Vec<u8>> {
    if text.len() > max.div_ceil(3) * 4 {
        return None;
    }
    base64::engine::general_purpose::STANDARD.decode(text).ok().filter(|b| b.len() <= max)
}

fn signed_by(public_key: &[u8; 32], hash: &[u8; 32], signature: &[u8]) -> bool {
    let (Ok(key), Ok(signature)) = (VerifyingKey::from_bytes(public_key), Signature::from_slice(signature)) else {
        return false;
    };
    key.verify_strict(hash, &signature).is_ok()
}

/// Whether `signature` is a signature in the Klever message format.
pub(crate) fn klever_signed(public_key: &[u8; 32], message: &[u8], signature: &[u8]) -> bool {
    signed_by(public_key, &klever_message_hash(message), signature)
}

/// An envelope as nodes store it: a map, or an array in this order.
#[derive(Deserialize)]
pub(crate) struct RawEnvelope {
    version: u8,
    pub msg_type: String,
    msg_id: Bytes,
    pub author: String,
    pub timestamp: u64,
    #[allow(dead_code)]
    lamport_ts: u64,
    pub payload: Bytes,
    signature: Bytes,
    #[serde(default)]
    #[allow(dead_code)]
    relay_path: Vec<String>,
    // Another signature scheme, which this version does not know.
    #[serde(default)]
    sig_alg: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    signer_pk: Option<serde::de::IgnoredAny>,
}

/// Read an envelope WITHOUT checking anything.
pub(crate) fn peek_envelope(raw: &[u8]) -> Option<RawEnvelope> {
    rmp_serde::from_slice(raw).ok()
}

/// An envelope whose ID and signature are right.
pub(crate) struct VerifiedEnvelope {
    /// Who signed: a wallet (`klv1`) or a device (`ogd1`).
    pub signer: String,
    pub timestamp: u64,
    pub payload: Vec<u8>,
}

/// Check a raw envelope. `None` if anything about it is wrong.
///
/// Not for envelopes in which the wallet signs a text instead of the envelope
/// (device delegation, binding and revocation of encryption keys): their
/// signature never fits here.
pub(crate) fn verify_envelope(raw: &[u8], network: &str, expected_type: u8) -> Option<VerifiedEnvelope> {
    if raw.len() > MAX_EVIDENCE_BYTES {
        return None;
    }
    let envelope: RawEnvelope = rmp_serde::from_slice(raw).ok()?;
    if envelope.version != PROTOCOL_VERSION
        || MessageType::wire_name(expected_type) != Some(envelope.msg_type.as_str())
        || envelope.sig_alg.is_some()
        || envelope.signer_pk.is_some()
    {
        return None;
    }
    let public_key = address_to_public_key(&envelope.author, true).ok()?;
    let (payload, timestamp) = (envelope.payload.0, envelope.timestamp);
    let msg_id = envelope.msg_id.array()?;
    signature_fits(&public_key, network, expected_type, &msg_id, timestamp, &payload, &envelope.signature.0)
        .then_some(VerifiedEnvelope { signer: envelope.author, timestamp, payload })
}

/// Whether the ID and the signature of an envelope are right.
fn signature_fits(
    public_key: &[u8; 32],
    network: &str,
    msg_type: u8,
    msg_id: &[u8; 32],
    timestamp: u64,
    payload: &[u8],
    signature: &[u8],
) -> bool {
    if compute_msg_id(network, public_key, payload, timestamp) != *msg_id {
        return false;
    }
    let preimage = envelope_preimage(network, PROTOCOL_VERSION, msg_type, msg_id, timestamp, payload);
    // Wallet extensions can only sign in the Klever message format.
    signed_by(public_key, &Keccak256::digest(&preimage).into(), signature) || klever_signed(public_key, &preimage, signature)
}

/// Whether `signer`, or the wallet for which it signs, signed this message. Not so for
/// edited ones, where the node replaces the content, and those of other devices.
pub(crate) fn is_signed_by(message: &Envelope, network: &str, signer: &WalletSigner) -> bool {
    let wallet = address_to_public_key(signer.wallet_address(), false).ok();
    let keys = [Some(signer.public_key().to_bytes()), wallet];
    message.version == PROTOCOL_VERSION
        && keys.iter().flatten().any(|key| {
            let Envelope { msg_type, msg_id, timestamp, payload, signature, .. } = message;
            signature_fits(key, network, *msg_type, msg_id, *timestamp, payload, signature)
        })
}

/// A node's evidence that a device belongs to a wallet.
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct DeviceClaim {
    device_address: String,
    device_pubkey: String,
    wallet: String,
    #[serde(default)]
    delegations: Vec<Delegation>,
    #[serde(default)]
    revocations: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct Delegation {
    timestamp: u64,
    wallet_signature: String,
    device_signature: String,
}

/// The wallet for which the device `address` signed something at `at`: a wallet
/// and the device both signed that they belong together, before `at`, and it was
/// not revoked in between.
pub(crate) fn device_wallet(claim: &DeviceClaim, network: &str, address: &str, at: u64) -> Option<String> {
    if claim.device_address != address
        || claim.delegations.len() > MAX_DEVICE_ITEMS
        || claim.revocations.len() > MAX_DEVICE_ITEMS
    {
        return None;
    }
    let device = address_to_public_key(address, true).ok()?;
    let wallet = address_to_public_key(&claim.wallet, false).ok()?;
    let device_hex = hex::encode(device);
    if !address.starts_with("ogd1") || !claim.device_pubkey.eq_ignore_ascii_case(&device_hex) {
        return None;
    }

    // Its signature is not checked: a wrong revocation only makes this stricter.
    let mut revoked = Vec::new();
    for revocation in &claim.revocations {
        #[derive(Deserialize)]
        struct Revocation {
            device_pub_key: String,
        }
        let envelope: RawEnvelope = rmp_serde::from_slice(&base64_bytes(revocation, MAX_EVIDENCE_BYTES)?).ok()?;
        if envelope.msg_type != "DeviceRevocation" {
            return None;
        }
        let payload: Revocation = rmp_serde::from_slice(&envelope.payload.0).ok()?;
        if payload.device_pub_key.eq_ignore_ascii_case(&device_hex) {
            revoked.push(envelope.timestamp);
        }
    }

    let valid = claim.delegations.iter().any(|delegation| {
        let since = delegation.timestamp;
        if since > at || revoked.iter().any(|r| (since..=at).contains(r)) {
            return false;
        }
        let text = format!("ogmara-device-claim:{network}:{device_hex}:{}:{since}", claim.wallet);
        let signed = |key: &[u8; 32], signature: &str| {
            base64_bytes(signature, 64).is_some_and(|signature| klever_signed(key, text.as_bytes(), &signature))
        };
        signed(&wallet, &delegation.wallet_signature) && signed(&device, &delegation.device_signature)
    });
    valid.then(|| claim.wallet.clone())
}
