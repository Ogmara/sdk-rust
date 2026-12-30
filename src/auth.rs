//! Authentication — Klever wallet signing for API auth headers.
//!
//! Implements the auth header scheme from spec 4.2:
//!   X-Ogmara-Auth:      base64(Ed25519 signature)
//!   X-Ogmara-Address:   klv1... Klever address
//!   X-Ogmara-Timestamp: unix timestamp in milliseconds

use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha3::{Digest, Keccak256};

use crate::error::SdkError;

/// Klever message signing prefix (from kos-rs).
const KLEVER_MSG_PREFIX: &[u8] = b"\x17Klever Signed Message:\n";

/// The node identity an auth signature binds to (audit 2026-06-07
/// host-binding). Fetched once from `GET /api/v1/health` and cached by the
/// client; binding `{network, node_id}` defeats cross-node replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeBinding {
    /// Klever network ("testnet" / "mainnet").
    pub network: String,
    /// Target node's Ogmara `node_id`.
    pub node_id: String,
}

/// Generate a random single-use nonce as a lowercase hex string (16 bytes).
/// Uses the OS CSPRNG (`OsRng`) — never a weak PRNG, so an attacker cannot
/// pre-compute nonces to defeat the verifier's replay cache.
pub fn random_nonce_hex() -> String {
    use rand::RngCore;
    let mut buf = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

/// Build a dm-sync wallet-authorization claim string (audit W5): proves the
/// wallet at `wallet` authorized `node_id` SPECIFICALLY to backfill its DM
/// history on its behalf. Mirrors `dm_sync::build_wallet_auth_claim`
/// (l2-node) and `buildDmSyncAuthClaim` (sdk-js) — the three must never
/// drift apart.
pub fn build_dm_sync_auth_claim(node_id: &str, wallet: &str, network: &str, timestamp_ms: u64) -> String {
    format!("ogmara-dm-sync-auth:{}:{}:{}:{}", network, node_id, wallet, timestamp_ms)
}

/// Whether a cached dm-sync claim signed at `cached_ts` is still worth
/// reusing at `now` (audit W5 code review follow-up). MUST stay
/// comfortably under the server's `WALLET_AUTH_MAX_AGE_SECS` (300s,
/// l2-node `dm_sync.rs`) — caching indefinitely (the original v1 behavior)
/// meant a long-lived signer silently and permanently lost dm-sync
/// backfill the moment its one cached claim aged past the server's window,
/// with no error surfaced anywhere. 4 minutes leaves a minute of margin
/// for clock skew/latency.
fn dm_sync_claim_is_fresh(cached_ts: u64, now: u64) -> bool {
    const DM_SYNC_CLAIM_TTL_MS: u64 = 4 * 60 * 1000;
    now.saturating_sub(cached_ts) <= DM_SYNC_CLAIM_TTL_MS
}

/// A signer that can produce auth headers for authenticated API calls.
pub struct WalletSigner {
    signing_key: SigningKey,
    address: String,
    /// For a device key, the wallet it acts for.
    wallet: Option<String>,
    /// Cached dm-sync backfill authorization claims (audit W5), keyed
    /// "{network}:{node_id}" so a signer reused against a different target
    /// node re-signs per-node rather than replaying a claim bound to a
    /// stale one. Not used by a device signer: only the wallet itself can
    /// authorize this.
    dm_sync_claims: std::sync::Mutex<std::collections::HashMap<String, (u64, String)>>,
}

impl Clone for WalletSigner {
    fn clone(&self) -> Self {
        Self {
            signing_key: self.signing_key.clone(),
            address: self.address.clone(),
            wallet: self.wallet.clone(),
            dm_sync_claims: Default::default(),
        }
    }
}

impl WalletSigner {
    /// Create a signer from a raw Ed25519 private key (32 bytes).
    pub fn from_private_key(private_key: &[u8; 32]) -> Result<Self, SdkError> {
        Self::new(private_key, None)
    }

    /// Create a signer for a device key, which acts for `wallet` (`klv1...`) without
    /// knowing the wallet's key. Its own address starts with `ogd1`.
    ///
    /// Link it first with [`crate::OgmaraClient::register_device`]. Until then
    /// what it signs belongs to the device address, not to the wallet.
    pub fn from_device_key(private_key: &[u8; 32], wallet: &str) -> Result<Self, SdkError> {
        address_to_public_key(wallet, false)?;
        Self::new(private_key, Some(wallet.to_string()))
    }

    fn new(private_key: &[u8; 32], wallet: Option<String>) -> Result<Self, SdkError> {
        let signing_key = SigningKey::from_bytes(private_key);
        let hrp = if wallet.is_some() { "ogd" } else { "klv" };
        let address = encode_address(hrp, &signing_key.verifying_key())?;
        Ok(Self {
            signing_key,
            address,
            wallet,
            dm_sync_claims: std::sync::Mutex::new(std::collections::HashMap::new()),
        })
    }

    /// Create a signer from a hex-encoded private key.
    pub fn from_hex(hex_key: &str) -> Result<Self, SdkError> {
        // Wiped on drop, and the error must not quote any part of the key.
        let mut key = zeroize::Zeroizing::new([0u8; 32]);
        hex::decode_to_slice(hex_key, key.as_mut())
            .map_err(|_| SdkError::InvalidKey("expected 64 hex characters".into()))?;
        Self::from_private_key(&key)
    }

    /// Get the address that signs: the wallet's (`klv1`), or for a device key the
    /// device's own (`ogd1`).
    pub fn address(&self) -> &str {
        &self.address
    }

    /// The wallet this signer acts for. Nodes show it as the author, also of what
    /// a linked device signs.
    pub fn wallet_address(&self) -> &str {
        self.wallet.as_deref().unwrap_or(&self.address)
    }

    /// Whether this is a device key, see [`Self::from_device_key`].
    pub fn is_device(&self) -> bool {
        self.wallet.is_some()
    }

    /// Sign in the Klever message format.
    pub(crate) fn sign_message(&self, message: &[u8]) -> [u8; 64] {
        sign_klever_message(&self.signing_key, message).to_bytes()
    }

    /// Get the signer's public key.
    pub fn public_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    /// Build auth headers for an API request.
    ///
    /// The signature is bound to the target node's `network` + `node_id`
    /// plus a fresh single-use `nonce` (audit 2026-06-07 host-binding), so
    /// a captured header works neither on another node nor twice on this one.
    /// Take both from your own configuration or the smart contract, never from
    /// the node's `/health` alone: a hostile node can name another node there
    /// and use the header at that one. `OgmaraClient` checks this.
    ///
    /// Returns `(auth_b64, address, timestamp_ms, nonce)`.
    pub fn sign_request(
        &self,
        network: &str,
        node_id: &str,
        method: &str,
        path: &str,
    ) -> (String, String, String, String) {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        let nonce = random_nonce_hex();
        let auth_string = format!(
            "ogmara-auth:{}:{}:{}:{}:{}:{}",
            network, node_id, nonce, timestamp, method, path
        );
        let signature = sign_klever_message(&self.signing_key, auth_string.as_bytes());

        let auth_b64 = base64::engine::general_purpose::STANDARD
            .encode(signature.to_bytes());

        (auth_b64, self.address.clone(), timestamp.to_string(), nonce)
    }

    /// Build (and cache) this wallet's dm-sync backfill authorization claim
    /// for `node_id` on `network` (audit W5). Cached per `(network,
    /// node_id)` pair and reused while fresh; re-signed once the cache
    /// entry exceeds `DM_SYNC_CLAIM_TTL_MS` (see `dm_sync_claim_is_fresh`)
    /// so it never silently outlives the server's 5-minute freshness
    /// window. Returns `(timestamp_ms_str, signature_b64)`. Nodes ignore one that
    /// is signed by a device key.
    pub fn dm_sync_claim(&self, network: &str, node_id: &str) -> (String, String) {
        let key = format!("{}:{}", network, node_id);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64;
        let mut cache = self.dm_sync_claims.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((ts, sig)) = cache.get(&key) {
            if dm_sync_claim_is_fresh(*ts, now) {
                return (ts.to_string(), sig.clone());
            }
        }
        let timestamp = now;
        let claim_string = build_dm_sync_auth_claim(node_id, &self.address, network, timestamp);
        let signature = sign_klever_message(&self.signing_key, claim_string.as_bytes());
        let sig_b64 = base64::engine::general_purpose::STANDARD.encode(signature.to_bytes());
        // One entry per node is normal; a node that keeps changing its id must
        // not grow this without end.
        if cache.len() >= 32 {
            cache.clear();
        }
        cache.insert(key, (timestamp, sig_b64.clone()));
        (timestamp.to_string(), sig_b64)
    }

    /// Sign an Ogmara protocol message (for envelope construction).
    ///
    /// Format (protocol v2, audit 2026-08-16 C1): `"ogmara-msg:" +
    /// network_len(1) + network + version(1) + msg_type(1) + msg_id(32) +
    /// timestamp(8) + payload`. `network` ("testnet"/"mainnet") binds the
    /// signature to a single Klever network — mirrors
    /// `signing::ogmara_signed_bytes` in the node (l2-node
    /// `crypto/signing.rs`) and `WalletSigner.signEnvelope` in sdk-js; all
    /// three must never drift apart.
    pub fn sign_envelope(
        &self,
        network: &str,
        version: u8,
        msg_type: u8,
        msg_id: &[u8; 32],
        timestamp: u64,
        payload: &[u8],
    ) -> Vec<u8> {
        let signed_bytes = envelope_preimage(network, version, msg_type, msg_id, timestamp, payload);
        let hash = keccak256(&signed_bytes);
        let signature = self.signing_key.sign(&hash);
        signature.to_bytes().to_vec()
    }

    /// Compute a message ID (protocol v2, audit 2026-08-16 C1):
    /// `Keccak-256(network_len(1) + network + author_pubkey + payload + timestamp)`.
    /// Mirrors `crypto::compute_msg_id` in the node and `computeMsgId` in
    /// sdk-js — must never drift apart.
    pub fn compute_msg_id(&self, network: &str, payload: &[u8], timestamp: u64) -> [u8; 32] {
        compute_msg_id(network, self.signing_key.verifying_key().as_bytes(), payload, timestamp)
    }
}

/// The bytes an envelope's signature covers, see [`WalletSigner::sign_envelope`].
pub(crate) fn envelope_preimage(
    network: &str,
    version: u8,
    msg_type: u8,
    msg_id: &[u8; 32],
    timestamp: u64,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(11 + 1 + network.len() + 1 + 1 + 32 + 8 + payload.len());
    out.extend_from_slice(b"ogmara-msg:");
    out.push(network.len() as u8);
    out.extend_from_slice(network.as_bytes());
    out.push(version);
    out.push(msg_type);
    out.extend_from_slice(msg_id);
    out.extend_from_slice(&timestamp.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// See [`WalletSigner::compute_msg_id`].
pub(crate) fn compute_msg_id(network: &str, author: &[u8; 32], payload: &[u8], timestamp: u64) -> [u8; 32] {
    let mut data = Vec::with_capacity(1 + network.len() + 32 + payload.len() + 8);
    data.push(network.len() as u8);
    data.extend_from_slice(network.as_bytes());
    data.extend_from_slice(author);
    data.extend_from_slice(payload);
    data.extend_from_slice(&timestamp.to_be_bytes());
    keccak256(&data)
}

/// Sign using Klever message format: prefix + length + message → Keccak-256 → Ed25519.
fn sign_klever_message(key: &SigningKey, message: &[u8]) -> Signature {
    let length_str = message.len().to_string();
    let mut data = Vec::with_capacity(KLEVER_MSG_PREFIX.len() + length_str.len() + message.len());
    data.extend_from_slice(KLEVER_MSG_PREFIX);
    data.extend_from_slice(length_str.as_bytes());
    data.extend_from_slice(message);
    let hash = keccak256(&data);
    key.sign(&hash)
}

/// Compute Keccak-256 hash.
fn keccak256(data: &[u8]) -> [u8; 32] {
    Keccak256::digest(data).into()
}

/// The address of an Ed25519 public key: `klv1...` for a wallet, `ogd1...` for a
/// device.
fn encode_address(hrp: &str, pubkey: &VerifyingKey) -> Result<String, SdkError> {
    let hrp = bech32::Hrp::parse(hrp).expect("valid hrp");
    bech32::encode::<bech32::Bech32>(hrp, pubkey.as_bytes())
        .map_err(|e| SdkError::InvalidKey(format!("bech32 error: {}", e)))
}

/// The public key inside a wallet address, or inside a device address if
/// `devices` allows it.
pub(crate) fn address_to_public_key(address: &str, devices: bool) -> Result<[u8; 32], SdkError> {
    let invalid = || SdkError::InvalidInput("malformed address".into());
    // The checksum catches a mistyped address. Nodes use lowercase only.
    let decoded = bech32::primitives::decode::CheckedHrpstring::new::<bech32::Bech32>(address);
    let decoded = decoded.map_err(|_| invalid())?;
    let hrp = decoded.hrp().to_string();
    if !(hrp == "klv" || devices && hrp == "ogd") || address.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(invalid());
    }
    decoded.byte_iter().collect::<Vec<u8>>().try_into().map_err(|_| invalid())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_device_address_contains_the_public_key() {
        let wallet = WalletSigner::from_private_key(&[7; 32]).unwrap();
        let device = WalletSigner::from_device_key(&[7; 32], wallet.address()).unwrap();
        assert_eq!(device.wallet_address(), wallet.address());
        assert!(WalletSigner::from_device_key(&[7; 32], device.address()).is_err());
        assert!(device.is_device() && device.address().starts_with("ogd1"));
        assert_eq!(device.clone().address(), device.address());
        let key = device.public_key().to_bytes();
        assert_eq!(address_to_public_key(device.address(), true).unwrap(), key);
        assert_eq!(address_to_public_key(wallet.address(), false).unwrap(), key);
        assert!(address_to_public_key(device.address(), false).is_err());
        let mut typo = wallet.address().to_string();
        typo.replace_range(10..11, if &typo[10..11] == "q" { "p" } else { "q" });
        for bad in [typo, wallet.address().to_uppercase(), "klv1".into(), String::new()] {
            assert!(address_to_public_key(&bad, true).is_err(), "{bad}");
        }
    }

    #[test]
    fn test_signer_from_random_key() {
        let key = SigningKey::from_bytes(&crate::crypto::random_bytes());
        let signer = WalletSigner::from_private_key(&key.to_bytes()).unwrap();
        assert!(signer.address().starts_with("klv1"));
    }

    #[test]
    fn test_sign_request_produces_valid_output() {
        let key = SigningKey::from_bytes(&crate::crypto::random_bytes());
        let signer = WalletSigner::from_private_key(&key.to_bytes()).unwrap();
        let (auth, addr, ts, nonce) =
            signer.sign_request("testnet", "node-abc", "GET", "/api/v1/health");
        assert!(!auth.is_empty());
        assert!(addr.starts_with("klv1"));
        assert!(ts.parse::<u64>().is_ok());
        // Host-binding nonce (audit 2026-06-07): 16 bytes → 32 hex chars.
        assert_eq!(nonce.len(), 32);
        assert!(nonce.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn test_sign_request_nonce_is_fresh() {
        let key = SigningKey::from_bytes(&crate::crypto::random_bytes());
        let signer = WalletSigner::from_private_key(&key.to_bytes()).unwrap();
        let (_, _, _, n1) = signer.sign_request("testnet", "n", "GET", "/x");
        let (_, _, _, n2) = signer.sign_request("testnet", "n", "GET", "/x");
        assert_ne!(n1, n2);
    }

    #[test]
    fn build_dm_sync_auth_claim_matches_domain_format() {
        // Audit W5: must exactly match dm_sync::build_wallet_auth_claim
        // (l2-node) and buildDmSyncAuthClaim (sdk-js).
        let claim = build_dm_sync_auth_claim("node-abc", "klv1wallet", "testnet", 12345);
        assert_eq!(claim, "ogmara-dm-sync-auth:testnet:node-abc:klv1wallet:12345");
    }

    #[test]
    fn dm_sync_claim_produces_a_verifiable_signature() {
        let key = SigningKey::from_bytes(&crate::crypto::random_bytes());
        let signer = WalletSigner::from_private_key(&key.to_bytes()).unwrap();
        let (ts, sig_b64) = signer.dm_sync_claim("testnet", "node-abc");

        let claim_string = build_dm_sync_auth_claim("node-abc", signer.address(), "testnet", ts.parse().unwrap());
        let sig_bytes = base64::engine::general_purpose::STANDARD.decode(&sig_b64).unwrap();
        let sig = Signature::from_slice(&sig_bytes).unwrap();
        let expected = sign_klever_message(&key, claim_string.as_bytes());
        assert_eq!(sig, expected);
    }

    #[test]
    fn dm_sync_claim_is_cached_per_network_and_node() {
        let key = SigningKey::from_bytes(&crate::crypto::random_bytes());
        let signer = WalletSigner::from_private_key(&key.to_bytes()).unwrap();

        let a = signer.dm_sync_claim("testnet", "node-abc");
        let b = signer.dm_sync_claim("testnet", "node-abc");
        assert_eq!(a, b, "same (network, node_id) must reuse the cached claim");

        let c = signer.dm_sync_claim("testnet", "node-xyz");
        assert_ne!(a.1, c.1, "a different node_id must get its own claim");
    }

    #[test]
    fn dm_sync_claim_is_fresh_within_ttl_stale_beyond_it() {
        // Regression (audit W5 code review follow-up): caching a claim
        // forever meant a long-lived signer silently lost dm-sync backfill
        // once the cached claim aged past the server's freshness window.
        assert!(dm_sync_claim_is_fresh(1_000, 1_000));
        assert!(dm_sync_claim_is_fresh(1_000, 1_000 + 3 * 60 * 1000)); // 3 min later
        assert!(!dm_sync_claim_is_fresh(1_000, 1_000 + 5 * 60 * 1000)); // 5 min later
    }

    #[test]
    fn test_compute_msg_id_deterministic() {
        let key = SigningKey::from_bytes(&crate::crypto::random_bytes());
        let signer = WalletSigner::from_private_key(&key.to_bytes()).unwrap();
        let id1 = signer.compute_msg_id("testnet", b"hello", 12345);
        let id2 = signer.compute_msg_id("testnet", b"hello", 12345);
        assert_eq!(id1, id2);
    }

    #[test]
    fn test_compute_msg_id_binds_to_network() {
        // C1 regression: same author/payload/timestamp must produce a
        // DIFFERENT msg_id per network — otherwise a testnet envelope's
        // msg_id would collide with its mainnet counterpart.
        let key = SigningKey::from_bytes(&crate::crypto::random_bytes());
        let signer = WalletSigner::from_private_key(&key.to_bytes()).unwrap();
        let testnet_id = signer.compute_msg_id("testnet", b"hello", 12345);
        let mainnet_id = signer.compute_msg_id("mainnet", b"hello", 12345);
        assert_ne!(testnet_id, mainnet_id);
    }

    #[test]
    fn test_sign_envelope() {
        let key = SigningKey::from_bytes(&crate::crypto::random_bytes());
        let signer = WalletSigner::from_private_key(&key.to_bytes()).unwrap();
        let sig = signer.sign_envelope("testnet", 2, 0x01, &[0u8; 32], 12345, b"payload");
        assert_eq!(sig.len(), 64);
    }
}
