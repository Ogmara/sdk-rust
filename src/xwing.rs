//! X-Wing hybrid KEM (ML-KEM-768 + X25519), protocol §8.1 (sdk-rust 0.18.0).
//!
//! Composed by hand (post-quantum plan D3) from RustCrypto `ml-kem`,
//! `x25519-dalek` and `sha3`, pinned to draft-connolly-cfrg-xwing-kem-10 —
//! the same construction as sdk-js `xwing.ts`; both assert the official vectors
//! in the shared `pq-vectors.json` (protocol §8.1.7).
//!
//! Sizes: seed 32, public key 1216 (`ek_M` 1184 ‖ `pk_X` 32), encapsulation
//! randomness 64, ciphertext 1120 (`ct_M` 1088 ‖ `ct_X` 32), shared secret 32.
//!
//! - **Encaps refuses a bad recipient key:** an ML-KEM encapsulation key that
//!   fails the FIPS 203 modulus check, or a low-order `pk_X` (all-zero `ss_X`).
//! - **Decaps never fails on the ciphertext's content:** ML-KEM uses implicit
//!   rejection and the X25519 half has NO all-zero check, so a tampered
//!   ciphertext yields a different shared secret and the caller's AEAD fails.

use ml_kem::kem::{Decapsulate, Key, KeyExport};
use ml_kem::{Ciphertext, DecapsulationKey, EncapsulationKey, MlKem768, Seed, B32};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Digest, Sha3_256, Shake256};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::crypto::random_bytes;
use crate::error::SdkError;

/// X-Wing private key: the 32-byte seed (everything is re-derived from it).
pub const XWING_SEED_LEN: usize = 32;
/// X-Wing public key length (`kem_pub`): `ek_M` (1184) ‖ `pk_X` (32).
pub const XWING_PUBLIC_KEY_LEN: usize = 1216;
/// X-Wing ciphertext length (`kem_ct`): `ct_M` (1088) ‖ `ct_X` (32).
pub const XWING_CIPHERTEXT_LEN: usize = 1120;
/// Encapsulation randomness: `m` (32) ‖ `ek_X` (32).
pub const XWING_ESEED_LEN: usize = 64;
/// Shared secret length.
pub const XWING_SHARED_SECRET_LEN: usize = 32;

const ML_KEM_EK_LEN: usize = 1184;
const ML_KEM_CT_LEN: usize = 1088;
/// The six ASCII bytes `\.//^\`.
const XWING_LABEL: &[u8] = b"\\.//^\\";

struct Expanded {
    dk: DecapsulationKey<MlKem768>,
    sk_x: [u8; 32],
    pk_x: [u8; 32],
}

impl Drop for Expanded {
    fn drop(&mut self) {
        self.sk_x.fill(0);
    }
}

fn expand(seed: &[u8; XWING_SEED_LEN]) -> Expanded {
    let mut xof = Shake256::default();
    xof.update(seed);
    let mut expanded = [0u8; 96];
    xof.finalize_xof().read(&mut expanded);
    let mut d_z = Seed::default();
    d_z.copy_from_slice(&expanded[..64]);
    let dk = DecapsulationKey::<MlKem768>::from_seed(d_z);
    let mut sk_x = [0u8; 32];
    sk_x.copy_from_slice(&expanded[64..]);
    expanded.fill(0);
    let pk_x = PublicKey::from(&StaticSecret::from(sk_x)).to_bytes();
    Expanded { dk, sk_x, pk_x }
}

fn combine(ss_m: &[u8], ss_x: &[u8; 32], ct_x: &[u8; 32], pk_x: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    Digest::update(&mut h, ss_m);
    Digest::update(&mut h, ss_x);
    Digest::update(&mut h, ct_x);
    Digest::update(&mut h, pk_x);
    Digest::update(&mut h, XWING_LABEL);
    h.finalize().into()
}

fn is_all_zero(b: &[u8]) -> bool {
    b.iter().fold(0u8, |acc, x| acc | x) == 0
}

/// A fresh random 32-byte X-Wing seed (a device's KEM private key).
pub fn xwing_random_seed() -> [u8; XWING_SEED_LEN] {
    random_bytes()
}

/// The X-Wing public key (`kem_pub`, 1216 bytes) for a 32-byte seed.
pub fn xwing_keygen(seed: &[u8; XWING_SEED_LEN]) -> [u8; XWING_PUBLIC_KEY_LEN] {
    let e = expand(seed);
    let mut pk = [0u8; XWING_PUBLIC_KEY_LEN];
    pk[..ML_KEM_EK_LEN].copy_from_slice(&e.dk.encapsulation_key().to_bytes());
    pk[ML_KEM_EK_LEN..].copy_from_slice(&e.pk_x);
    pk
}

fn parse_public_key(public_key: &[u8]) -> Option<(EncapsulationKey<MlKem768>, [u8; 32])> {
    if public_key.len() != XWING_PUBLIC_KEY_LEN {
        return None;
    }
    let ek_bytes = Key::<EncapsulationKey<MlKem768>>::try_from(&public_key[..ML_KEM_EK_LEN]).ok()?;
    // `EncapsulationKey::new` runs the FIPS 203 modulus check.
    let ek = EncapsulationKey::<MlKem768>::new(&ek_bytes).ok()?;
    let mut pk_x = [0u8; 32];
    pk_x.copy_from_slice(&public_key[ML_KEM_EK_LEN..]);
    // Any clamped scalar maps a low-order point to zero.
    let probe = StaticSecret::from([0x5au8; 32]).diffie_hellman(&PublicKey::from(pk_x));
    if !probe.was_contributory() {
        return None;
    }
    Some((ek, pk_x))
}

/// Whether `public_key` passes the checks [`xwing_encaps`] applies: length,
/// the ML-KEM modulus check and an X25519 half that is not low-order. A key
/// that fails can never be wrapped to (mirrors sdk-js `isValidXwingPublicKey`).
pub fn is_valid_xwing_public_key(public_key: &[u8]) -> bool {
    parse_public_key(public_key).is_some()
}

/// Result of [`xwing_encaps`].
pub struct XWingEncapsulation {
    /// `kem_ct`, 1120 bytes.
    pub ct: [u8; XWING_CIPHERTEXT_LEN],
    /// Shared secret, 32 bytes. Wipe it after use.
    pub ss: [u8; XWING_SHARED_SECRET_LEN],
}

/// Encapsulate to an X-Wing public key. `eseed` (64 bytes) is drawn fresh when
/// `None`; pass it only for known-answer vectors. Errors on a key that fails the
/// ML-KEM modulus check or has a low-order X25519 half.
pub fn xwing_encaps(
    public_key: &[u8],
    eseed: Option<&[u8; XWING_ESEED_LEN]>,
) -> Result<XWingEncapsulation, SdkError> {
    let (ek, pk_x) = parse_public_key(public_key)
        .ok_or_else(|| SdkError::Crypto("X-Wing: invalid recipient public key (refusing to encapsulate)".into()))?;
    let mut randomness: [u8; XWING_ESEED_LEN] = match eseed {
        Some(e) => *e,
        None => random_bytes(),
    };
    let mut m = B32::default();
    m.copy_from_slice(&randomness[..32]);
    let mut ek_x = [0u8; 32];
    ek_x.copy_from_slice(&randomness[32..]);
    randomness.fill(0);
    let (ct_m, mut ss_m) = ek.encapsulate_deterministic(&m);
    m.fill(0);
    let secret = StaticSecret::from(ek_x);
    ek_x.fill(0);
    let ct_x = PublicKey::from(&secret).to_bytes();
    let mut ss_x = secret.diffie_hellman(&PublicKey::from(pk_x)).to_bytes();
    if is_all_zero(&ss_x) {
        ss_m.fill(0);
        return Err(SdkError::Crypto("X-Wing: low-order X25519 public key (refusing to encapsulate)".into()));
    }
    let ss = combine(&ss_m, &ss_x, &ct_x, &pk_x);
    ss_m.fill(0);
    ss_x.fill(0);
    let mut ct = [0u8; XWING_CIPHERTEXT_LEN];
    ct[..ML_KEM_CT_LEN].copy_from_slice(&ct_m);
    ct[ML_KEM_CT_LEN..].copy_from_slice(&ct_x);
    Ok(XWingEncapsulation { ct, ss })
}

/// Decapsulate an X-Wing ciphertext with the device's 32-byte seed. Never fails
/// on the ciphertext's content (implicit rejection, no all-zero check on the
/// X25519 half); only a wrong length errors.
pub fn xwing_decaps(seed: &[u8; XWING_SEED_LEN], ciphertext: &[u8]) -> Result<[u8; XWING_SHARED_SECRET_LEN], SdkError> {
    if ciphertext.len() != XWING_CIPHERTEXT_LEN {
        return Err(SdkError::Crypto(format!(
            "X-Wing ciphertext must be {XWING_CIPHERTEXT_LEN} bytes, got {}",
            ciphertext.len()
        )));
    }
    let e = expand(seed);
    let ct_m = Ciphertext::<MlKem768>::try_from(&ciphertext[..ML_KEM_CT_LEN])
        .map_err(|_| SdkError::Crypto("X-Wing: bad ML-KEM ciphertext length".into()))?;
    let mut ss_m = e.dk.decapsulate(&ct_m);
    let mut ct_x = [0u8; 32];
    ct_x.copy_from_slice(&ciphertext[ML_KEM_CT_LEN..]);
    let mut ss_x = StaticSecret::from(e.sk_x).diffie_hellman(&PublicKey::from(ct_x)).to_bytes();
    let ss = combine(&ss_m, &ss_x, &ct_x, &e.pk_x);
    ss_m.fill(0);
    ss_x.fill(0);
    Ok(ss)
}
