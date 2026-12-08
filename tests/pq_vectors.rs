//! Post-quantum known-answer vectors (protocol §8.1.7): `tests/fixtures/pq-vectors.json`,
//! byte-identical to l2-node `tests/fixtures/pq/vectors.json` and sdk-js
//! `fixtures/pq-vectors.json` (compared when the sibling checkouts exist). sdk-rust
//! asserts the sections it implements: X-Wing, wrap v2 and binding v2 (it has
//! no key vault). sdk-js computed the SDK-only values
//! (`xwing_negative`, `wrap_v2`, …); this suite is their independent check.

use ed25519_dalek::{Signer, SigningKey};
use ogmara_sdk::encryption::klever_message_hash;
use ogmara_sdk::*;
use sha3::{Digest, Keccak256};

fn vectors() -> serde_json::Value {
    let raw = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/pq-vectors.json")).unwrap();
    serde_json::from_str(&raw).unwrap()
}

fn h(v: &serde_json::Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn arr<const N: usize>(v: &serde_json::Value) -> [u8; N] {
    h(v).try_into().unwrap()
}

#[test]
fn same_file_as_the_siblings() {
    let mine = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/pq-vectors.json")).unwrap();
    for sib in ["/../l2-node/tests/fixtures/pq/vectors.json", "/../sdk-js/fixtures/pq-vectors.json"] {
        let p = format!("{}{}", env!("CARGO_MANIFEST_DIR"), sib);
        if let Ok(other) = std::fs::read(&p) {
            assert!(mine == other, "{p} differs");
        }
    }
    assert_eq!(vectors()["format"], "ogmara-pq-vectors-v1");
}

#[test]
fn xwing_official_vectors() {
    for v in vectors()["xwing"].as_array().unwrap() {
        let seed: [u8; 32] = arr(&v["seed"]);
        assert_eq!(xwing_keygen(&seed).to_vec(), h(&v["pk"]));
        let e = xwing_encaps(&h(&v["pk"]), Some(&arr(&v["eseed"]))).unwrap();
        assert_eq!(e.ct.to_vec(), h(&v["ct"]));
        assert_eq!(e.ss.to_vec(), h(&v["ss"]));
        assert_eq!(xwing_decaps(&seed, &h(&v["ct"])).unwrap().to_vec(), h(&v["ss"]));
    }
}

#[test]
fn xwing_negative() {
    let n = &vectors()["xwing_negative"];
    let seed: [u8; 32] = arr(&n["seed"]);
    for d in n["decaps"].as_array().unwrap() {
        assert_eq!(xwing_decaps(&seed, &h(&d["ct"])).unwrap().to_vec(), h(&d["ss"]), "{}", d["name"]);
    }
    for r in n["encaps_refused"].as_array().unwrap() {
        assert!(!is_valid_xwing_public_key(&h(&r["pk"])), "{}", r["name"]);
        assert!(xwing_encaps(&h(&r["pk"]), Some(&arr(&r["eseed"]))).is_err(), "{}", r["name"]);
    }
    assert!(xwing_decaps(&seed, &[0u8; 1119]).is_err());
}

fn binding_of(c: &serde_json::Value) -> WrapV2Binding {
    WrapV2Binding {
        key_scope: arr(&c["key_scope"]),
        scope_kind: c["scope_kind"].as_u64().unwrap() as u8,
        epoch: c["epoch"].as_u64().unwrap(),
        device_id: arr(&c["device_id"]),
    }
}

#[test]
fn wrap_v2_vectors() {
    for c in vectors()["wrap_v2"].as_array().unwrap() {
        let seed: [u8; 32] = arr(&c["seed"]);
        let b = binding_of(c);
        let w = wrap_key_v2_with(&arr(&c["key"]), &xwing_keygen(&seed), &b, &arr(&c["eseed"]), &arr(&c["nonce"])).unwrap();
        assert_eq!(w.kem_ct, h(&c["kem_ct"]), "{}", c["name"]);
        assert_eq!(w.wrapped, h(&c["wrapped"]), "{}", c["name"]);
        // wk = HKDF(ss, salt = key_scope, info = label ‖ scope_kind ‖ epoch_be8 ‖ device_id)
        let ss = xwing_decaps(&seed, &w.kem_ct).unwrap();
        let mut info = b"ogmara-keywrap-v2".to_vec();
        info.push(b.scope_kind);
        info.extend_from_slice(&b.epoch.to_be_bytes());
        info.extend_from_slice(&b.device_id);
        let wk = hkdf_sha256(&ss, &b.key_scope, &info, 32).unwrap();
        assert_eq!(Keccak256::digest(&wk).to_vec(), h(&c["wk_keccak256"]), "{}", c["name"]);
        assert_eq!(unwrap_key_v2(&w, &seed, &b).unwrap().to_vec(), h(&c["key"]), "{}", c["name"]);
    }
}

#[test]
fn wrap_v2_negative_open_cases_fail() {
    let v = vectors();
    let neg = &v["wrap_v2_negative"];
    let base = v["wrap_v2"].as_array().unwrap().iter().find(|c| c["name"] == neg["base"]).unwrap();
    let seed: [u8; 32] = arr(&base["seed"]);
    for c in neg["open"].as_array().unwrap() {
        let mut kem_ct = h(&base["kem_ct"]);
        if let Some(i) = c["kem_ct_flip_byte"].as_u64() {
            kem_ct[i as usize] ^= 1;
        }
        if let Some(n) = c["kem_ct_truncate_to"].as_u64() {
            kem_ct.truncate(n as usize);
        }
        let mut b = binding_of(base);
        if let Some(e) = c["epoch"].as_u64() {
            b.epoch = e;
        }
        if let Some(k) = c["scope_kind"].as_u64() {
            b.scope_kind = k as u8;
        }
        if c["device_id"].is_string() {
            b.device_id = arr(&c["device_id"]);
        }
        if c["key_scope"].is_string() {
            b.key_scope = arr(&c["key_scope"]);
        }
        let w = WrappedKeyV2 { kem_ct, nonce: arr(&base["nonce"]), wrapped: h(&base["wrapped"]) };
        assert!(unwrap_key_v2(&w, &seed, &b).is_err(), "{}", c["name"]);
    }
}

#[test]
fn binding_v2_claims_and_signature() {
    let b = &vectors()["binding_v2"];
    let s = |k: &str| b[k].as_str().unwrap().to_string();
    let ts = b["timestamp"].as_u64().unwrap();
    assert_eq!(x25519_public(&arr(&b["enc_priv"])).to_vec(), h(&b["enc_pub"]));
    assert_eq!(kem_public_key_hex(&arr(&b["kem_seed"])), s("kem_pub"));
    assert_eq!(hex::encode(Keccak256::digest(h(&b["kem_pub"]))), s("kem_pub_keccak256"));
    let claim = enc_bind_claim_v2(&s("network"), &s("enc_pub"), &s("device_id"), 1, &s("kem_pub"), &s("wallet"), ts).unwrap();
    assert_eq!(claim, s("claim_v2"));
    assert_eq!(enc_bind_claim(&s("network"), &s("enc_pub"), &s("device_id"), &s("wallet"), ts), s("claim_v1"));
    let signer = WalletSigner::from_hex(&s("wallet_seed")).unwrap();
    assert_eq!(signer.address(), s("wallet"));
    let sk = SigningKey::from_bytes(&arr(&b["wallet_seed"]));
    let sig = sk.sign(&klever_message_hash(claim.as_bytes()));
    assert_eq!(hex::encode(sig.to_bytes()), s("wallet_signature_v2"));
    // The v2 binding envelope builds for this valid key; an invalid key is refused.
    assert!(build_device_enc_binding_v2(&s("wallet"), &s("enc_pub"), &s("device_id"), &s("kem_pub"), sig.to_bytes(), ts, &s("network")).is_ok());
    let bad = v_bad_kem(&s("kem_pub"));
    assert!(build_device_enc_binding_v2(&s("wallet"), &s("enc_pub"), &s("device_id"), &bad, sig.to_bytes(), ts, &s("network")).is_err());
}

fn v_bad_kem(good: &str) -> String {
    // Low-order X25519 half.
    format!("{}{}", &good[..2368], "0".repeat(64))
}

#[test]
fn random_wrap_v2_round_trip_and_binding() {
    let kem = generate_device_kem_key();
    let kem_pub = h(&serde_json::Value::String(kem.kem_pub_hex.clone()));
    assert!(is_valid_xwing_public_key(&kem_pub));
    let b = WrapV2Binding { key_scope: [7; 32], scope_kind: 1, epoch: (1u64 << 40) + 3, device_id: [9; 32] };
    let key = [0x42u8; 32];
    let w = wrap_key_v2(&key, &kem_pub, &b).unwrap();
    assert_eq!(w.kem_ct.len(), XWING_CIPHERTEXT_LEN);
    assert_eq!(unwrap_key_v2(&w, &kem.seed, &b).unwrap(), key);
    for wrong in [
        WrapV2Binding { epoch: 3, ..b.clone() },
        WrapV2Binding { scope_kind: 0, ..b.clone() },
        WrapV2Binding { device_id: [8; 32], ..b.clone() },
    ] {
        assert!(unwrap_key_v2(&w, &kem.seed, &wrong).is_err());
    }
    // Another device's seed never opens it.
    assert!(unwrap_key_v2(&w, &generate_device_kem_key().seed, &b).is_err());
}
