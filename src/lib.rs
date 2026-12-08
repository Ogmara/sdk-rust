//! # Ogmara Rust SDK
//!
//! Client library for the [Ogmara](https://ogmara.org) decentralized chat
//! and news platform on [Klever](https://klever.org) blockchain.
//!
//! ## Quick Start
//!
//! ```rust,no_run
//! use ogmara_sdk::{OgmaraClient, ClientConfig, WalletSigner};
//!
//! # async fn example() -> Result<(), ogmara_sdk::SdkError> {
//! // Create a client (no auth — read-only)
//! let client = OgmaraClient::new(ClientConfig {
//!     node_url: "http://localhost:41721".into(),
//!     ..Default::default()
//! })?;
//!
//! // Read public data
//! let health = client.health().await?;
//! println!("Connected to node v{}", health.version);
//!
//! let channels = client.list_channels(1, 20).await?;
//! for ch in &channels.channels {
//!     println!("#{} — {}", ch.channel_id, ch.slug);
//! }
//!
//! // Authenticated usage (requires private key)
//! let signer = WalletSigner::from_hex("your_hex_private_key")?;
//! let client = client.with_signer(signer);
//!
//! // Send a message
//! let result = client.send_message(1, "Hello Ogmara!").await?;
//! println!("Sent: {:?}", result);
//! # Ok(())
//! # }
//! ```
//!
//! ## WebSocket Subscriptions
//!
//! ```rust,no_run
//! use ogmara_sdk::{WalletSigner, ws};
//!
//! # async fn example() -> Result<(), ogmara_sdk::SdkError> {
//! let signer = WalletSigner::from_hex("your_hex_private_key")?;
//! let mut sub = ws::connect_with_network(
//!     "http://localhost:41721",
//!     &signer,
//!     vec!["1".into(), "2".into()], // channel IDs
//!     Some("testnet"),              // your configured network
//! ).await?;
//!
//! // Receive events
//! while let Some(event) = sub.recv().await {
//!     println!("Event: {:?}", event);
//! }
//! # Ok(())
//! # }
//! ```

pub mod auth;
pub mod client;
pub mod commands;
pub mod crypto;
pub mod encryption;
pub mod error;
pub mod media;
pub mod pow;
pub mod pq;
pub mod types;
pub mod ws;
pub mod xwing;

// Re-export main types for convenience
pub use auth::WalletSigner;
pub use client::{ClientConfig, OgmaraClient};
pub use crypto::{
    aead_decrypt, aead_encrypt, hkdf_sha256, random_bytes, unwrap_key, unwrap_key_v2, wrap_key,
    wrap_key_v2, wrap_key_v2_with, wrap_key_with, x25519_dh, x25519_public, WrapV2Binding,
    WrappedKey, WrappedKeyV2, AEAD_NONCE_LEN, AEAD_TAG_LEN, KEY_LEN, WRAP_ALG_XWING,
};
pub use encryption::{
    build_device_enc_binding, build_device_enc_binding_v2, build_device_enc_revoke,
    enc_bind_claim, enc_bind_claim_v2, enc_public_key_hex, enc_revoke_claim,
    generate_device_enc_keypair, generate_device_kem_key, kem_public_key_hex,
    normalize_wallet_sig, DeviceEncKeypair, DeviceKemKey, KEM_ALG_XWING, KEM_PUB_HEX_LEN,
};
pub use pq::{pq_activation_matches, pq_kem_activation_ms, pq_required_at};
pub use xwing::{
    is_valid_xwing_public_key, xwing_decaps, xwing_encaps, xwing_keygen, xwing_random_seed,
    XWingEncapsulation, XWING_CIPHERTEXT_LEN, XWING_ESEED_LEN, XWING_PUBLIC_KEY_LEN,
    XWING_SEED_LEN, XWING_SHARED_SECRET_LEN,
};
pub use error::SdkError;
pub use pow::{PowChallenge, PowSolution};
pub use types::*;
