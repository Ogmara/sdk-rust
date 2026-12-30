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
//! // Find a registered node in the smart contract (no auth — read-only)
//! let client = OgmaraClient::connect(ClientConfig {
//!     expected_network: Some("testnet".into()), // or "mainnet"
//!     ..Default::default()
//! }).await?;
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
//! ## Posting News
//!
//! ```rust,no_run
//! use ogmara_sdk::{NewsPost, OgmaraClient};
//!
//! # async fn example(client: OgmaraClient) -> Result<(), ogmara_sdk::SdkError> {
//! let envelope = client.build_news_post(&NewsPost {
//!     title: "Hello".into(),
//!     content: "First **post**".into(),
//!     content_rating: Default::default(),
//!     tags: vec!["klever".into()],
//!     attachments: vec![],
//!     visibility: Default::default(),
//! }).await?;
//! // Store envelope.msg_id_hex() and envelope.bytes here, then send. After a
//! // lost answer send the same bytes again; error 409 means it is posted.
//! client.send_envelope(&envelope.bytes).await?;
//! # Ok(())
//! # }
//! ```
//!
//! ## Encrypted Messages
//!
//! ```rust,no_run
//! use ogmara_sdk::{DeviceKeys, DirectMessages, EncryptedChannels, OgmaraClient, WalletSigner};
//!
//! # async fn example(client: OgmaraClient, signer: WalletSigner) -> Result<(), ogmara_sdk::SdkError> {
//! // Once per device. Store `keys.to_bytes()` before publishing.
//! let keys = DeviceKeys::generate(&signer);
//! let _status = client.publish_device_keys(&keys).await?; // see `DeviceKeysStatus`
//!
//! let dms = DirectMessages::new(&client, keys.clone())?;
//! dms.send(&client, "klv1...", &"Hello!".into()).await?;
//!
//! let channels = EncryptedChannels::new(&client, keys)?;
//! channels.send(&client, 1234, &"Hello!".into()).await?;
//! # Ok(())
//! # }
//! ```
//!
//! See [`dm`], [`EncryptedChannels`], [`Invite`] and [`KeyVault`].
//!
//! ## WebSocket Subscriptions
//!
//! ```rust,no_run
//! # async fn example(client: ogmara_sdk::OgmaraClient) -> Result<(), ogmara_sdk::SdkError> {
//! // The client needs a signer.
//! let mut sub = client.subscribe(vec!["1".into(), "2".into()]).await?; // channel IDs
//!
//! // Receive events. Reconnects by itself; after `WsEvent::Reconnected` fetch
//! // what was missed.
//! while let Some(event) = sub.recv().await {
//!     println!("Event: {:?}", event);
//! }
//! # Ok(())
//! # }
//! ```

pub mod account;
pub mod auth;
pub mod channels;
pub mod client;
pub mod commands;
pub mod crypto;
pub mod device_keys;
pub mod discovery;
pub mod dm;
mod encrypted_channels;
pub mod encryption;
pub mod error;
mod invites;
mod key_delivery;
mod key_vault;
pub mod media;
mod member_proof;
pub mod media_metadata;
pub mod news;
pub mod posts;
pub mod pow;
pub mod pq;
mod proof;
mod sealed;
pub mod types;
pub mod ws;
pub mod xwing;

// Re-export main types for convenience
pub use account::*;
pub use channels::*;
pub use posts::*;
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
pub use encrypted_channels::*;
pub use invites::*;
pub use key_vault::*;
pub use sealed::{DecryptedMessage, MessageBody, MessageContent};
pub use pq::{pq_activation_matches, pq_kem_activation_ms, pq_required_at};
pub use xwing::{
    is_valid_xwing_public_key, xwing_decaps, xwing_encaps, xwing_keygen, xwing_random_seed,
    XWingEncapsulation, XWING_CIPHERTEXT_LEN, XWING_ESEED_LEN, XWING_PUBLIC_KEY_LEN,
    XWING_SEED_LEN, XWING_SHARED_SECRET_LEN,
};
pub use discovery::{Registry, RegisteredNode};
pub use device_keys::*;
pub use dm::*;
pub use error::SdkError;
pub use media_metadata::strip_media_metadata;
pub use news::{
    normalize_tag, validate_news_post, validate_upload, SignedEnvelope, ALLOWED_MIME_PREFIXES,
    MAX_ATTACHMENTS, MAX_NEWS_CONTENT, MAX_NEWS_TAGS, MAX_NEWS_TITLE, MAX_TAG_LENGTH,
    MAX_UPLOAD_BYTES, MAX_UPLOAD_FILENAME,
};
pub use pow::{PowChallenge, PowSolution};
pub use types::*;
