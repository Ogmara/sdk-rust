//! The encryption keys of a device, and the directory in which wallets publish
//! them (protocol §2.4).
//!
//! Everyone who encrypts for a wallet encrypts for each of its devices. So a
//! program that wants to read encrypted messages needs [`DeviceKeys`] of its own,
//! has to keep them, and has to publish the public part:
//!
//! ```rust,no_run
//! # use ogmara_sdk::*;
//! # fn load() -> Option<Vec<u8>> { None }
//! # fn save(_: &[u8]) {}
//! # async fn example(client: OgmaraClient, signer: WalletSigner) -> Result<(), SdkError> {
//! let keys = match load() {
//!     Some(bytes) => DeviceKeys::from_bytes(&bytes)?,
//!     None => {
//!         let keys = DeviceKeys::generate(&signer);
//!         save(&keys.to_bytes()); // before publishing, and kept secret
//!         keys
//!     }
//! };
//! match client.publish_device_keys(&keys).await? {
//!     DeviceKeysStatus::Published | DeviceKeysStatus::AlreadyPublished => {}
//!     // Only with a device key as signer: the wallet itself has to sign.
//!     DeviceKeysStatus::NeedsWalletSignature(request) => println!("sign: {}", request.text()),
//! }
//! # Ok(())
//! # }
//! ```

use serde::Deserialize;
use zeroize::Zeroizing;

use crate::auth::address_to_public_key;
use crate::client::encode_path;
use crate::encryption::*;
use crate::posts::now_ms;
use crate::proof::{base64_bytes, klever_signed};
use crate::{OgmaraClient, SdkError, WalletSigner, FEATURE_PQ_KEM_V1};

/// First byte of [`DeviceKeys::to_bytes`].
const FORMAT: u8 = 1;
/// Most devices of one wallet that are considered, newest first. Nodes keep 10.
const MAX_DEVICES: usize = 32;
/// Most entries of one wallet that are checked. Nodes keep at most 128.
const MAX_ROWS: usize = 256;

/// The secret encryption keys of one device for one wallet.
///
/// Losing them means that this device can no longer read what was encrypted for
/// it. Use other keys for every wallet and every device.
#[derive(Clone)]
pub struct DeviceKeys {
    device_id: [u8; 32],
    enc_secret: Zeroizing<[u8; 32]>,
    kem_seed: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for DeviceKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DeviceKeys({})", self.device_id())
    }
}

impl DeviceKeys {
    /// New random keys for a program that signs with `signer`.
    pub fn generate(signer: &WalletSigner) -> Self {
        // A device is named by its signing key. A wallet that signs itself has
        // none and uses a random name, like the apps.
        let device_id =
            if signer.is_device() { signer.public_key().to_bytes() } else { crate::crypto::random_bytes() };
        Self {
            device_id,
            enc_secret: Zeroizing::new(crate::crypto::random_bytes()),
            kem_seed: Zeroizing::new(crate::crypto::random_bytes()),
        }
    }

    /// The keys as bytes, to store them. SECRET: whoever has them can read the
    /// messages for this device.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(97));
        out.push(FORMAT);
        out.extend_from_slice(&self.device_id);
        out.extend_from_slice(&*self.enc_secret);
        out.extend_from_slice(&*self.kem_seed);
        out
    }

    /// The keys from [`Self::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SdkError> {
        let invalid = || SdkError::InvalidKey("not stored device keys".into());
        let (Some(&FORMAT), 97) = (bytes.first(), bytes.len()) else { return Err(invalid()) };
        let part = |at: usize| <[u8; 32]>::try_from(&bytes[at..at + 32]).expect("32 bytes");
        Ok(Self {
            device_id: part(1),
            enc_secret: Zeroizing::new(part(33)),
            kem_seed: Zeroizing::new(part(65)),
        })
    }

    /// Name of the device in the directory, 64 hex characters. Public.
    pub fn device_id(&self) -> String {
        hex::encode(self.device_id)
    }

    /// Public X25519 key, hex.
    pub fn enc_public_key(&self) -> String {
        enc_public_key_hex(&self.enc_secret)
    }

    /// Public X-Wing (post-quantum) key, hex.
    pub fn kem_public_key(&self) -> String {
        kem_public_key_hex(&self.kem_seed)
    }

    pub(crate) fn id(&self) -> &[u8; 32] {
        &self.device_id
    }

    pub(crate) fn enc_secret(&self) -> &[u8; 32] {
        &self.enc_secret
    }

    pub(crate) fn kem_seed(&self) -> &[u8; 32] {
        &self.kem_seed
    }

    /// A device key signs under its own name, so the keys must have that name too.
    pub(crate) fn check_signer(&self, signer: &WalletSigner) -> Result<(), SdkError> {
        if signer.is_device() && signer.public_key().as_bytes() != &self.device_id {
            return Err(SdkError::InvalidInput("the device keys belong to another device".into()));
        }
        Ok(())
    }
}

/// One device in the directory, as a node returns it. Nothing in here is checked
/// yet, see [`Self::is_bound`] and [`Self::verified_kem_key`].
#[derive(Debug, Clone, Deserialize)]
pub struct DeviceEncKey {
    /// Public X25519 key, hex.
    pub enc_pub: String,
    /// Name of the device, hex.
    pub device_id: String,
    #[serde(default)]
    pub created_at: u64,
    #[serde(default)]
    ts: Option<u64>,
    #[serde(default)]
    bound: bool,
    #[serde(default)]
    revoked: bool,
    #[serde(default)]
    wallet_signature: Option<String>,
    #[serde(default)]
    claim_version: Option<u64>,
    #[serde(default)]
    kem_alg: Option<u64>,
    #[serde(default)]
    kem_pub: Option<String>,
    #[serde(default)]
    kem_ts: Option<u64>,
    #[serde(default)]
    kem_wallet_signature: Option<String>,
    #[serde(default)]
    kem_bound: bool,
}

fn hex32(text: &str) -> Option<[u8; 32]> {
    let mut out = [0; 32];
    hex::decode_to_slice(text, &mut out).ok()?;
    Some(out)
}

impl DeviceEncKey {
    pub(crate) fn device(&self) -> Option<[u8; 32]> {
        hex32(&self.device_id)
    }

    pub(crate) fn enc_key(&self) -> Option<[u8; 32]> {
        hex32(&self.enc_pub)
    }

    fn signed(&self, wallet: &str, claim: &str, signature: Option<&String>) -> bool {
        let Ok(public_key) = address_to_public_key(wallet, false) else { return false };
        signature
            .and_then(|signature| base64_bytes(signature, 64))
            .is_some_and(|signature| klever_signed(&public_key, claim.as_bytes(), &signature))
    }

    fn claim_v2(&self, wallet: &str, network: &str, ts: u64) -> Option<String> {
        if self.kem_alg != Some(KEM_ALG_XWING.into()) {
            return None;
        }
        let kem_pub = self.kem_pub.as_ref()?;
        enc_bind_claim_v2(network, &self.enc_pub, &self.device_id, KEM_ALG_XWING, kem_pub, wallet, ts).ok()
    }

    /// Whether `wallet` signed that this device and its X25519 key belong to it.
    /// `network` is the configured one, never the one a node reports.
    pub fn is_bound(&self, wallet: &str, network: &str) -> bool {
        let (Some(_), Some(_), Some(ts)) = (self.enc_key(), self.device(), self.ts) else { return false };
        let claim = match self.claim_version {
            Some(2) => self.claim_v2(wallet, network, ts),
            None | Some(1) => Some(enc_bind_claim(network, &self.enc_pub, &self.device_id, wallet, ts)),
            _ => None,
        };
        self.bound
            && !self.revoked
            && claim.is_some_and(|claim| self.signed(wallet, &claim, self.wallet_signature.as_ref()))
    }

    /// When `wallet` signed that this key belongs to it, `None` if it did not.
    pub(crate) fn bound_since(&self, wallet: &str, network: &str) -> Option<u64> {
        self.ts.filter(|_| self.is_bound(wallet, network))
    }

    /// The device's post-quantum key, if `wallet` signed it and it can be used.
    pub fn verified_kem_key(&self, wallet: &str, network: &str) -> Option<Vec<u8>> {
        if !self.kem_bound || self.revoked {
            return None;
        }
        self.enc_key()?;
        self.device()?;
        let claim = self.claim_v2(wallet, network, self.kem_ts.filter(|ts| *ts > 0)?)?;
        if !self.signed(wallet, &claim, self.kem_wallet_signature.as_ref()) {
            return None;
        }
        let key = hex::decode(self.kem_pub.as_ref()?).ok()?;
        // One that is signed but unusable would only make every message fail.
        crate::xwing::is_valid_xwing_public_key(&key).then_some(key)
    }
}

/// The newest entry of each device that `wallet` signed, newest first. After those,
/// devices with unsigned entries only.
pub(crate) fn newest_per_device(mut rows: Vec<DeviceEncKey>, wallet: &str, network: &str) -> Vec<DeviceEncKey> {
    // Every signature takes time, and honest nodes keep far fewer.
    rows.sort_by_key(|row| std::cmp::Reverse(row.created_at));
    rows.truncate(MAX_ROWS);
    rows.sort_by_cached_key(|row| std::cmp::Reverse((row.bound_since(wallet, network), row.created_at)));
    let mut seen = std::collections::HashSet::new();
    rows.retain(|row| row.device().is_some_and(|device| seen.insert(device)));
    rows.truncate(MAX_DEVICES);
    rows
}

/// Result of [`OgmaraClient::publish_device_keys`].
#[derive(Debug)]
#[must_use]
pub enum DeviceKeysStatus {
    /// The node already has them; nothing was sent.
    AlreadyPublished,
    Published,
    /// The client signs with a device key, but only the wallet can vouch for a
    /// device. Let it sign [`DeviceKeysRequest::text`], then call
    /// [`OgmaraClient::publish_signed_device_keys`].
    NeedsWalletSignature(DeviceKeysRequest),
}

/// Public keys of a device that wait for the signature of the wallet.
#[derive(Debug, Clone)]
pub struct DeviceKeysRequest {
    wallet: String,
    network: String,
    device_id: String,
    enc_pub: String,
    kem_pub: Option<String>,
    ts: u64,
    text: String,
}

impl DeviceKeysRequest {
    fn new(keys: &DeviceKeys, wallet: &str, network: &str, with_kem: bool) -> Result<Self, SdkError> {
        let (device_id, enc_pub, ts) = (keys.device_id(), keys.enc_public_key(), now_ms());
        let kem_pub = with_kem.then(|| keys.kem_public_key());
        let text = match &kem_pub {
            Some(kem_pub) => enc_bind_claim_v2(network, &enc_pub, &device_id, KEM_ALG_XWING, kem_pub, wallet, ts)?,
            None => enc_bind_claim(network, &enc_pub, &device_id, wallet, ts),
        };
        Ok(Self { wallet: wallet.into(), network: network.into(), device_id, enc_pub, kem_pub, ts, text })
    }

    /// The text the wallet has to sign as a Klever message, within 5 minutes.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// `signature` in any form that the Klever wallets return.
    fn envelope(&self, signature: &str) -> Result<Vec<u8>, SdkError> {
        let signature = normalize_wallet_sig(signature)?;
        if !klever_signed(&address_to_public_key(&self.wallet, false)?, self.text.as_bytes(), &signature) {
            return Err(SdkError::InvalidInput("not signed by this wallet".into()));
        }
        let Self { wallet, network, device_id, enc_pub, ts, .. } = self;
        match &self.kem_pub {
            Some(kem) => build_device_enc_binding_v2(wallet, enc_pub, device_id, kem, signature, *ts, network),
            None => build_device_enc_binding(wallet, enc_pub, device_id, signature, *ts, network),
        }
    }
}

impl OgmaraClient {
    /// GET /api/v1/users/{address}/enc-keys — the devices of a wallet that can
    /// receive encrypted messages. Unchecked, see [`DeviceEncKey`].
    ///
    /// An empty list can also mean that this node does not know them yet. It then
    /// asks the other nodes, so try again a few seconds later.
    pub async fn get_enc_keys(&self, address: &str) -> Result<Vec<DeviceEncKey>, SdkError> {
        #[derive(Deserialize)]
        struct Answer {
            keys: Vec<serde_json::Value>,
        }
        let answer: Answer = self.get_authenticated(&enc_keys_path(address)).await?;
        // One entry that this version cannot read must not hide the others.
        Ok(answer.keys.into_iter().filter_map(|row| serde_json::from_value(row).ok()).collect())
    }

    /// Publish the public part of `keys`, so that others can encrypt for this
    /// device. Call it at every start: it does nothing if the node has them.
    ///
    /// Error `enc_key_revoked`: this node says that these keys were revoked, which is
    /// for good. If other nodes say so too, make new ones.
    ///
    /// Older keys of the same device are revoked. Store `keys` first: after a loss
    /// this device cannot read what was encrypted for the old ones. It can take 10
    /// minutes until it can write in encrypted channels again.
    pub async fn publish_device_keys(&self, keys: &DeviceKeys) -> Result<DeviceKeysStatus, SdkError> {
        let signer = self.signer()?;
        keys.check_signer(signer)?;
        let (wallet, network) = (signer.wallet_address(), self.network()?);
        // Checks that this is the configured node.
        self.node_binding().await?;
        let with_kem = self.health().await?.supports(FEATURE_PQ_KEM_V1);

        let rows = self.get_enc_keys(wallet).await?;
        let own = rows.iter().find(|row| {
            row.device().as_ref() == Some(keys.id()) && row.enc_pub.eq_ignore_ascii_case(&keys.enc_public_key())
        });
        let mut published = false;
        if let Some(own) = own.filter(|own| own.is_bound(wallet, network)) {
            published = !with_kem;
            if let (true, Some(kem)) = (with_kem, own.verified_kem_key(wallet, network)) {
                if hex::encode(kem) != keys.kem_public_key() {
                    // Never two for one X25519 key: others may use either.
                    return Err(SdkError::InvalidInput(
                        "another post-quantum key is published for this device: generate new DeviceKeys".into(),
                    ));
                }
                published = true;
            }
        }
        if !published {
            let request = DeviceKeysRequest::new(keys, wallet, network, with_kem)?;
            if signer.is_device() {
                return Ok(DeviceKeysStatus::NeedsWalletSignature(request));
            }
            let signature = hex::encode(signer.sign_message(request.text().as_bytes()));
            self.publish_signed_device_keys(&request, &signature).await?;
        }
        if !signer.is_device() {
            for old in &rows {
                // Only what the wallet really signed for THIS device: a node could
                // list a key of another device under this name.
                if old.device().as_ref() == Some(keys.id())
                    && !old.enc_pub.eq_ignore_ascii_case(&keys.enc_public_key())
                    && old.is_bound(wallet, network)
                {
                    self.revoke_enc_key(&old.enc_pub).await?;
                }
            }
        }
        Ok(if published { DeviceKeysStatus::AlreadyPublished } else { DeviceKeysStatus::Published })
    }

    /// Finish a [`DeviceKeysStatus::NeedsWalletSignature`]: `signature` is what the
    /// wallet returned for [`DeviceKeysRequest::text`], as hex or base64.
    pub async fn publish_signed_device_keys(
        &self,
        request: &DeviceKeysRequest,
        signature: &str,
    ) -> Result<(), SdkError> {
        if request.wallet != self.signer()?.wallet_address() || request.network != self.network()? {
            return Err(SdkError::InvalidInput("the request belongs to another wallet or network".into()));
        }
        self.post_envelope(&enc_keys_path(&request.wallet), &request.envelope(signature)?).await?;
        Ok(())
    }

    /// Revoke a published encryption key (`enc_pub`, hex) of the own wallet, e.g.
    /// of a lost device. From then on others do not encrypt for it, unless their node
    /// hides this from them. It can never be published again. Needs the wallet's own key as signer.
    pub async fn revoke_enc_key(&self, enc_pub: &str) -> Result<(), SdkError> {
        let signer = self.signer()?;
        if signer.is_device() {
            return Err(SdkError::InvalidInput("only the wallet itself can revoke a key".into()));
        }
        if hex32(enc_pub).is_none() {
            return Err(SdkError::InvalidInput("malformed key".into()));
        }
        self.node_binding().await?;
        let (wallet, network, ts) = (signer.address(), self.network()?, now_ms());
        let signature = signer.sign_message(enc_revoke_claim(network, enc_pub, wallet, ts).as_bytes());
        let envelope = build_device_enc_revoke(wallet, enc_pub, signature, ts, network)?;
        self.post_envelope(&enc_keys_path(wallet), &envelope).await?;
        Ok(())
    }
}

fn enc_keys_path(address: &str) -> String {
    format!("/api/v1/users/{}/enc-keys", encode_path(address))
}
