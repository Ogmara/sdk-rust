//! The wallet's own account: notifications, unread counts, linked devices,
//! synced settings and data export. Also reports to the community.

use std::collections::BTreeMap;

use reqwest::Method;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};

use crate::auth::{address_to_public_key, WalletSigner};
use crate::client::{encode_path, encode_query, OgmaraClient};
use crate::error::SdkError;
use crate::posts::now_ms;
use crate::types::*;

/// Max BYTES of a report's details.
pub const MAX_REPORT_DETAILS: usize = 256;
/// Max BYTES of the encrypted settings.
pub const MAX_SETTINGS_SIZE: usize = 1024 * 1024;

/// Something that concerns this wallet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notification {
    /// `mention` or `channel_invite`; newer nodes may add others.
    #[serde(rename = "type")]
    pub kind: String,
    /// Hex ID of the message.
    #[serde(default)]
    pub msg_id: Option<String>,
    /// The address that signed the message: for a linked device its own (`ogd1`),
    /// not the wallet's.
    pub from: String,
    #[serde(default, deserialize_with = "optional_channel_id")]
    pub channel_id: Option<u64>,
    #[serde(default)]
    pub channel_name: Option<String>,
    /// The start of the text.
    #[serde(default)]
    pub preview: Option<String>,
    /// Unix milliseconds.
    pub timestamp: u64,
    /// For an invitation: the node the channel is on. Chosen by the inviter.
    #[serde(default)]
    pub anchor_node: Option<String>,
    /// For an invitation: the signed envelope in base64.
    #[serde(default)]
    pub invite_envelope: Option<String>,
    /// For an invitation: when it expires, Unix milliseconds.
    #[serde(default)]
    pub invite_expires_at: Option<u64>,
}

/// Nodes send this ID as a text.
fn optional_channel_id<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Id {
        Number(u64),
        Text(String),
    }
    Ok(match Option::<Id>::deserialize(d)? {
        Some(Id::Number(id)) => Some(id),
        Some(Id::Text(id)) => Some(id.parse().map_err(|_| serde::de::Error::custom("malformed channel_id"))?),
        None => None,
    })
}

#[derive(Deserialize)]
struct NotificationsResponse {
    notifications: Vec<Notification>,
}

/// Unread chat messages by channel ID. Channels without any are left out; nodes
/// count up to 99.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnreadCounts {
    pub unread: BTreeMap<u64, u64>,
    /// How many of them mention this wallet.
    #[serde(default)]
    pub mentions: BTreeMap<u64, u64>,
}

/// A device that may act for the wallet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceInfo {
    /// `ogd1...`
    pub device_address: String,
    pub device_pubkey_hex: String,
    /// Unix milliseconds.
    pub registered_at: u64,
}

#[derive(Deserialize)]
struct DevicesResponse {
    devices: Vec<DeviceInfo>,
}

/// The wallet's synced settings, as encrypted by its owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncedSettings {
    pub encrypted_settings: Vec<u8>,
    pub nonce: Vec<u8>,
    pub key_epoch: u64,
}

/// Why something is reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReportReason {
    Spam,
    Scam,
    Harassment,
    IllegalContent,
    Impersonation,
    /// The content rating is wrong.
    MisratedContent,
    Other,
}

/// One report, see [`OgmaraClient::get_reports`]. Everybody can read reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportRecord {
    pub reporter: String,
    /// The name of a [`ReportReason`].
    pub reason: String,
    #[serde(default)]
    pub details: String,
    /// Unix milliseconds.
    pub timestamp: u64,
}

/// Reports about a message or user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportsResponse {
    pub reports: Vec<ReportRecord>,
    /// How many wallets disagree with them.
    pub counter_votes: u64,
    /// Counter-votes minus reports.
    pub score: i64,
}

/// What this node knows about a user's standing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UserReputation {
    pub account_age_days: u64,
    /// 0 to 1.
    pub trust_score: f64,
    pub total_reports_filed: u64,
    pub total_reports_received: u64,
    pub counter_votes_received: u64,
}

#[derive(Deserialize)]
struct ReputationResponse {
    reputation: UserReputation,
}

/// What the on-chain registration of a user costs, according to the node. For
/// display: build a transaction only with the contract's own values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistrationInfo {
    /// In millionths of a KLV. `None` means unknown, not free.
    pub registration_fee: Option<String>,
    /// In KLV, for display.
    pub registration_fee_klv: Option<String>,
    /// The node operator's part in hundredths of a percent.
    pub node_fee_share_bps: Option<u64>,
    pub operator_address: Option<String>,
    pub contract_address: Option<String>,
    pub network: String,
    pub contract_configured: bool,
}

#[derive(Serialize)]
struct ReportPayload<'a> {
    target_type: &'static str,
    #[serde(serialize_with = "id_as_bytes")]
    target_id: [u8; 32],
    reason: ReportReason,
    details: Option<&'a str>,
}

#[derive(Serialize)]
struct CounterVote<'a> {
    #[serde(serialize_with = "id_as_bytes")]
    target_id: &'a [u8; 32],
}

#[derive(Serialize)]
struct DeviceRevocation {
    device_pub_key: String,
}

#[derive(Serialize)]
struct RegisterDevice<'a> {
    device_pubkey_hex: &'a str,
    wallet_address: &'a str,
    wallet_signature: String,
    timestamp: u64,
    device_signature: String,
}

/// The byte fields are `bin`, as sdk-js sends them.
#[derive(Serialize)]
struct SettingsPayload<'a> {
    #[serde(serialize_with = "slice_as_bytes")]
    encrypted_settings: &'a [u8],
    #[serde(serialize_with = "slice_as_bytes")]
    nonce: &'a [u8],
    key_epoch: u64,
    updated_at: u64,
}

fn slice_as_bytes<S: serde::Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_bytes(bytes)
}

impl OgmaraClient {
    /// GET /api/v1/notifications — newest first, at most 200.
    ///
    /// `since` leaves out those up to that time (Unix milliseconds), `kind` all but
    /// one type, e.g. `mention`.
    ///
    /// With `kind`, the node searches only the newest `limit` × 20 entries (at most
    /// 2,000), so a small `limit` can miss older ones.
    ///
    /// Nodes store a mention only while the wallet has a live connection to them
    /// ([`Self::subscribe`]), an invitation always.
    pub async fn get_notifications(
        &self,
        limit: u32,
        since: Option<u64>,
        kind: Option<&str>,
    ) -> Result<Vec<Notification>, SdkError> {
        let mut path = format!("/api/v1/notifications?limit={limit}");
        if let Some(since) = since {
            path.push_str(&format!("&since={since}"));
        }
        if let Some(kind) = kind {
            path.push_str(&format!("&type={}", encode_query(kind)));
        }
        let answer: NotificationsResponse = self.get_authenticated(&path).await?;
        Ok(answer.notifications)
    }

    /// GET /api/v1/channels/unread — for the node's first 100 channels.
    pub async fn get_unread_counts(&self) -> Result<UnreadCounts, SdkError> {
        self.get_authenticated("/api/v1/channels/unread").await
    }

    /// POST /api/v1/channels/{id}/read — everything in the channel up to now is
    /// read. Only this node remembers it.
    pub async fn mark_channel_read(&self, channel_id: u64) -> Result<(), SdkError> {
        self.post_empty(&format!("/api/v1/channels/{channel_id}/read")).await
    }

    /// GET /api/v1/devices — the devices linked to this wallet.
    pub async fn list_devices(&self) -> Result<Vec<DeviceInfo>, SdkError> {
        let answer: DevicesResponse = self.get_authenticated("/api/v1/devices").await?;
        Ok(answer.devices)
    }

    /// POST /api/v1/devices/register — link a device key to this client's wallet.
    ///
    /// `device` comes from [`WalletSigner::from_device_key`]. A program can then
    /// run with the device key alone, and the wallet's key stays elsewhere.
    /// **The device can do nearly everything here that the wallet can**, also delete
    /// its account data, until [`Self::revoke_device`]. It cannot link other devices
    /// or sign Klever transactions.
    ///
    /// Returns whether this node passes the link on; `true` does not prove that
    /// another node has it already. If `false`, only this node knows the device:
    /// call this again, also after an error. A wallet can have 10 devices, and a
    /// device one wallet; otherwise the node answers 409.
    pub async fn register_device(&self, device: &WalletSigner) -> Result<bool, SdkError> {
        let wallet = self.signer()?;
        if wallet.is_device() || !device.is_device() || device.wallet_address() != wallet.address() {
            return Err(SdkError::InvalidInput(
                "needs a client with the wallet's own key and a device signer for the same wallet".into(),
            ));
        }
        let network = self.node_binding().await?.network.clone();
        let device_pubkey_hex = hex::encode(device.public_key().as_bytes());
        let timestamp = now_ms();
        let claim =
            format!("ogmara-device-claim:{network}:{device_pubkey_hex}:{}:{timestamp}", wallet.address());
        let body = RegisterDevice {
            device_pubkey_hex: &device_pubkey_hex,
            wallet_address: wallet.address(),
            wallet_signature: hex::encode(wallet.sign_message(claim.as_bytes())),
            timestamp,
            device_signature: hex::encode(device.sign_message(claim.as_bytes())),
        };
        let answer: serde_json::Value =
            self.send_authenticated(Method::POST, "/api/v1/devices/register", |r| r.json(&body)).await?;
        Ok(answer["propagated"] == true)
    }

    /// Unlink a device (`ogd1...`) in the whole network.
    ///
    /// The node also accepts this for a device it does not know. Check the result
    /// with [`Self::list_devices`].
    ///
    /// The device itself gets no error: it can still log in, but only as its own
    /// address, and what it then signs no longer belongs to the wallet. A program
    /// with a device key notices it by an empty [`Self::list_devices`].
    pub async fn revoke_device(&self, device_address: &str) -> Result<serde_json::Value, SdkError> {
        if !device_address.starts_with("ogd1") {
            return Err(SdkError::InvalidInput("not a device address".into()));
        }
        let device_pub_key = hex::encode(address_to_public_key(device_address, true)?);
        self.submit_message(MessageType::DEVICE_REVOCATION, &DeviceRevocation { device_pub_key }).await
    }

    /// GET /api/v1/settings — `None` if the wallet has none.
    pub async fn get_settings(&self) -> Result<Option<SyncedSettings>, SdkError> {
        match self.get_authenticated("/api/v1/settings").await {
            Ok(settings) => Ok(Some(settings)),
            Err(SdkError::Api { status: 404, .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Store the wallet's settings, already encrypted by the caller. The node passes
    /// them on to the others, except above about 250 KB.
    ///
    /// **There is one entry per wallet, and the Ogmara apps keep theirs in it.**
    /// Anything they cannot decrypt replaces those settings, so use this only for a
    /// wallet that is not used in an app, or keep to their format.
    ///
    /// `updated_at` (Unix milliseconds) decides which of two versions wins; it must
    /// not be in the future.
    pub async fn save_settings(
        &self,
        encrypted_settings: &[u8],
        nonce: &[u8; 12],
        key_epoch: u64,
        updated_at: u64,
    ) -> Result<serde_json::Value, SdkError> {
        if !(1..=MAX_SETTINGS_SIZE).contains(&encrypted_settings.len()) {
            return Err(SdkError::InvalidInput(format!("settings must have 1 to {MAX_SETTINGS_SIZE} bytes")));
        }
        self.submit_message(MessageType::SETTINGS_SYNC, &SettingsPayload {
            encrypted_settings,
            nonce,
            key_epoch,
            updated_at,
        })
        .await
    }

    /// GET /api/v1/account/export — everything this node stores about the wallet,
    /// as a text. Accounts over 32 MiB fail with `Protocol`.
    pub async fn export_account(&self) -> Result<String, SdkError> {
        self.get_authenticated_text("/api/v1/account/export").await
    }

    /// Report a message. Reports are public and need a wallet registered on-chain.
    pub async fn report_message(
        &self,
        msg_id: &[u8; 32],
        reason: ReportReason,
        details: Option<&str>,
    ) -> Result<serde_json::Value, SdkError> {
        self.report("Message", *msg_id, reason, details).await
    }

    /// Report a user. See [`Self::report_message`].
    pub async fn report_user(
        &self,
        address: &str,
        reason: ReportReason,
        details: Option<&str>,
    ) -> Result<serde_json::Value, SdkError> {
        self.report("User", user_report_id(address)?, reason, details).await
    }

    async fn report(
        &self,
        target_type: &'static str,
        target_id: [u8; 32],
        reason: ReportReason,
        details: Option<&str>,
    ) -> Result<serde_json::Value, SdkError> {
        if details.is_some_and(|d| d.len() > MAX_REPORT_DETAILS) {
            return Err(SdkError::InvalidInput(format!("details too long (max {MAX_REPORT_DETAILS} bytes)")));
        }
        self.submit_message(MessageType::REPORT, &ReportPayload { target_type, target_id, reason, details }).await
    }

    /// Disagree with the reports about a message, or with those about a user by
    /// [`user_report_id`]. Needs a wallet registered on-chain.
    pub async fn counter_vote(&self, target_id: &[u8; 32]) -> Result<serde_json::Value, SdkError> {
        self.submit_message(MessageType::COUNTER_VOTE, &CounterVote { target_id }).await
    }

    /// GET /api/v1/moderation/reports — the reports about a message, or about a
    /// user by [`user_report_id`].
    pub async fn get_reports(&self, target_id: &[u8; 32]) -> Result<ReportsResponse, SdkError> {
        self.get(&format!("/api/v1/moderation/reports?target={}", hex::encode(target_id))).await
    }

    /// GET /api/v1/moderation/user/{address}
    pub async fn get_user_reputation(&self, address: &str) -> Result<UserReputation, SdkError> {
        let path = format!("/api/v1/moderation/user/{}", encode_path(address));
        let answer: ReputationResponse = self.get(&path).await?;
        Ok(answer.reputation)
    }

    /// GET /api/v1/registration/info
    pub async fn get_registration_info(&self) -> Result<RegistrationInfo, SdkError> {
        self.get("/api/v1/registration/info").await
    }
}

/// The ID under which reports about a user are stored.
pub fn user_report_id(address: &str) -> Result<[u8; 32], SdkError> {
    address_to_public_key(address, false)?;
    Ok(Keccak256::digest(address.as_bytes()).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_nodes_answers() {
        // As l2-node stores them (notifications/engine.rs), with null for "none".
        let json = r#"{"notifications":[
            {"type":"mention","msg_id":"ab","from":"klv1x","channel_id":"7","channel_name":"c","preview":"hi","timestamp":5,"anchor_node":null},
            {"type":"new","msg_id":"ab","from":"klv1x","channel_id":null,"channel_name":null,"preview":"","timestamp":6,"anchor_node":null,"extra":1}
        ],"total":2}"#;
        let read = serde_json::from_str::<NotificationsResponse>(json).unwrap().notifications;
        assert_eq!((read[0].channel_id, read[1].channel_id), (Some(7), None));

        let unread: UnreadCounts = serde_json::from_str(r#"{"unread":{"7":99,"12":1},"mentions":{"7":2}}"#).unwrap();
        assert_eq!((unread.unread[&7], unread.mentions.get(&12)), (99, None));
    }
}
