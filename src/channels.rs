//! Creating, joining, changing and moderating channels.
//!
//! Messages of private and other encrypted channels: see
//! [`crate::EncryptedChannels`]. Invitations: see [`crate::Invite`].
//!
//! Everything but joining, leaving and reading needs a wallet registered
//! on-chain.

use reqwest::Method;
use serde::{Deserialize, Serialize};

use crate::auth::address_to_public_key;
use crate::client::{encode_path, OgmaraClient};
use crate::error::SdkError;
use crate::member_proof::private_channel_id;
use crate::news::MAX_TAG_LENGTH;
use crate::posts::now_ms;
use crate::types::*;

/// Max characters of a slug.
pub const MAX_SLUG: usize = 64;
/// Max BYTES of a channel's name.
pub const MAX_CHANNEL_NAME: usize = 64;
/// Max BYTES of a channel's description.
pub const MAX_CHANNEL_DESCRIPTION: usize = 256;
/// Max BYTES of a channel's website address.
pub const MAX_WEBSITE_URL: usize = 256;
/// Max tags per channel.
pub const MAX_CHANNEL_TAGS: usize = 5;
/// Max BYTES of the reason for a kick or ban.
pub const MAX_REASON: usize = 256;

/// The contract counts up from 1; IDs from here on are private channels.
pub(crate) const PRIVATE_CHANNEL_ID_FLOOR: u64 = 1 << 32;

/// A channel that exists in the smart contract and is announced to the nodes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChannelCreate {
    /// The ID the smart contract gave the channel.
    pub channel_id: u64,
    /// The same as in the contract: `a-z`, `0-9` and `-`, not at the ends.
    pub slug: String,
    /// `CHANNEL_TYPE_PUBLIC` or `CHANNEL_TYPE_READ_PUBLIC`.
    pub channel_type: u8,
    pub display_name: Option<String>,
    pub description: Option<String>,
    /// Messages are encrypted, see [`crate::EncryptedChannels`]. Cannot be changed
    /// later. The apps switch it on unless the user says otherwise.
    pub encrypted: bool,
}

/// Changes to a channel. `None` leaves a field as it is.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ChannelUpdate {
    pub channel_id: u64,
    pub display_name: Option<String>,
    pub description: Option<String>,
    pub logo_cid: Option<String>,
    pub banner_cid: Option<String>,
    pub website_url: Option<String>,
    pub tags: Option<Vec<String>>,
    /// `CHANNEL_TYPE_PUBLIC` or `CHANNEL_TYPE_READ_PUBLIC`.
    pub channel_type: Option<u8>,
    /// Group the answers under each message.
    pub threads_enabled: Option<bool>,
}

/// A banned user, see [`OgmaraClient::get_channel_bans`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelBan {
    pub address: String,
    pub reason: Option<String>,
    /// 0 = permanent.
    pub duration_secs: Option<u64>,
    /// Unix milliseconds.
    pub banned_at: Option<u64>,
    pub banned_by: Option<String>,
}

#[derive(Deserialize)]
struct BansResponse {
    bans: Vec<ChannelBan>,
}

#[derive(Serialize)]
struct CreatePayload<'a> {
    channel_id: u64,
    slug: &'a str,
    channel_type: u8,
    display_name: Option<&'a str>,
    description: Option<&'a str>,
    content_rating: u8,
    /// Required, but nodes do not keep it.
    moderation: Moderation,
    encryption_enabled: Option<bool>,
    history_visibility: Option<u8>,
    id_derivation_ts: Option<u64>,
}

#[derive(Serialize)]
struct Moderation {
    admins: [String; 0],
}

#[derive(Serialize)]
struct ChannelOnly {
    channel_id: u64,
}

#[derive(Serialize)]
struct ChannelUser<'a> {
    channel_id: u64,
    target_user: &'a str,
}

#[derive(Serialize)]
struct AddModerator<'a> {
    channel_id: u64,
    target_user: &'a str,
    permissions: &'a ModeratorPermissions,
}

#[derive(Serialize)]
struct Kick<'a> {
    channel_id: u64,
    target_user: &'a str,
    reason: Option<&'a str>,
}

#[derive(Serialize)]
struct Ban<'a> {
    channel_id: u64,
    target_user: &'a str,
    reason: &'a str,
    duration_secs: u64,
}

#[derive(Serialize)]
struct Pin<'a> {
    channel_id: u64,
    #[serde(serialize_with = "id_as_bytes")]
    msg_id: &'a [u8; 32],
}

fn check(ok: bool, problem: &str) -> Result<(), String> {
    if ok { Ok(()) } else { Err(problem.into()) }
}

fn check_texts(name: &Option<String>, description: &Option<String>) -> Result<(), String> {
    let fits = |text: &Option<String>, max| text.as_ref().is_none_or(|t| t.len() <= max);
    check(fits(name, MAX_CHANNEL_NAME), "display_name too long (max 64 bytes)")?;
    check(fits(description, MAX_CHANNEL_DESCRIPTION), "description too long (max 256 bytes)")
}

/// Validate a new channel against the node's rules before signing.
pub fn validate_channel_create(channel: &ChannelCreate) -> Result<(), String> {
    check(
        matches!(channel.channel_type, CHANNEL_TYPE_PUBLIC | CHANNEL_TYPE_READ_PUBLIC),
        "for private channels use create_private_channel",
    )?;
    check(
        (1..PRIVATE_CHANNEL_ID_FLOOR).contains(&channel.channel_id),
        "channel_id must be the one from the smart contract",
    )?;
    check_slug(&channel.slug)?;
    check_texts(&channel.display_name, &channel.description)
}

fn check_slug(slug: &str) -> Result<(), String> {
    check((1..=MAX_SLUG).contains(&slug.len()), "slug must have 1 to 64 characters")?;
    check(
        slug.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !slug.starts_with('-')
            && !slug.ends_with('-'),
        "slug may only have a-z, 0-9 and '-', and no '-' at the ends",
    )
}

/// Validate a channel update against the node's rules before signing.
pub fn validate_channel_update(update: &ChannelUpdate) -> Result<(), String> {
    check(update.channel_id != 0, "channel_id must not be 0")?;
    let nothing = ChannelUpdate { channel_id: update.channel_id, ..Default::default() };
    check(*update != nothing, "nothing to change")?;
    check(
        matches!(update.channel_type, None | Some(CHANNEL_TYPE_PUBLIC | CHANNEL_TYPE_READ_PUBLIC)),
        "a channel cannot be made private",
    )?;
    let url_fits = update.website_url.as_ref().is_none_or(|u| u.len() <= MAX_WEBSITE_URL);
    check(url_fits, "website_url too long (max 256 bytes)")?;
    let tags = update.tags.as_deref().unwrap_or_default();
    check(tags.len() <= MAX_CHANNEL_TAGS, "too many tags (max 5)")?;
    check(tags.iter().all(|t| t.len() <= MAX_TAG_LENGTH), "tag too long (max 64 bytes)")?;
    check_texts(&update.display_name, &update.description)
}

/// Check the channel and the user before signing something about them. A device
/// address is allowed for a user who never linked it to a wallet.
fn check_target(channel_id: u64, user: &str, devices: bool) -> Result<(), SdkError> {
    check_channel(channel_id)?;
    address_to_public_key(user, devices).map(|_| ())
}

fn check_channel(channel_id: u64) -> Result<(), SdkError> {
    check(channel_id != 0, "channel_id must not be 0").map_err(SdkError::InvalidInput)
}

impl OgmaraClient {
    /// GET /api/v1/channels/by-slug/{slug} — `None` if this node does not know the
    /// channel. A new channel appears some time after its creation on-chain.
    pub async fn get_channel_by_slug(&self, slug: &str) -> Result<Option<Channel>, SdkError> {
        match self.get(&format!("/api/v1/channels/by-slug/{}", encode_path(slug))).await {
            Ok(channel) => Ok(Some(channel)),
            Err(SdkError::Api { status: 404, .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// POST /api/v1/channels — give this node the details of a new channel. Other
    /// nodes get them some time later.
    ///
    /// First create it in the smart contract with the same wallet, which gives the
    /// `channel_id`. This SDK does not send that transaction.
    pub async fn create_channel(&self, channel: &ChannelCreate) -> Result<serde_json::Value, SdkError> {
        validate_channel_create(channel).map_err(SdkError::InvalidInput)?;
        self.submit(Method::POST, "/api/v1/channels", MessageType::CHANNEL_CREATE, &CreatePayload {
            channel_id: channel.channel_id,
            slug: &channel.slug,
            channel_type: channel.channel_type,
            display_name: channel.display_name.as_deref(),
            description: channel.description.as_deref(),
            content_rating: 0,
            moderation: Moderation { admins: [] },
            encryption_enabled: Some(channel.encrypted),
            history_visibility: None,
            id_derivation_ts: None,
        })
        .await
    }

    /// POST /api/v1/channels — make a private channel and return its ID. Only wallets
    /// with an invitation can join, see [`Self::invite_user`], and all messages are
    /// encrypted, see [`crate::EncryptedChannels`].
    ///
    /// The channel is on this client's node only until members on other nodes join, so
    /// keep using this node, or see [`Self::fetch_private_channel`].
    ///
    /// The `slug` need not be unique, and nodes see it like the name and the
    /// description. Every call makes another channel, so after an error look at
    /// [`Self::list_channels`] first.
    pub async fn create_private_channel(
        &self,
        slug: &str,
        display_name: Option<&str>,
        description: Option<&str>,
    ) -> Result<u64, SdkError> {
        check_slug(slug)
            .and_then(|()| check_texts(&display_name.map(Into::into), &description.map(Into::into)))
            .map_err(SdkError::InvalidInput)?;
        let creator = self.signer()?.wallet_address();
        let mut derivation_ts = now_ms();
        let channel_id = loop {
            let id = private_channel_id(creator, slug, derivation_ts);
            if id > PRIVATE_CHANNEL_ID_FLOOR {
                break id;
            }
            derivation_ts += 1;
        };
        let _: serde_json::Value = self
            .submit(Method::POST, "/api/v1/channels", MessageType::CHANNEL_CREATE, &CreatePayload {
                channel_id,
                slug,
                channel_type: CHANNEL_TYPE_PRIVATE,
                display_name,
                description,
                content_rating: 0,
                moderation: Moderation { admins: [] },
                encryption_enabled: Some(true),
                history_visibility: None,
                id_derivation_ts: Some(derivation_ts),
            })
            .await?;
        Ok(channel_id)
    }

    /// Change a channel. For its creator and moderators with `can_edit_info`.
    pub async fn update_channel(&self, update: &ChannelUpdate) -> Result<serde_json::Value, SdkError> {
        validate_channel_update(update).map_err(SdkError::InvalidInput)?;
        self.submit_message(MessageType::CHANNEL_UPDATE, update).await
    }

    /// Join a public channel. For private ones see [`Self::join_with_invite`].
    pub async fn join_channel(&self, channel_id: u64) -> Result<serde_json::Value, SdkError> {
        check_channel(channel_id)?;
        self.submit_message(MessageType::CHANNEL_JOIN, &ChannelOnly { channel_id }).await
    }

    /// Leave a channel.
    pub async fn leave_channel(&self, channel_id: u64) -> Result<serde_json::Value, SdkError> {
        check_channel(channel_id)?;
        self.submit_message(MessageType::CHANNEL_LEAVE, &ChannelOnly { channel_id }).await
    }

    /// Delete a channel for everybody. For its creator only. **Cannot be undone.**
    ///
    /// Also succeeds if this node does not know the channel yet; it then deletes it
    /// later, if the wallet really is the creator.
    pub async fn delete_channel(&self, channel_id: u64) -> Result<serde_json::Value, SdkError> {
        check_channel(channel_id)?;
        self.submit_message(MessageType::CHANNEL_DELETE, &ChannelOnly { channel_id }).await
    }

    /// POST /api/v1/channels/{id}/moderators — make a wallet moderator, or change
    /// what it may do. For the creator only.
    pub async fn add_moderator(
        &self,
        channel_id: u64,
        user: &str,
        permissions: &ModeratorPermissions,
    ) -> Result<serde_json::Value, SdkError> {
        check_target(channel_id, user, false)?;
        let path = format!("/api/v1/channels/{channel_id}/moderators");
        let payload = AddModerator { channel_id, target_user: user, permissions };
        self.submit(Method::POST, &path, MessageType::CHANNEL_ADD_MODERATOR, &payload).await
    }

    /// DELETE /api/v1/channels/{id}/moderators/{user}. For the creator only.
    pub async fn remove_moderator(&self, channel_id: u64, user: &str) -> Result<serde_json::Value, SdkError> {
        check_target(channel_id, user, false)?;
        let path = format!("/api/v1/channels/{channel_id}/moderators/{user}");
        let payload = ChannelUser { channel_id, target_user: user };
        self.submit(Method::DELETE, &path, MessageType::CHANNEL_REMOVE_MODERATOR, &payload).await
    }

    /// POST /api/v1/channels/{id}/kick/{user} — remove a user, who may join again.
    pub async fn kick_user(
        &self,
        channel_id: u64,
        user: &str,
        reason: Option<&str>,
    ) -> Result<serde_json::Value, SdkError> {
        check_target(channel_id, user, true)?;
        check(reason.is_none_or(|r| r.len() <= MAX_REASON), "reason too long (max 256 bytes)")
            .map_err(SdkError::InvalidInput)?;
        let path = format!("/api/v1/channels/{channel_id}/kick/{user}");
        let payload = Kick { channel_id, target_user: user, reason };
        self.submit(Method::POST, &path, MessageType::CHANNEL_KICK, &payload).await
    }

    /// POST /api/v1/channels/{id}/ban/{user} — remove a user and keep them out for
    /// `duration_secs`, 0 = for good. Others can read the `reason`, which must not
    /// be empty.
    pub async fn ban_user(
        &self,
        channel_id: u64,
        user: &str,
        reason: &str,
        duration_secs: u64,
    ) -> Result<serde_json::Value, SdkError> {
        check_target(channel_id, user, true)?;
        check((1..=MAX_REASON).contains(&reason.len()), "a ban needs a reason of 1 to 256 bytes")
            .map_err(SdkError::InvalidInput)?;
        let path = format!("/api/v1/channels/{channel_id}/ban/{user}");
        let payload = Ban { channel_id, target_user: user, reason, duration_secs };
        self.submit(Method::POST, &path, MessageType::CHANNEL_BAN, &payload).await
    }

    /// DELETE /api/v1/channels/{id}/ban/{user}
    pub async fn unban_user(&self, channel_id: u64, user: &str) -> Result<serde_json::Value, SdkError> {
        check_target(channel_id, user, true)?;
        let path = format!("/api/v1/channels/{channel_id}/ban/{user}");
        let payload = ChannelUser { channel_id, target_user: user };
        self.submit(Method::DELETE, &path, MessageType::CHANNEL_UNBAN, &payload).await
    }

    /// GET /api/v1/channels/{id}/bans — at most 200.
    pub async fn get_channel_bans(&self, channel_id: u64) -> Result<Vec<ChannelBan>, SdkError> {
        let answer: BansResponse = self.get_authenticated(&format!("/api/v1/channels/{channel_id}/bans")).await?;
        Ok(answer.bans)
    }

    /// POST /api/v1/channels/{id}/pin/{msg_id}
    ///
    /// A channel has 10 pins at most: another one removes the oldest. Pinning the
    /// same message again makes a second pin, so after an error look at
    /// `get_channel_pins` first.
    pub async fn pin_message(&self, channel_id: u64, msg_id: &[u8; 32]) -> Result<serde_json::Value, SdkError> {
        self.pin(Method::POST, MessageType::CHANNEL_PIN_MESSAGE, channel_id, msg_id).await
    }

    /// DELETE /api/v1/channels/{id}/pin/{msg_id}
    pub async fn unpin_message(&self, channel_id: u64, msg_id: &[u8; 32]) -> Result<serde_json::Value, SdkError> {
        self.pin(Method::DELETE, MessageType::CHANNEL_UNPIN_MESSAGE, channel_id, msg_id).await
    }

    async fn pin(
        &self,
        method: Method,
        msg_type: u8,
        channel_id: u64,
        msg_id: &[u8; 32],
    ) -> Result<serde_json::Value, SdkError> {
        check_channel(channel_id)?;
        let path = format!("/api/v1/channels/{channel_id}/pin/{}", hex::encode(msg_id));
        self.submit(method, &path, msg_type, &Pin { channel_id, msg_id }).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_rules_match_the_node() {
        let good = ChannelCreate { channel_id: 5, slug: "my-channel-2".into(), ..Default::default() };
        assert_eq!(validate_channel_create(&good), Ok(()));
        for slug in ["", "-a", "a-", "A", "a b", "ä", &"a".repeat(65)] {
            assert!(validate_channel_create(&ChannelCreate { slug: slug.into(), ..good.clone() }).is_err(), "{slug}");
        }
        for bad in [
            ChannelCreate { channel_type: CHANNEL_TYPE_PRIVATE, ..good.clone() },
            ChannelCreate { channel_id: 0, ..good.clone() },
            ChannelCreate { channel_id: PRIVATE_CHANNEL_ID_FLOOR, ..good.clone() },
            ChannelCreate { display_name: Some("x".repeat(65)), ..good.clone() },
        ] {
            assert!(validate_channel_create(&bad).is_err());
        }

        let update = ChannelUpdate { channel_id: 5, ..Default::default() };
        assert!(validate_channel_update(&update).is_err(), "nothing to change");
        assert!(validate_channel_update(&ChannelUpdate { tags: Some(vec![]), ..update.clone() }).is_ok());
        for bad in [
            ChannelUpdate { channel_type: Some(CHANNEL_TYPE_PRIVATE), ..update.clone() },
            ChannelUpdate { tags: Some(vec!["x".into(); 6]), ..update.clone() },
            ChannelUpdate { website_url: Some("x".repeat(257)), ..update.clone() },
            ChannelUpdate { description: Some("x".repeat(257)), ..update },
        ] {
            assert!(validate_channel_update(&bad).is_err());
        }
    }
}
