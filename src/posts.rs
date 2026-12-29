//! News comments, edits and queries, and what can be done to a chat message.

use reqwest::Method;
use serde::{Deserialize, Serialize};

use crate::client::{encode_path, extract_mentions, OgmaraClient};
use crate::error::SdkError;
use crate::news::{
    normalize_tag, SignedEnvelope, MAX_ATTACHMENTS, MAX_NEWS_CONTENT, MAX_NEWS_TAGS, MAX_NEWS_TITLE,
    MAX_TAG_LENGTH,
};
use crate::types::*;

/// Max mentions per comment.
pub const MAX_MENTIONS: usize = 50;
/// Max tags per [`NewsQuery`]. The node ignores further ones.
pub const MAX_QUERY_TAGS: usize = 50;
/// Max BYTES and characters of a reaction.
pub const MAX_EMOJI_BYTES: usize = 32;
pub const MAX_EMOJI_CHARS: usize = 12;

/// A comment on a news post. The field names are the wire format, see
/// [`encode_payload`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewsComment {
    #[serde(serialize_with = "id_as_bytes")]
    pub post_id: [u8; 32],
    pub content: String,
    /// The comment this one answers.
    #[serde(default, serialize_with = "optional_id_as_bytes")]
    pub reply_to: Option<[u8; 32]>,
    /// Addresses to notify.
    #[serde(default)]
    pub mentions: Vec<String>,
    #[serde(default)]
    pub attachments: Vec<Attachment>,
}

impl NewsComment {
    /// A plain comment. Takes the mentions (`@klv1...`) from the text.
    pub fn new(post_id: [u8; 32], content: impl Into<String>) -> Self {
        let content = content.into();
        Self { post_id, mentions: extract_mentions(&content), content, reply_to: None, attachments: Vec::new() }
    }
}

/// A change to a news post. `None` leaves a field as it is, an empty list
/// removes everything in it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NewsEdit {
    pub target_id: [u8; 32],
    /// The whole new text.
    pub content: String,
    pub title: Option<String>,
    pub tags: Option<Vec<String>>,
    pub attachments: Option<Vec<Attachment>>,
}

/// Which news posts to fetch. The default is the newest 20.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewsQuery {
    /// At most 100.
    pub limit: u32,
    /// Only posts with at least one of these tags.
    pub tags: Vec<String>,
    /// Only posts older than this one. Take the last one of the previous page.
    pub before: Option<[u8; 32]>,
    /// Only posts newer than this one. Wins over `before`. With more new posts
    /// than `limit` the answer has the ones directly after it.
    pub after: Option<[u8; 32]>,
}

impl Default for NewsQuery {
    fn default() -> Self {
        Self { limit: 20, tags: Vec::new(), before: None, after: None }
    }
}

/// A tag used often in the last 24 hours.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotTopic {
    pub hashtag: String,
    /// Estimated number of posts, about 2% off.
    pub count: u64,
}

/// Answer of [`OgmaraClient::get_hot_topics`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotTopicsResponse {
    /// `network`, or `local` while the node only knows its own numbers.
    pub scope: String,
    /// Most used first.
    pub topics: Vec<HotTopic>,
}

/// Validate a comment against the node's caps before signing.
pub fn validate_news_comment(comment: &NewsComment) -> Result<(), String> {
    if comment.content.is_empty() && comment.attachments.is_empty() {
        return Err("comment needs a text or an attachment".into());
    }
    if comment.content.len() > MAX_CHAT_CONTENT {
        return Err(format!("comment too long: {} > {MAX_CHAT_CONTENT} bytes", comment.content.len()));
    }
    if comment.mentions.len() > MAX_MENTIONS {
        return Err(format!("too many mentions (max {MAX_MENTIONS})"));
    }
    if comment.attachments.len() > MAX_ATTACHMENTS {
        return Err(format!("too many attachments (max {MAX_ATTACHMENTS})"));
    }
    Ok(())
}

/// Validate a news edit against the node's caps before signing.
pub fn validate_news_edit(edit: &NewsEdit) -> Result<(), String> {
    if edit.content.is_empty() {
        return Err("content must not be empty".into());
    }
    if edit.content.len() > MAX_NEWS_CONTENT {
        return Err(format!("content too long: {} > {MAX_NEWS_CONTENT} bytes", edit.content.len()));
    }
    if edit.title.as_ref().is_some_and(|title| title.len() > MAX_NEWS_TITLE) {
        return Err(format!("title too long (max {MAX_NEWS_TITLE} bytes)"));
    }
    let tags = edit.tags.as_deref().unwrap_or_default();
    if tags.len() > MAX_NEWS_TAGS {
        return Err(format!("too many tags (max {MAX_NEWS_TAGS})"));
    }
    if tags.iter().any(|tag| tag.len() > MAX_TAG_LENGTH) {
        return Err(format!("tag too long (max {MAX_TAG_LENGTH} bytes)"));
    }
    if edit.attachments.as_ref().is_some_and(|a| a.len() > MAX_ATTACHMENTS) {
        return Err(format!("too many attachments (max {MAX_ATTACHMENTS})"));
    }
    Ok(())
}

/// Validate a reaction against the node's rules before signing.
pub fn validate_emoji(emoji: &str) -> Result<(), String> {
    if emoji.is_empty() || emoji.len() > MAX_EMOJI_BYTES || emoji.chars().count() > MAX_EMOJI_CHARS {
        return Err(format!("emoji must have 1 to {MAX_EMOJI_BYTES} bytes and at most {MAX_EMOJI_CHARS} characters"));
    }
    let hidden = |c: char| {
        c.is_control()
            || matches!(c, '\u{2028}' | '\u{2029}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
    };
    if emoji.chars().any(hidden) {
        return Err("emoji contains a control character".into());
    }
    Ok(())
}

/// Deletes a chat message (with `channel_id`) or a news post (without).
#[derive(Serialize)]
struct DeletePayload<'a> {
    #[serde(serialize_with = "id_as_bytes")]
    target_id: &'a [u8; 32],
    #[serde(skip_serializing_if = "Option::is_none")]
    channel_id: Option<u64>,
}

/// Absent fields keep their value; the apps rely on them being absent, not null.
#[derive(Serialize)]
struct NewsEditPayload<'a> {
    #[serde(serialize_with = "id_as_bytes")]
    target_id: &'a [u8; 32],
    content: &'a str,
    edited_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    title: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tags: Option<&'a [String]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    attachments: Option<&'a [Attachment]>,
}

impl OgmaraClient {
    /// GET /api/v1/news with a filter and pages. An unknown `before` or `after`
    /// gives the newest page.
    ///
    /// Posts for followers only are missing, so a page can have fewer than `limit`
    /// posts, or even none, while `has_more` is `true`.
    pub async fn query_news(&self, query: &NewsQuery) -> Result<NewsResponse, SdkError> {
        let mut path = format!("/api/v1/news?limit={}", query.limit);
        if query.tags.len() > MAX_QUERY_TAGS {
            return Err(SdkError::InvalidInput(format!("too many tags (max {MAX_QUERY_TAGS})")));
        }
        for (i, tag) in query.tags.iter().enumerate() {
            let tag = normalize_tag(tag).ok_or_else(|| SdkError::InvalidInput("invalid tag".into()))?;
            path.push_str(if i == 0 { "&tags=" } else { "," });
            path.push_str(&tag);
        }
        if let Some(id) = query.after {
            path.push_str(&format!("&after={}", hex::encode(id)));
        } else if let Some(id) = query.before {
            path.push_str(&format!("&before={}", hex::encode(id)));
        }
        self.get(&path).await
    }

    /// GET /api/v1/news/hot-topics — the most used tags of the last 24 hours, at
    /// most 100.
    pub async fn get_hot_topics(&self, limit: u32) -> Result<HotTopicsResponse, SdkError> {
        self.get(&format!("/api/v1/news/hot-topics?window=24h&limit={limit}")).await
    }

    /// GET /api/v1/users/{address}/posts — news posts of a user, newest first.
    /// Here `page` and `total` work, for up to 10,000 posts, but `has_more` is
    /// always `None`.
    pub async fn get_user_posts(&self, address: &str, page: u32, limit: u32) -> Result<NewsResponse, SdkError> {
        self.get(&format!("/api/v1/users/{}/posts?page={page}&limit={limit}", encode_path(address))).await
    }

    /// GET /api/v1/channels/{id}/messages — the messages around a certain one, for
    /// example to open a link to it (l2-node 0.150.0+).
    ///
    /// If `target_found` is `false`, this node does not have the message in this
    /// channel; if it is `None`, the node is too old. The answer then has the
    /// newest messages.
    pub async fn get_messages_around(
        &self,
        channel_id: u64,
        msg_id: &[u8; 32],
        limit: u32,
    ) -> Result<MessagesResponse, SdkError> {
        let id = hex::encode(msg_id);
        self.get(&format!("/api/v1/channels/{channel_id}/messages?limit={limit}&around={id}")).await
    }

    /// Validate and sign a comment without sending it. Send it with
    /// [`Self::send_envelope`], which explains what to do after an error.
    pub async fn build_news_comment(&self, comment: &NewsComment) -> Result<SignedEnvelope, SdkError> {
        validate_news_comment(comment).map_err(SdkError::InvalidInput)?;
        self.sign_raw_envelope(self.signer()?, MessageType::NEWS_COMMENT, &encode_payload(comment)?).await
    }

    /// Sign and send a comment on a news post, see [`NewsComment::new`]. Calling
    /// this again after an error can post twice, unlike
    /// [`Self::build_news_comment`] and [`Self::send_envelope`].
    pub async fn comment_on_news(&self, comment: &NewsComment) -> Result<serde_json::Value, SdkError> {
        let envelope = self.build_news_comment(comment).await?;
        self.send_envelope(&envelope.bytes).await
    }

    /// Change your own news post, within 30 minutes after posting. Needs a wallet
    /// registered on-chain.
    pub async fn edit_news(&self, edit: &NewsEdit) -> Result<serde_json::Value, SdkError> {
        validate_news_edit(edit).map_err(SdkError::InvalidInput)?;
        self.submit_message(MessageType::NEWS_EDIT, &NewsEditPayload {
            target_id: &edit.target_id,
            content: &edit.content,
            edited_at: now_ms(),
            title: edit.title.as_deref(),
            tags: edit.tags.as_deref(),
            attachments: edit.attachments.as_deref(),
        })
        .await
    }

    /// Delete your own news post. Needs a wallet registered on-chain.
    ///
    /// Not for comments and reposts: use [`Self::request_deletion`].
    pub async fn delete_news(&self, msg_id: &[u8; 32]) -> Result<serde_json::Value, SdkError> {
        self.submit_message(MessageType::NEWS_DELETE, &DeletePayload { target_id: msg_id, channel_id: None }).await
    }

    /// Delete your own chat message. Needs a wallet registered on-chain.
    pub async fn delete_message(&self, channel_id: u64, msg_id: &[u8; 32]) -> Result<serde_json::Value, SdkError> {
        let payload = DeletePayload { target_id: msg_id, channel_id: Some(channel_id) };
        self.submit_message(MessageType::CHAT_DELETE, &payload).await
    }

    /// Add your reaction to a chat message, or remove it with `remove`.
    pub async fn react_to_message(
        &self,
        channel_id: u64,
        msg_id: &[u8; 32],
        emoji: &str,
        remove: bool,
    ) -> Result<serde_json::Value, SdkError> {
        validate_emoji(emoji).map_err(SdkError::InvalidInput)?;
        self.submit_message(MessageType::CHAT_REACTION, &ReactionPayload {
            target_id: *msg_id,
            channel_id: Some(channel_id),
            emoji: emoji.into(),
            remove,
        })
        .await
    }

    /// Ask all nodes to erase one of your own messages: a chat message, news
    /// post, comment or repost. Needs a wallet registered on-chain. Cannot be
    /// undone.
    pub async fn request_deletion(&self, msg_id: &[u8; 32]) -> Result<serde_json::Value, SdkError> {
        self.submit_message(MessageType::DELETION_REQUEST, &DeletionRequest {
            delete_type: "SingleMessage",
            target_id: Some(msg_id),
        })
        .await
    }

    /// Ask all nodes to delete parts of the wallet's account data. Needs a wallet registered
    /// on-chain, whose registration stays. **Cannot be undone**: ask the user
    /// first.
    ///
    /// Deletes all news posts, the synced settings and **the encrypted backup of
    /// the wallet's message keys**: without another copy of those keys, old
    /// encrypted messages can never be read again on a new device.
    ///
    /// Nodes delete NOTHING else this way so far:
    /// - Chat messages, direct messages, comments and reposts stay: use
    ///   [`Self::request_deletion`] for each of them.
    /// - The profile stays: overwrite it with [`Self::update_profile`].
    /// - Linked devices stay: use [`Self::revoke_device`].
    /// - Reactions, follows, bookmarks and channel memberships stay too.
    pub async fn request_account_deletion(&self) -> Result<serde_json::Value, SdkError> {
        self.submit_message(MessageType::DELETION_REQUEST, &DeletionRequest {
            delete_type: "AllUserContent",
            target_id: None,
        })
        .await
    }

    /// Send an envelope-free POST that changes only the caller's own state.
    pub(crate) async fn post_empty(&self, path: &str) -> Result<(), SdkError> {
        let _: serde_json::Value =
            self.send_authenticated(Method::POST, path, |r| r.json(&serde_json::json!({}))).await?;
        Ok(())
    }
}

#[derive(Serialize)]
struct DeletionRequest<'a> {
    delete_type: &'static str,
    #[serde(serialize_with = "optional_ref_as_bytes")]
    target_id: Option<&'a [u8; 32]>,
}

fn optional_ref_as_bytes<S: serde::Serializer>(id: &Option<&[u8; 32]>, s: S) -> Result<S::Ok, S::Error> {
    optional_id_as_bytes(&id.copied(), s)
}

pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_comment_takes_its_mentions_from_the_text() {
        let who = "klv1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq";
        let comment = NewsComment::new([1; 32], format!("hi @{who} and @{who}"));
        assert_eq!(comment.mentions, [who]);
        let read: NewsComment = rmp_serde::from_slice(&encode_payload(&comment).unwrap()).unwrap();
        assert_eq!(read, comment);
    }

    #[test]
    fn limits_match_the_node() {
        let comment = |content: String| validate_news_comment(&NewsComment::new([1; 32], content));
        assert!(comment(String::new()).is_err());
        assert!(comment("x".repeat(MAX_CHAT_CONTENT)).is_ok());
        assert!(comment("x".repeat(MAX_CHAT_CONTENT + 1)).is_err());

        let edit = NewsEdit { content: "x".into(), ..Default::default() };
        assert!(validate_news_edit(&edit).is_ok());
        for bad in [
            NewsEdit { content: String::new(), ..edit.clone() },
            NewsEdit { content: "x".repeat(MAX_NEWS_CONTENT + 1), ..edit.clone() },
            NewsEdit { title: Some("x".repeat(MAX_NEWS_TITLE + 1)), ..edit.clone() },
            NewsEdit { tags: Some(vec!["x".into(); MAX_NEWS_TAGS + 1]), ..edit.clone() },
            NewsEdit { tags: Some(vec!["x".repeat(MAX_TAG_LENGTH + 1)]), ..edit.clone() },
        ] {
            assert!(validate_news_edit(&bad).is_err());
        }

        for good in ["👍", "👨\u{200D}👩\u{200D}👧\u{200D}👦", "❤\u{FE0F}", "+1"] {
            assert!(validate_emoji(good).is_ok(), "{good}");
        }
        for bad in ["", "a\n", "\u{202E}x", "\u{FEFF}", "👍👍👍👍👍👍👍👍👍", "abcdefghijklm"] {
            assert!(validate_emoji(bad).is_err(), "{bad:?}");
        }
    }
}
