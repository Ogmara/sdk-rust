//! News posts and media: the node's limits, local validation and the signed
//! envelope a caller can store before sending.
//!
//! The caps are mirrored from `l2-node/src/messages/validation.rs`, not shared
//! with it. If the node's caps change, change them here too, or this SDK will
//! reject or accept posts the node disagrees with.

use crate::types::NewsPost;

/// Max BYTES of a news title.
pub const MAX_NEWS_TITLE: usize = 256;
/// Max BYTES of a news body (Markdown).
pub const MAX_NEWS_CONTENT: usize = 65536;
/// Max tags per news post.
pub const MAX_NEWS_TAGS: usize = 10;
/// Max BYTES of a single tag.
pub const MAX_TAG_LENGTH: usize = 64;
/// Max attachments per message.
pub const MAX_ATTACHMENTS: usize = 20;
/// Max BYTES of an uploaded file. The node refuses any request body over
/// 10 MiB, and the multipart framing needs a little of that.
pub const MAX_UPLOAD_BYTES: usize = 10 * 1024 * 1024 - 4096;
/// Max BYTES of an uploaded file's name (keeps the framing within its reserve).
pub const MAX_UPLOAD_FILENAME: usize = 255;
/// MIME types the node stores unencrypted, matched as case-sensitive prefixes.
pub const ALLOWED_MIME_PREFIXES: [&str; 5] =
    ["image/", "video/", "audio/", "application/pdf", "text/plain"];

/// Validate a news post against the node's caps BEFORE signing.
///
/// Mirrors `validate_news_post` in the node. All lengths are UTF-8 bytes. The
/// node accepts an empty title and tags it will never index (see
/// [`normalize_tag`]), so neither is an error here.
pub fn validate_news_post(post: &NewsPost) -> Result<(), String> {
    if post.title.len() > MAX_NEWS_TITLE {
        return Err(format!("title too long: {} > {MAX_NEWS_TITLE} bytes", post.title.len()));
    }
    if post.content.is_empty() {
        return Err("content must not be empty".into());
    }
    if post.content.len() > MAX_NEWS_CONTENT {
        return Err(format!("content too long: {} > {MAX_NEWS_CONTENT} bytes", post.content.len()));
    }
    if post.tags.len() > MAX_NEWS_TAGS {
        return Err(format!("too many tags (max {MAX_NEWS_TAGS})"));
    }
    if post.tags.iter().any(|tag| tag.len() > MAX_TAG_LENGTH) {
        return Err(format!("tag too long (max {MAX_TAG_LENGTH} bytes)"));
    }
    if post.attachments.len() > MAX_ATTACHMENTS {
        return Err(format!("too many attachments (max {MAX_ATTACHMENTS})"));
    }
    Ok(())
}

/// Validate a public media upload against the node's limits.
///
/// Worth doing locally because the node reports a refused MIME type as a plain
/// 500 and an oversized body as a vague 400, neither of which a caller can tell
/// apart from a temporary fault.
pub fn validate_upload(size: usize, filename: &str, mime_type: &str) -> Result<(), String> {
    if size == 0 {
        return Err("file must not be empty".into());
    }
    if size > MAX_UPLOAD_BYTES {
        return Err(format!("file too large: {size} > {MAX_UPLOAD_BYTES} bytes"));
    }
    if filename.len() > MAX_UPLOAD_FILENAME {
        return Err(format!("file name too long (max {MAX_UPLOAD_FILENAME} bytes)"));
    }
    if !ALLOWED_MIME_PREFIXES.iter().any(|prefix| mime_type.starts_with(prefix)) {
        return Err("MIME type not accepted by the node".into());
    }
    Ok(())
}

/// Canonical form of a tag, or `None` if it has none.
///
/// The node stores any tag but indexes, filters and counts only this form
/// (`[a-z0-9-]`, 1 to 64 bytes, no `#`), so a tag without one is unfindable.
/// Must stay identical to `util::normalize_tag` in the node and
/// `normalizeHashtag` in sdk-js: ASCII-only trimming and casefolding is
/// deliberate, because Unicode rules would alias distinct tags.
pub fn normalize_tag(raw: &str) -> Option<String> {
    let is_space = |c: char| matches!(c, ' ' | '\t' | '\n' | '\r' | '\u{0b}' | '\u{0c}');
    let trimmed = raw.trim_matches(is_space);
    let tag = trimmed.strip_prefix('#').unwrap_or(trimmed).trim_matches(is_space);
    if tag.is_empty() || tag.len() > MAX_TAG_LENGTH {
        return None;
    }
    let tag = tag.to_ascii_lowercase();
    tag.bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        .then_some(tag)
}

/// A signed, serialized message that has not necessarily been sent.
///
/// Store `msg_id` and `bytes` before sending. If the answer is lost, send the
/// SAME bytes again: the node recognises the `msg_id` and refuses a second
/// copy, while a newly built envelope would be a second post.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedEnvelope {
    /// Message ID. It depends on the network, author, payload and timestamp.
    pub msg_id: [u8; 32],
    /// Signing time in Unix milliseconds. Nodes refuse a live message that is
    /// more than 5 minutes away from their own clock.
    pub timestamp: u64,
    /// The MessagePack envelope, ready for `OgmaraClient::send_envelope`.
    pub bytes: Vec<u8>,
}

impl SignedEnvelope {
    /// The message ID as lowercase hex, the form used in API paths and links.
    pub fn msg_id_hex(&self) -> String {
        hex::encode(self.msg_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Attachment, ContentRating};

    fn post() -> NewsPost {
        NewsPost {
            title: "Title".into(),
            content: "Body".into(),
            content_rating: ContentRating::General,
            tags: vec!["klever".into()],
            attachments: Vec::new(),
            visibility: Default::default(),
        }
    }

    fn attachment() -> Attachment {
        Attachment {
            cid: "bafy".into(),
            mime_type: "image/png".into(),
            size_bytes: 3,
            filename: None,
            thumbnail_cid: None,
        }
    }

    #[test]
    fn accepts_a_post_at_every_cap_and_rejects_one_past_it() {
        let at_cap = NewsPost {
            title: "t".repeat(MAX_NEWS_TITLE),
            content: "c".repeat(MAX_NEWS_CONTENT),
            tags: vec!["g".repeat(MAX_TAG_LENGTH); MAX_NEWS_TAGS],
            attachments: vec![attachment(); MAX_ATTACHMENTS],
            ..post()
        };
        assert_eq!(validate_news_post(&at_cap), Ok(()));

        let too_big = [
            NewsPost { title: "t".repeat(MAX_NEWS_TITLE + 1), ..post() },
            NewsPost { content: "c".repeat(MAX_NEWS_CONTENT + 1), ..post() },
            NewsPost { tags: vec!["g".into(); MAX_NEWS_TAGS + 1], ..post() },
            NewsPost { tags: vec!["g".repeat(MAX_TAG_LENGTH + 1)], ..post() },
            NewsPost { attachments: vec![attachment(); MAX_ATTACHMENTS + 1], ..post() },
            NewsPost { content: String::new(), ..post() },
        ];
        for bad in &too_big {
            assert!(validate_news_post(bad).is_err());
        }
    }

    #[test]
    fn title_cap_counts_bytes_not_characters() {
        // 86 three-byte characters = 258 bytes.
        assert!(validate_news_post(&NewsPost { title: "描".repeat(86), ..post() }).is_err());
        assert!(validate_news_post(&NewsPost { title: "描".repeat(85), ..post() }).is_ok());
    }

    #[test]
    fn upload_limits_are_checked_locally() {
        assert_eq!(validate_upload(MAX_UPLOAD_BYTES, "a.png", "image/png"), Ok(()));
        for (size, name, mime) in [
            (0, "a.png".to_string(), "image/png"),
            (MAX_UPLOAD_BYTES + 1, "a.png".to_string(), "image/png"),
            (1, "a".repeat(MAX_UPLOAD_FILENAME + 1), "image/png"),
            (1, "a.html".to_string(), "text/html"),
            // The node's prefix match is case-sensitive.
            (1, "a.png".to_string(), "Image/PNG"),
        ] {
            assert!(validate_upload(size, &name, mime).is_err(), "{size} {mime}");
        }
    }

    #[test]
    fn normalizes_tags_like_the_node() {
        // Same cases as `normalize_tag_*` in l2-node/src/util.rs.
        for (raw, want) in [
            ("klever", "klever"),
            ("#Klever", "klever"),
            ("  #Klever  ", "klever"),
            ("# klever", "klever"),
            ("web-3", "web-3"),
            ("ONCHAIN2026", "onchain2026"),
        ] {
            assert_eq!(normalize_tag(raw).as_deref(), Some(want), "{raw:?}");
        }
        for raw in ["", "   ", "#", "##x", "tag with spaces", "under_score", "emoji🔥", "\u{212A}lever"] {
            assert_eq!(normalize_tag(raw), None, "{raw:?}");
        }
        assert!(normalize_tag(&"a".repeat(64)).is_some());
        assert!(normalize_tag(&"a".repeat(65)).is_none());
    }

    /// The node's `NewsPostPayload`, field for field. The SDK sends positional
    /// arrays, so this proves the order.
    #[test]
    fn payload_decodes_with_the_node_field_layout() {
        #[derive(Debug, Default, PartialEq, serde::Deserialize)]
        enum Visibility {
            #[default]
            Public,
            Followers,
        }
        #[derive(serde::Deserialize)]
        struct NodeNewsPost {
            title: String,
            content: String,
            #[serde(default)]
            content_rating: ContentRating,
            #[serde(default)]
            tags: Vec<String>,
            #[serde(default)]
            attachments: Vec<Attachment>,
            #[serde(default)]
            visibility: Visibility,
        }

        let sent = NewsPost {
            attachments: vec![attachment()],
            visibility: crate::types::Visibility::Followers,
            ..post()
        };
        let got: NodeNewsPost = rmp_serde::from_slice(&rmp_serde::to_vec(&sent).unwrap()).unwrap();
        assert_eq!(got.title, sent.title);
        assert_eq!(got.content, sent.content);
        assert_eq!(got.content_rating, sent.content_rating);
        assert_eq!(got.tags, sent.tags);
        assert_eq!(got.attachments.len(), 1);
        assert_eq!(got.attachments[0].cid, "bafy");
        assert_eq!(got.attachments[0].size_bytes, 3);
        assert_eq!(got.visibility, Visibility::Followers);

        // Posts of SDK versions before 0.20.0 end before `visibility`.
        let old = rmp_serde::to_vec(&("t", "c", ContentRating::General, ["g"], [attachment()])).unwrap();
        let old: NewsPost = rmp_serde::from_slice(&old).unwrap();
        assert_eq!(old.visibility, crate::types::Visibility::Public);
    }
}
