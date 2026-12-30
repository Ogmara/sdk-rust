//! The encrypted content of a message (protocol §8.2.2).

use serde::{Deserialize, Serialize};

use crate::crypto::{aead_decrypt, aead_encrypt, random_bytes, AEAD_NONCE_LEN};
use crate::media::MediaDescriptor;
use crate::proof::Bytes;
use crate::types::{optional_id_as_bytes, optional_slice_as_bytes, slice_as_bytes, Attachment};
use crate::{encode_payload, Envelope, SdkError};

/// What a message says. Nodes only ever see it encrypted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MessageContent {
    pub text: String,
    /// ID of the message this one answers.
    pub reply_to: Option<[u8; 32]>,
    /// Encrypted files, uploaded before with
    /// [`crate::OgmaraClient::upload_encrypted_media`].
    pub media: Vec<MediaDescriptor>,
}

/// What an encrypted message says, see [`crate::DirectMessages::decrypt`] and
/// [`crate::EncryptedChannels::decrypt`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MessageBody {
    Content {
        content: MessageContent,
        /// The text and the files are proven, so that you need not trust the node:
        /// - In a direct message they are from the author of the envelope. For your
        ///   own messages that takes your signature, so it is `false` for edited ones
        ///   and those that you sent from another device.
        /// - In a private channel they are from one of the members. Only the node says
        ///   from which.
        /// - In a public channel this means little: anyone can join, also the node.
        ///
        /// Not proven are the time, `reply_to` in channels, and in case of an edit
        /// which message it belongs to.
        verified: bool,
    },
    /// A message that was never encrypted. Anyone on the way could read it, and the
    /// node could have written it.
    Unencrypted(String),
    /// The key has not arrived for this device. Try again later. It never comes if
    /// this device was added after the message was written and nobody who has the
    /// key has been online since.
    KeyMissing,
    /// Cannot be read by this device: damaged, or encrypted for older keys of it.
    Unreadable,
    Deleted,
}

/// A message with its content.
#[derive(Debug, Clone)]
pub struct DecryptedMessage {
    pub envelope: Envelope,
    pub body: MessageBody,
}

impl From<&str> for MessageContent {
    fn from(text: &str) -> Self {
        text.to_string().into()
    }
}

impl From<String> for MessageContent {
    fn from(text: String) -> Self {
        Self { text, ..Default::default() }
    }
}

#[derive(Serialize)]
struct Content<'a> {
    text: &'a str,
    #[serde(serialize_with = "optional_id_as_bytes")]
    reply_to: Option<[u8; 32]>,
    media: Option<Vec<Media<'a>>>,
}

#[derive(Serialize)]
struct Media<'a> {
    cid: &'a str,
    size: u64,
    mime: &'a str,
    name: Option<&'a str>,
    #[serde(serialize_with = "slice_as_bytes")]
    key: &'a [u8],
    #[serde(serialize_with = "slice_as_bytes")]
    nonce: &'a [u8],
    tcid: Option<&'a str>,
    #[serde(serialize_with = "optional_slice_as_bytes")]
    tnonce: Option<&'a [u8]>,
}

#[derive(Deserialize)]
struct ReadContent {
    text: String,
    #[serde(default)]
    reply_to: Option<Bytes>,
    #[serde(default)]
    media: Option<Vec<ReadMedia>>,
}

#[derive(Deserialize)]
struct ReadMedia {
    cid: String,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    mime: Option<String>,
    #[serde(default)]
    name: Option<String>,
    key: Bytes,
    nonce: Bytes,
    #[serde(default)]
    tcid: Option<String>,
    #[serde(default)]
    tnonce: Option<Bytes>,
}

/// Binds the content to its conversation or channel, and to the epoch.
fn aad(scope: &[u8; 32], epoch: u64) -> [u8; 40] {
    let mut out = [0; 40];
    out[..32].copy_from_slice(scope);
    out[32..].copy_from_slice(&epoch.to_be_bytes());
    out
}

/// Content ready to be encrypted.
pub(crate) struct Prepared {
    plaintext: zeroize::Zeroizing<Vec<u8>>,
    /// What nodes may know about the files: address and rough size.
    pub attachments: Vec<Attachment>,
}

impl Prepared {
    /// `max` is the limit of the node, for the encrypted form.
    pub(crate) fn new(content: &MessageContent, max: usize) -> Result<Self, SdkError> {
        let invalid = |text: &str| Err(SdkError::InvalidInput(text.into()));
        if content.text.is_empty() && content.media.is_empty() {
            return invalid("the message is empty");
        }
        if content.media.len() > crate::MAX_ATTACHMENTS {
            return invalid("too many attachments");
        }
        let media = content.media.iter().map(|m| Media {
            cid: &m.cid,
            size: m.size,
            mime: &m.mime,
            name: m.name.as_deref(),
            key: &m.key,
            nonce: &m.nonce,
            tcid: m.tcid.as_deref(),
            tnonce: m.tnonce.as_ref().map(|n| n.as_slice()),
        });
        let media: Vec<_> = media.collect();
        let plaintext = zeroize::Zeroizing::new(encode_payload(&Content {
            text: &content.text,
            reply_to: content.reply_to,
            media: (!media.is_empty()).then_some(media),
        })?);
        if plaintext.len() + crate::AEAD_TAG_LEN > max {
            return invalid("the message is too long");
        }
        let attachments = content.media.iter().map(|m| Attachment {
            cid: m.cid.clone(),
            mime_type: "application/octet-stream".into(),
            size_bytes: m.size,
            filename: None,
            thumbnail_cid: None,
        });
        Ok(Self { plaintext, attachments: attachments.collect() })
    }

    /// Encrypt with a new random nonce.
    pub(crate) fn seal(
        &self,
        key: &[u8; 32],
        scope: &[u8; 32],
        epoch: u64,
    ) -> Result<(Vec<u8>, [u8; AEAD_NONCE_LEN]), SdkError> {
        let nonce = random_bytes();
        Ok((aead_encrypt(key, &nonce, &self.plaintext, &aad(scope, epoch))?, nonce))
    }
}

/// Decrypt a message. `None` if the key is wrong or the content is damaged.
pub(crate) fn open(
    key: &[u8; 32],
    scope: &[u8; 32],
    epoch: u64,
    ciphertext: &[u8],
    nonce: &[u8; AEAD_NONCE_LEN],
) -> Option<MessageContent> {
    let plaintext = zeroize::Zeroizing::new(aead_decrypt(key, nonce, ciphertext, &aad(scope, epoch)).ok()?);
    let content: ReadContent = rmp_serde::from_slice(&plaintext).ok()?;
    let media = content.media.unwrap_or_default().into_iter().filter_map(|m| {
        Some(MediaDescriptor {
            cid: m.cid,
            size: m.size,
            mime: m.mime.unwrap_or_else(|| "application/octet-stream".into()),
            name: m.name,
            key: m.key.array()?,
            nonce: m.nonce.array()?,
            tcid: m.tcid,
            tnonce: m.tnonce.and_then(|n| n.array()),
        })
    });
    Some(MessageContent {
        text: content.text,
        reply_to: content.reply_to.and_then(|id| id.array()),
        media: media.collect(),
    })
}
