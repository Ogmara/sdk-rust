//! Every message this SDK can build, compared with what sdk-js builds, and the
//! account functions. The fixture was made with the builders of sdk-js 0.78.0.

use std::collections::BTreeMap;
use std::future::Future;

use ogmara_sdk::*;
use serde_json::{json, Value};

mod common;
use common::*;

const ID: [u8; 32] = [1; 32];
const OK: (u16, &str) = (200, "{}");

fn wallet() -> WalletSigner {
    WalletSigner::from_private_key(&[7; 32]).unwrap()
}

/// As in the fixture: bytes as `hex:…`. Fields without a value are left out,
/// because sdk-js writes null for some and omits others.
fn to_json(value: rmpv::Value) -> Value {
    match value {
        rmpv::Value::Binary(bytes) => format!("hex:{}", hex::encode(bytes)).into(),
        rmpv::Value::Array(items) => items.into_iter().map(to_json).collect(),
        rmpv::Value::Map(fields) => fields
            .into_iter()
            .map(|(name, value)| (name.as_str().unwrap().to_string(), to_json(value)))
            .collect(),
        other => serde_json::to_value(other).unwrap(),
    }
}

fn without_nulls(value: &Value) -> Value {
    match value {
        Value::Object(fields) => fields
            .iter()
            .filter(|(name, value)| !value.is_null() && *name != "edited_at")
            .map(|(name, value)| (name.clone(), without_nulls(value)))
            .collect(),
        Value::Array(items) => items.iter().map(without_nulls).collect(),
        other => other.clone(),
    }
}

/// Runs one call and returns its request.
async fn request_of<T, F: Future<Output = Result<T, SdkError>>>(call: impl FnOnce(OgmaraClient) -> F) -> Request {
    let (url, seen) = node("testnet", vec![OK]).await;
    call(client(url)).await.unwrap();
    let request = seen.lock().unwrap().remove(0);
    request
}

#[tokio::test]
async fn every_message_has_the_form_of_sdk_js() {
    let user = wallet().address().to_string();
    let u = user.as_str();
    let attachment = Attachment {
        cid: "bafy".into(),
        mime_type: "image/png".into(),
        size_bytes: 3,
        filename: Some("a.png".into()),
        thumbnail_cid: None,
    };
    let comment = NewsComment {
        reply_to: Some([2; 32]),
        attachments: vec![attachment.clone()],
        ..NewsComment::new(ID, format!("hi @{u}"))
    };
    let edit = NewsEdit {
        target_id: ID,
        content: "new".into(),
        title: Some("t".into()),
        tags: None,
        attachments: Some(vec![attachment]),
    };
    let create = ChannelCreate {
        channel_id: 7,
        slug: "my-channel".into(),
        channel_type: CHANNEL_TYPE_READ_PUBLIC,
        display_name: Some("N".into()),
        description: Some("D".into()),
        encrypted: false,
    };
    let update = ChannelUpdate {
        channel_id: 7,
        description: Some("D".into()),
        logo_cid: Some("bafy".into()),
        tags: Some(vec!["a".into()]),
        channel_type: Some(CHANNEL_TYPE_PUBLIC),
        threads_enabled: Some(true),
        ..Default::default()
    };
    let permissions = ModeratorPermissions {
        can_mute: true,
        can_kick: false,
        can_ban: true,
        can_pin: false,
        can_edit_info: true,
        can_delete_msgs: false,
    };
    let device = WalletSigner::from_device_key(&[7; 32], wallet().address()).unwrap();
    let device = device.address();
    let pin_path = format!("/channels/7/pin/{}", hex::encode(ID));
    let user_path = |what: &str| format!("/channels/7/{what}/{u}");

    let mut sent: BTreeMap<&str, (String, Request)> = BTreeMap::new();
    let mut add = |name, line: &str, request| assert!(sent.insert(name, (line.into(), request)).is_none());
    let messages = "POST /messages";
    add("NewsComment", messages, request_of(|c| async move { c.comment_on_news(&comment).await }).await);
    add("NewsEdit", messages, request_of(|c| async move { c.edit_news(&edit).await }).await);
    add("NewsDelete", messages, request_of(|c| async move { c.delete_news(&ID).await }).await);
    add("ChatDelete", messages, request_of(|c| async move { c.delete_message(7, &ID).await }).await);
    add("ChatReaction", messages, request_of(|c| async move { c.react_to_message(7, &ID, "👍", true).await }).await);
    add("ChannelCreate", "POST /channels", request_of(|c| async move { c.create_channel(&create).await }).await);
    add("ChannelUpdate", messages, request_of(|c| async move { c.update_channel(&update).await }).await);
    add("ChannelJoin", messages, request_of(|c| async move { c.join_channel(7).await }).await);
    add("ChannelLeave", messages, request_of(|c| async move { c.leave_channel(7).await }).await);
    add("ChannelDelete", messages, request_of(|c| async move { c.delete_channel(7).await }).await);
    add("ChannelAddModerator", "POST /channels/7/moderators",
        request_of(|c| async move { c.add_moderator(7, u, &permissions).await }).await);
    add("ChannelRemoveModerator", &format!("DELETE {}", user_path("moderators")),
        request_of(|c| async move { c.remove_moderator(7, u).await }).await);
    add("ChannelKick", &format!("POST {}", user_path("kick")),
        request_of(|c| async move { c.kick_user(7, u, Some("why")).await }).await);
    add("ChannelBan", &format!("POST {}", user_path("ban")),
        request_of(|c| async move { c.ban_user(7, u, "why", 60).await }).await);
    add("ChannelUnban", &format!("DELETE {}", user_path("ban")),
        request_of(|c| async move { c.unban_user(7, u).await }).await);
    add("ChannelPinMessage", &format!("POST {pin_path}"), request_of(|c| async move { c.pin_message(7, &ID).await }).await);
    add("ChannelUnpinMessage", &format!("DELETE {pin_path}"),
        request_of(|c| async move { c.unpin_message(7, &ID).await }).await);
    add("Report", messages,
        request_of(|c| async move { c.report_message(&ID, ReportReason::IllegalContent, Some("d")).await }).await);
    add("CounterVote", messages, request_of(|c| async move { c.counter_vote(&ID).await }).await);
    add("DeletionRequest", messages, request_of(|c| async move { c.request_deletion(&ID).await }).await);
    add("DeviceRevocation", messages, request_of(|c| async move { c.revoke_device(device).await }).await);
    add("SettingsSync", messages,
        request_of(|c| async move { c.save_settings(&[1, 2, 3], &[4; 12], 5, 1_700_000_000_000).await }).await);

    let expected: BTreeMap<String, Value> =
        serde_json::from_str(include_str!("fixtures/sdk-js-payloads.json")).unwrap();
    assert_eq!(sent.len(), expected.len());
    for (name, (line, request)) in sent {
        let (method, path) = line.split_once(' ').unwrap();
        assert_eq!(request.line, format!("{method} /api/v1{path} HTTP/1.1"), "{name}");
        let envelope: NodeEnvelope = rmp_serde::from_slice(&request.body).unwrap();
        assert_eq!(envelope.msg_type, name);
        assert_eq!(envelope.author, u);
        let payload = to_json(rmpv::decode::read_value(&mut envelope.payload.as_slice()).unwrap());
        assert_eq!(without_nulls(&payload), without_nulls(&expected[name]), "{name}");
        if name == "NewsEdit" {
            // null would be read as "remove".
            assert!(payload.get("tags").is_none() && payload["edited_at"].is_u64());
        }
    }
}

#[tokio::test]
async fn reports_about_users_and_full_deletion_name_their_target() {
    let user = wallet().address().to_string();
    let request = request_of(|c| async move { c.report_user(&user, ReportReason::Spam, None).await }).await;
    let payload = |request: &Request| {
        let envelope: NodeEnvelope = rmp_serde::from_slice(&request.body).unwrap();
        to_json(rmpv::decode::read_value(&mut envelope.payload.as_slice()).unwrap())
    };
    let report = payload(&request);
    assert_eq!(report["target_type"], "User");
    let id = user_report_id(wallet().address()).unwrap();
    assert_eq!(report["target_id"], format!("hex:{}", hex::encode(id)));

    let request = request_of(|c| async move { c.request_account_deletion().await }).await;
    assert_eq!(payload(&request), json!({ "delete_type": "AllUserContent", "target_id": null }));
}

#[tokio::test]
async fn wrong_input_is_refused_before_anything_is_sent() {
    let c = client("http://127.0.0.1:1".into());
    let u = wallet().address().to_string();
    let device = WalletSigner::from_device_key(&[7; 32], &u).unwrap();
    let results = [
        c.join_channel(0).await,
        c.kick_user(7, "klv1nobody", None).await,
        c.kick_user(7, "../../x", None).await,
        c.ban_user(7, &u, "", 0).await,
        c.kick_user(7, &u, Some(&"x".repeat(257))).await,
        c.remove_moderator(7, device.address()).await,
        c.revoke_device(&u).await,
        c.react_to_message(7, &ID, "", false).await,
        c.react_to_news(&ID, "", false).await,
        c.report_message(&ID, ReportReason::Other, Some(&"x".repeat(257))).await,
        c.save_settings(&[], &[0; 12], 0, 0).await,
        c.update_channel(&ChannelUpdate { channel_id: 7, ..Default::default() }).await,
    ];
    for (i, result) in results.into_iter().enumerate() {
        assert!(matches!(result, Err(SdkError::InvalidInput(_))), "{i}: {result:?}");
    }
    let query = NewsQuery { tags: vec!["not a tag".into()], ..Default::default() };
    assert!(matches!(c.query_news(&query).await, Err(SdkError::InvalidInput(_))));
}

#[tokio::test]
async fn a_device_is_linked_with_both_signatures_and_signs_as_itself() {
    let device = WalletSigner::from_device_key(&[9; 32], wallet().address()).unwrap();
    let (url, seen) = node("testnet", vec![(200, r#"{"ok":true,"propagated":true}"#), OK]).await;
    assert!(client(url.clone()).register_device(&device).await.unwrap());
    let stranger = WalletSigner::from_private_key(&[8; 32]).unwrap();
    let foreign = WalletSigner::from_device_key(&[9; 32], stranger.address()).unwrap();
    assert!(matches!(client(url.clone()).register_device(&foreign).await, Err(SdkError::InvalidInput(_))));
    let as_device = OgmaraClient::new(config(url.clone())).unwrap().with_signer(device.clone());
    assert_eq!(as_device.address(), Some(wallet().address()));
    assert!(matches!(as_device.register_device(&device).await, Err(SdkError::InvalidInput(_))));
    assert!(matches!(client(url).register_device(&wallet()).await, Err(SdkError::InvalidInput(_))));
    as_device.join_channel(7).await.unwrap();

    let seen = seen.lock().unwrap();
    assert_eq!(seen[0].line, "POST /api/v1/devices/register HTTP/1.1");
    let body: Value = serde_json::from_slice(&seen[0].body).unwrap();
    let key = hex::encode(device.public_key().as_bytes());
    assert_eq!(body["device_pubkey_hex"], key.as_str());
    assert_eq!(body["wallet_address"], wallet().address());
    let claim = format!("ogmara-device-claim:testnet:{key}:{}:{}", wallet().address(), body["timestamp"]);
    let mut text = format!("\x17Klever Signed Message:\n{}", claim.len()).into_bytes();
    text.extend(claim.as_bytes());
    use sha3::Digest;
    let hash = sha3::Keccak256::digest(&text);
    for (field, signer) in [("wallet_signature", wallet()), ("device_signature", device.clone())] {
        let signature = hex::decode(body[field].as_str().unwrap()).unwrap();
        let signature = ed25519_dalek::Signature::from_slice(&signature).unwrap();
        signer.public_key().verify_strict(&hash, &signature).unwrap();
    }

    let envelope: NodeEnvelope = rmp_serde::from_slice(&seen[1].body).unwrap();
    assert_eq!(envelope.author, device.address());
    assert!(seen[0].head.contains("x-ogmara-dmsync-auth: "));
    assert!(!seen[1].head.contains("dmsync"), "only the wallet itself can authorize this");
}

#[tokio::test]
async fn reads_the_account_answers() {
    let (url, seen) = node("testnet", vec![
        (200, r#"{"notifications":[{"type":"reply","msg_id":"ab","from":"klv1x","channel_id":"7","timestamp":5}],"total":1}"#),
        (200, r#"{"unread":{"7":3},"mentions":{}}"#),
        (200, r#"{"ok":true}"#),
        (200, r#"{"wallet_address":"klv1x","devices":[{"device_address":"ogd1x","device_pubkey_hex":"ab","registered_at":5}],"total":1}"#),
        (404, "no settings found"),
        (200, r#"{"encrypted_settings":[1,255],"nonce":[4],"key_epoch":5}"#),
        (200, "=== OGMARA ACCOUNT EXPORT ===\n"),
        (200, r#"{"bans":[{"address":"klv1x","reason":"why","duration_secs":0,"banned_at":5,"banned_by":null}]}"#),
        (200, r#"{"target":"ab","reports":[{"reporter":"klv1x","reason":"Spam","details":"","timestamp":5}],"counter_votes":3,"score":2}"#),
        (200, r#"{"address":"klv1x","reputation":{"account_age_days":1,"trust_score":0.7,"total_reports_filed":0,"total_reports_received":0,"counter_votes_received":0}}"#),
        (404, "channel not found"),
        (200, r#"{"scope":"network","topics":[{"hashtag":"klever","count":4}]}"#),
        (200, r#"{"posts":[],"total":0,"page":1,"has_more":false}"#),
        (200, r#"{"messages":[],"has_more":false,"has_more_before":true,"has_more_after":false,"target_found":false}"#),
        (403, "no"),
    ])
    .await;
    let c = client(url);
    assert_eq!(c.get_notifications(10, Some(4), Some("reply")).await.unwrap()[0].channel_id, Some(7));
    assert_eq!(c.get_unread_counts().await.unwrap().unread[&7], 3);
    c.mark_channel_read(7).await.unwrap();
    assert_eq!(c.list_devices().await.unwrap()[0].device_address, "ogd1x");
    assert_eq!(c.get_settings().await.unwrap(), None);
    assert_eq!(c.get_settings().await.unwrap().unwrap().encrypted_settings, [1, 255]);
    assert!(c.export_account().await.unwrap().starts_with("=== OGMARA"));
    assert_eq!(c.get_channel_bans(7).await.unwrap()[0].duration_secs, Some(0));
    assert_eq!(c.get_reports(&ID).await.unwrap().score, 2);
    assert_eq!(c.get_user_reputation("klv1x").await.unwrap().trust_score, 0.7);
    assert!(c.get_channel_by_slug("a b").await.unwrap().is_none());
    assert_eq!(c.get_hot_topics(5).await.unwrap().topics[0].count, 4);
    let query = NewsQuery { tags: vec!["#Klever".into(), "b".into()], before: Some(ID), ..Default::default() };
    assert_eq!(c.query_news(&query).await.unwrap().has_more, Some(false));
    assert_eq!(c.get_messages_around(7, &ID, 5).await.unwrap().target_found, Some(false));
    assert!(matches!(c.export_account().await, Err(SdkError::Api { status: 403, .. })));

    let id = hex::encode(ID);
    let lines: Vec<String> = seen.lock().unwrap().iter().map(|r| r.line.clone()).collect();
    let get = |path: &str| format!("GET /api/v1/{path} HTTP/1.1");
    assert_eq!(lines[0], get("notifications?limit=10&since=4&type=reply"));
    assert_eq!(lines[2], "POST /api/v1/channels/7/read HTTP/1.1");
    assert_eq!(lines[8], get(&format!("moderation/reports?target={id}")));
    assert_eq!(lines[10], get("channels/by-slug/a%20b"));
    assert_eq!(lines[12], get(&format!("news?limit=20&tags=klever,b&before={id}")));
    assert_eq!(lines[13], get(&format!("channels/7/messages?limit=5&around={id}")));
}
