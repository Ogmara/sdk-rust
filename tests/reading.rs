//! Reading what the node answers. The JSON is shaped like the output of l2-node
//! 0.162.1 (`envelope_to_json` in `src/api/routes.rs`, and the live events of
//! `src/notifications/engine.rs`): type by name, ID as hex, bytes as arrays.

use ogmara_sdk::{ChatMessage, MessageType, MessagesResponse, NewsPost, NewsResponse, WsEvent};
use serde_json::{json, Value};

fn envelope(msg_type: &str, payload: Value) -> Value {
    json!({
        "version": 2,
        "msg_type": msg_type,
        "msg_id": "ab".repeat(32),
        "author": "klv1x",
        "timestamp": 1_798_000_000_000u64,
        "lamport_ts": 7,
        "payload": payload,
        "signature": vec![5; 64],
        "relay_path": [],
    })
}

/// `value` with the fields of `extra` added, as the node does for display.
fn with(mut value: Value, extra: Value) -> Value {
    value.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
    value
}

fn post() -> NewsPost {
    NewsPost {
        title: "Hello".into(),
        content: "Body".into(),
        content_rating: Default::default(),
        tags: vec!["klever".into()],
        attachments: Vec::new(),
        visibility: Default::default(),
    }
}

#[test]
fn a_news_list_is_readable_down_to_the_post() {
    // JavaScript clients send the payload as a map, this SDK as an array.
    for payload in [rmp_serde::to_vec_named(&post()).unwrap(), rmp_serde::to_vec(&post()).unwrap()] {
        let answer = json!({
            "posts": [with(envelope("NewsPost", json!(payload)), json!({
                "reaction_counts": {"👍": 2}, "repost_count": 1, "comment_count": 0,
                "edited": true, "last_edited_at": 9,
            }))],
            "total": 1, "page": 1, "has_more": false,
        });
        let news: NewsResponse = serde_json::from_value(answer).unwrap();
        let got = &news.posts[0];
        assert_eq!(got.msg_type, MessageType::NEWS_POST);
        assert_eq!((got.msg_id, got.signature.len()), ([0xab; 32], 64));
        assert_eq!((got.reaction_counts["👍"], got.repost_count), (2, Some(1)));
        assert_eq!((got.edited, got.last_edited_at, got.deleted), (true, Some(9), false));
        assert_eq!(rmp_serde::from_slice::<NewsPost>(&got.payload).unwrap().title, "Hello");
    }
}

#[test]
fn deleted_and_unknown_messages_do_not_break_the_list() {
    let answer = json!({
        "messages": [
            with(envelope("ChatMessage", Value::Null), json!({"deleted": true, "deleted_at": 1})),
            envelope("InventedLater", json!([1])),
            with(envelope("ChatMessage", json!([1])), json!({"reactions": {"🔥": 3}, "muted": true})),
        ],
        "has_more": false, "has_more_before": false, "has_more_after": false,
    });
    let list: MessagesResponse = serde_json::from_value(answer).unwrap();
    let [deleted, unknown, last] = &list.messages[..] else { panic!() };
    assert!(deleted.deleted && deleted.payload.is_empty());
    assert_eq!(unknown.msg_type, MessageType::UNKNOWN);
    assert!(last.muted);
    assert_eq!(last.reactions["🔥"], 3);
}

#[test]
fn every_live_event_of_the_node_is_readable() {
    let event = |value: Value| serde_json::from_str::<WsEvent>(&value.to_string()).unwrap();

    let chat = ChatMessage {
        channel_id: 4, content: "hi".into(), content_rating: Default::default(), reply_to: Some([1; 32]),
        mentions: vec![], attachments: vec![], enc_content: None, enc_nonce: None, key_epoch: None,
        buttons: vec![], via_button: false,
    };
    let payload = json!(rmp_serde::to_vec_named(&chat).unwrap());
    let live = with(envelope("ChatMessage", payload), json!({"channel_id": 4}));
    let WsEvent::Message { envelope: got } = event(json!({"type": "message", "envelope": live})) else { panic!() };
    assert_eq!(got.channel_id, Some(4));
    assert_eq!(rmp_serde::from_slice::<ChatMessage>(&got.payload).unwrap().reply_to, Some([1; 32]));

    let reaction = with(
        envelope("ChatReaction", json!([1])),
        json!({"channel_id": 4, "target_msg_id": "cd", "emoji": "👍", "remove": false}),
    );
    let WsEvent::Message { envelope: got } = event(json!({"type": "message", "envelope": reaction})) else { panic!() };
    assert_eq!(got.target_msg_id.as_deref(), Some("cd"));

    let dm = json!({"type": "dm", "envelope": envelope("DirectMessage", json!([1]))});
    assert!(matches!(event(dm), WsEvent::Dm { .. }));
    let changed = json!({
        "type": "channel_members_changed", "channel_id": 4, "action": "join", "member": "klv1y", "key_epoch_floor": 1,
    });
    assert!(matches!(event(changed), WsEvent::ChannelMembersChanged { channel_id: 4, .. }));
    assert!(matches!(event(json!({"type": "channel_deleted", "channel_id": 4})), WsEvent::ChannelDeleted { channel_id: 4 }));
    assert!(matches!(event(json!({"type": "settings_changed"})), WsEvent::SettingsChanged));
    assert!(matches!(event(json!({"type": "bot_commands_changed", "address": "klv1y"})), WsEvent::BotCommandsChanged { .. }));
}

#[test]
fn type_names_and_numbers_match_both_ways() {
    let known: Vec<u8> = (0..=u8::MAX).filter(|t| MessageType::wire_name(*t).is_some()).collect();
    assert_eq!(known.len(), 44);
    for t in known {
        assert_eq!(MessageType::from_wire_name(MessageType::wire_name(t).unwrap()), Some(t));
    }
    assert_eq!(MessageType::from_wire_name("Unknown"), None);
}
