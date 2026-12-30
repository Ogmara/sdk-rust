# Ogmara Rust SDK

Client library for the [Ogmara](https://ogmara.org) decentralized chat and news platform on [Klever](https://klever.org) blockchain.

## Features

- News, comments, chat, reactions, channels, moderation, notifications, devices
- WebSocket client for real-time events that reconnects by itself
- Klever wallet signing (Ed25519 + Keccak-256, Klever message format)
- Envelope construction with automatic msg_id computation and signing
- Finds nodes through the smart contract and verifies their ID; no fixed server
- Media on IPFS: upload, encrypted upload, download
- End-to-end encryption with post-quantum key exchange: direct messages, private
  and other encrypted channels, invitations, key backup
- Full type definitions for messages, channels, users, news, DMs

## Installation

```toml
[dependencies]
ogmara-sdk = "0.23"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

## Quick Start

```rust
use ogmara_sdk::{OgmaraClient, ClientConfig, WalletSigner};

#[tokio::main]
async fn main() -> Result<(), ogmara_sdk::SdkError> {
    // Finds a registered node in the smart contract and checks its ID.
    let client = OgmaraClient::connect(ClientConfig {
        expected_network: Some("testnet".into()), // or "mainnet"
        ..Default::default()
    }).await?;

    let health = client.health().await?;
    println!("Connected to node v{}", health.version);

    // List channels
    let channels = client.list_channels(1, 20).await?;
    for ch in &channels.channels {
        println!("#{} -- {}", ch.channel_id, ch.slug);
    }

    // Authenticated client (requires private key)
    let signer = WalletSigner::from_hex("your_hex_private_key")?;
    let client = client.with_signer(signer);

    // Send a message
    client.send_message(1, "Hello Ogmara!").await?;

    Ok(())
}
```

## Choosing a Node

`OgmaraClient::connect` takes the registered node that answers first. Set
`node_url` to use a certain one. The client stays with its node; if it goes
down, `client.switch_node()` returns a client for another one.

A login is valid only at the node whose ID it contains, so that ID must not come
from the node itself: it could name another one and log in there as you.
`connect` takes the ID from the contract, and nothing is signed without one.

Some nodes need the ID by hand: ones that are not registered, such as your own
test node, ones on another port or without `https`, and ones that anchor with a
separate wallet. Get it from the operator, not from the node's `/health`:

```rust
let client = OgmaraClient::new(ClientConfig {
    node_url: "http://localhost:41721".into(),
    expected_network: Some("testnet".into()),
    expected_node_id: Some("your node's ID".into()),
    ..Default::default()
})?;
```

## Posting News

```rust
use ogmara_sdk::{Attachment, NewsPost, OgmaraClient, SdkError};

async fn post(client: &OgmaraClient, logo: Vec<u8>) -> Result<(), SdkError> {
    let image = client.upload_media(logo, "logo.png", "image/png").await?;

    let envelope = client.build_news_post(&NewsPost {
        title: "Hello".into(),
        content: "First **post**".into(),
        content_rating: Default::default(),
        tags: vec!["klever".into()], // see normalize_tag()
        attachments: vec![Attachment {
            cid: image.cid,
            mime_type: "image/png".into(),
            size_bytes: image.size,
            filename: Some("logo.png".into()),
            thumbnail_cid: None,
        }],
        visibility: Default::default(), // public
    }).await?;

    // Store envelope.msg_id_hex() and envelope.bytes before sending. If the
    // answer is lost, send the same bytes again: 409 means it is posted.
    match client.send_envelope(&envelope.bytes).await {
        Ok(_) | Err(SdkError::Api { status: 409, .. }) => Ok(()),
        Err(e) => Err(e),
    }
}
```

`upload_media` removes place, time and camera data from photos and videos first,
so use the size it returns. A file it cannot clean (TIFF, camera raw, damaged photos
and videos) is not sent: `SdkError::MediaMetadata`. M4A audio loses its title and cover. WebM, AVI, MP3, PDF and SVG are sent as they
are. For encrypted files, call `strip_media_metadata` before `encrypt_file`.

`post_news` signs and sends in one step, but calling it again after an error
can post twice.

## Device Keys

A bot does not need the wallet's key. Link a device key once, then run the bot
with that key alone:

```rust
// 32 random bytes that you keep, and the wallet's address (klv1...).
let device = WalletSigner::from_device_key(&key, &wallet_address)?;
// Once, with the wallet's key. `false`: only this node knows it, call it again.
let everywhere = wallet_client.register_device(&device).await?;
// From now on:
let client = client.with_signer(device);
```

A device can do nearly everything in Ogmara that its wallet can, also delete its
account data, but cannot link other devices or sign Klever transactions. `revoke_device` ends this. Messages
appear under the wallet's address, which `client.address()` returns.

## Encrypted Messages

Others encrypt for each device of a wallet, so your program needs encryption keys
of its own, separate from its signing key:

```rust
let keys = match load() { // your storage
    Some(bytes) => DeviceKeys::from_bytes(&bytes)?,
    None => {
        let keys = DeviceKeys::generate(&signer);
        save(&keys.to_bytes()); // SECRET. Store them before publishing.
        keys
    }
};
// At every start.
match client.publish_device_keys(&keys).await? {
    DeviceKeysStatus::Published | DeviceKeysStatus::AlreadyPublished => {}
    // Only if `signer` is a device key: the wallet itself has to sign, once. Then call
    // `publish_signed_device_keys`. Until then nobody can write to this device.
    DeviceKeysStatus::NeedsWalletSignature(request) => println!("sign: {}", request.text()),
}
```

**Direct messages**

```rust
let dms = DirectMessages::new(&client, keys.clone())?; // make one and keep it
dms.send(&client, "klv1...", &"Hello!".into()).await?;
for message in dms.messages(&client, "klv1...", None, 50).await? {
    if let MessageBody::Content { content, .. } = &message.body {
        println!("{}: {}", message.envelope.author, content.text);
    }
}
```

**Private and other encrypted channels**

```rust
let channels = EncryptedChannels::new(&client, keys)?; // make one and keep it
let channel = client.create_private_channel("our-team", Some("Our team"), None).await?;
let invite = client.invite_user(channel, "klv1...", None).await?;
println!("{}", invite.link()); // they also get a notification

// A new key takes about two minutes until everybody can use it.
channels.wait_until_ready(&client, channel, Duration::from_secs(180)).await?;
channels.send(&client, channel, &"Hello!".into()).await?;
```

The invited wallet calls `get_invites` or `Invite::from_link`, and then
`join_with_invite`. When somebody joins (`WsEvent::ChannelMembersChanged`), call
`share_key`: a new member can only read once a member who has the key passes it on.

A private channel is only on nodes that a member uses it on. **Set `node_url` and
stay with that node**; others answer 404.

**Keeping the keys.** Without them old messages may stay unreadable. Store
`export()` of both objects (secret) and use `restore` at the next start. For
other devices of the wallet there is the key vault, an encrypted backup on the nodes
that the apps use too: `KeyVault::unlock(&wallet_signer)?.restore(…)` and `.back_up(…)`.
**Ask the user before `create`:** it can replace a vault that this node does not know yet.

What it does not hide: the node sees who writes to whom, when and how much. In a
public encrypted channel anyone can join and gets the key.

## WebSocket Subscriptions

```rust
use ogmara_sdk::WsEvent;
use std::time::Duration;

// `client` as above, with a signer.
async fn follow(mut client: ogmara_sdk::OgmaraClient) -> Result<(), ogmara_sdk::SdkError> {
    let channels = vec!["1".to_string(), "2".to_string()]; // channel IDs
    let mut sub = client.subscribe(channels.clone()).await?;
    let mut lost = false;
    loop {
        let limit = Duration::from_secs(if lost { 60 } else { 86_400 });
        match tokio::time::timeout(limit, sub.recv()).await {
            Ok(Some(WsEvent::Message { envelope })) => println!("{envelope:?}"),
            Ok(Some(WsEvent::Disconnected { .. })) => lost = true,
            // Events in between are lost: fetch what you need here.
            Ok(Some(WsEvent::Reconnected)) => lost = false,
            Ok(Some(_)) => {}
            Err(_) if !lost => {} // a quiet day
            // The SDK keeps trying the same node. After a minute without it, or if
            // the subscription is over, take another node.
            ended => {
                let other = async {
                    let client = client.switch_node().await?;
                    let sub = client.subscribe(channels.clone()).await?;
                    Ok::<_, ogmara_sdk::SdkError>((client, sub))
                };
                match other.await {
                    // Also fetch what was missed here. With a device key, check
                    // `list_devices` before sending, see `switch_node`.
                    Ok(new) => ((client, sub), lost) = (new, false),
                    // Perhaps the internet is down: `sub` still keeps trying.
                    Err(e) => {
                        eprintln!("no other node: {e}");
                        if ended.is_ok() {
                            tokio::time::sleep(Duration::from_secs(30)).await;
                        }
                    }
                }
            }
        }
    }
}
```

## Not Included

Klever transactions, such as registering a wallet or creating a public channel in
the smart contract, and checking the node's state proofs. The recovery code of the key
vault can only be made and used in the apps.

## Modules

| Module | What |
|--------|------|
| `client` | HTTP client for one node |
| `posts` | Comments, edits, deletions, reactions, news queries |
| `channels` | Channels and moderation |
| `account` | Notifications, unread counts, devices, settings, export, reports |
| `device_keys` | Encryption keys of a device, publishing them |
| `dm` | Encrypted direct messages |
| `EncryptedChannels` | Messages and keys of private and other encrypted channels |
| `Invite` | Invitations to private channels |
| `KeyVault` | The wallet's backup of its message keys |
| `discovery` | Registered nodes from the smart contract, node IDs |
| `media` | Encrypting and decrypting files |
| `media_metadata` | Removing private metadata from photos and videos |
| `auth` | Klever wallet signing and envelope construction |
| `ws` | WebSocket real-time subscription client |
| `news` | News and upload limits, local validation, tag normalization, `SignedEnvelope` |
| `types` | All shared types (Envelope, Channel, User, etc.) |
| `error` | SDK error types |

## License

MIT
