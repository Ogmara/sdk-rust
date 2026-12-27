# Ogmara Rust SDK

Client library for the [Ogmara](https://ogmara.org) decentralized chat and news platform on [Klever](https://klever.org) blockchain.

## Features

- REST API client for the common L2 node endpoints (see "Not Included")
- WebSocket client for real-time subscriptions (channels, DMs, notifications)
- Klever wallet signing (Ed25519 + Keccak-256, Klever message format)
- Envelope construction with automatic msg_id computation and signing
- Finds nodes through the smart contract and verifies their ID; no fixed server
- Media on IPFS: upload, encrypted upload, download
- Full type definitions for messages, channels, users, news, DMs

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
down, connect again.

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

`post_news` signs and sends in one step, but calling it again after an error
can post twice.

## WebSocket Subscriptions

```rust
// `client` as above, with a signer.
async fn subscribe(client: &ogmara_sdk::OgmaraClient) -> Result<(), ogmara_sdk::SdkError> {
    let mut sub = client.subscribe(vec!["1".into(), "2".into()]).await?; // channel IDs

    while let Some(event) = sub.recv().await {
        println!("{:?}", event);
    }
    Ok(())
}
```

## Not Included

Direct messages can be sent but not built or read, and private channels cannot be
used, because their encryption is missing. Also missing: automatic reconnect,
creating and moderating channels, comments, deleting messages, notifications.

## Modules

| Module | What |
|--------|------|
| `client` | HTTP client with all REST endpoints |
| `discovery` | Registered nodes from the smart contract, node IDs |
| `media` | Encrypting and decrypting files |
| `auth` | Klever wallet signing and envelope construction |
| `ws` | WebSocket real-time subscription client |
| `news` | News and upload limits, local validation, tag normalization, `SignedEnvelope` |
| `types` | All shared types (Envelope, Channel, User, etc.) |
| `error` | SDK error types |

## License

MIT
