# Changelog

All notable changes to the Ogmara Rust SDK will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.23.0] - 2026-12-30

End-to-end encryption: direct messages, private channels, invitations and the key
vault. Works together with the apps and sdk-js.

### Added

- **`DeviceKeys`** and `publish_device_keys`: the encryption keys of your program.
  Others need them to write to it. Also `get_enc_keys` and `revoke_enc_key`.
- **`DirectMessages`**: send, read, edit and answer encrypted direct messages, with
  encrypted files. Keys are made, delivered to all devices of both sides and
  fetched by themselves. Also conversations, unread counts, marking as read,
  deleting and reactions (`get_dm_conversations`, `get_dm_unread`, `mark_dm_read`,
  `delete_dm`, `react_to_dm`).
- **`EncryptedChannels`**: the same for private channels and for public ones with
  encryption, which is the default in the apps. After somebody leaves or is
  removed the channel gets a new key. That takes about two minutes, see
  `ChannelKeyStatus`.
- **`create_private_channel`**, **`invite_user`**, `get_invites`,
  `join_with_invite`, `Invite::link` and `Invite::from_link`. The links are the same
  as in the apps. A private channel is only on nodes that a member uses it on:
  set `node_url`, or see `fetch_private_channel`.
- **`KeyVault`**: the encrypted backup of the message keys that all apps of a wallet
  share. Recovery codes can only be made and used in the apps.
- `ChannelCreate::encrypted`: public channels with encryption.
- `SdkError::RecipientHasNoKeys`, `RecipientNeedsUpdate` and `ChannelKeyNotReady`.

### Changed

- `ChannelCreate` and `SdkError` have grown: add `encrypted: false` or
  `..Default::default()`, and a `_` arm where you match all errors.
- Channel queries for private channels are signed, as nodes only answer members.

### Security

- `MediaDescriptor` no longer shows the file's key in `{:?}` output.

## [0.22.0] - 2026-12-29

Photos and videos lose their private metadata before the upload.

### Security

- **`upload_media` removes place, time, camera model, serial number and editing
  history** from JPEG, PNG, WebP, GIF, JPEG XL, HEIC, AVIF, MP4 and MOV files. Nodes
  store files as they get them, so everybody could read this data. Nothing is
  recompressed; M4A files lose title and cover. Orientation, colours, animation, 360-degree view, HDR, subtitles
  and chapters stay. Files uploaded earlier are not changed.
- **Not cleaned:** WebM, AVI, MP3, PDF, SVG and all other types are sent as they are.

### Added

- `strip_media_metadata` does the same for a file you encrypt yourself. **Call it
  before `encrypt_file` and `encrypt_thumbnail`:** they encrypt what they get.
- `SdkError::MediaMetadata`: the file cannot be cleaned (TIFF, camera raw,
  JPEG 2000, PSD, damaged files) and was not sent.

### Changed

- The stored file can be smaller than yours. Use `size` from the answer for
  `Attachment::size_bytes`.
- New dependency: `regex`, which finds coordinates in subtitles.

## [0.21.0] - 2026-12-29

Everything the node offers except encryption: channels, moderation, comments,
notifications, devices and more. The live connection now repairs itself.

### Added

- **News:** `comment_on_news` and `build_news_comment` with `NewsComment`,
  `edit_news` with `NewsEdit`, `delete_news`, `query_news` with `NewsQuery` (tags
  and pages), `get_hot_topics`, `get_user_posts`.
- **Chat:** `delete_message`, `react_to_message`, `get_messages_around`.
- **Channels:** `get_channel_by_slug`, `create_channel`, `update_channel`,
  `join_channel`, `leave_channel`, `delete_channel`. The smart contract call that
  creates a channel is not included.
- **Moderation:** `add_moderator`, `remove_moderator`, `kick_user`, `ban_user`,
  `unban_user`, `get_channel_bans`, `pin_message`, `unpin_message`.
- **Reports:** `report_message`, `report_user`, `counter_vote`, `get_reports`,
  `get_user_reputation`.
- **Account:** `get_notifications`, `get_unread_counts`, `mark_channel_read`,
  `get_settings`, `save_settings`, `export_account`, `request_deletion`,
  `request_account_deletion`, `get_registration_info`.
- **Devices:** `register_device`, `list_devices`, `revoke_device`, and
  `WalletSigner::from_device_key`: a program can act for a wallet without having
  the wallet's key. `WalletSigner::wallet_address` is the wallet in both cases,
  and `OgmaraClient::address` returns it.
- `OgmaraClient::switch_node` returns a client for another registered node.
- `WalletSigner` can be cloned.
- `Channel` has `encryption_enabled`, `logo_cid`, `banner_cid`, `website_url` and
  `tags`; `MessagesResponse` has `has_more_before`, `has_more_after` and
  `target_found`; `NewsResponse` has `has_more`. Code that builds these as
  literals must add them.

### Changed

- **The live connection reconnects by itself** and reports it with the new events
  `WsEvent::Disconnected` and `WsEvent::Reconnected`. `recv` returned `None` when
  the connection was lost; now it does so only after `close`, if the node
  keeps refusing the login for about three minutes, or if another node answers at
  the address. After
  `Reconnected`, fetch what was missed.
- **Check a loop that moves to another node when `recv` returns `None`:** the SDK
  keeps trying the same node, so `None` no longer comes when it is down. Act on
  `Disconnected` instead, see "WebSocket Subscriptions" in the README.
- `subscribe` and `ws::connect` wait until the node has accepted the login and
  return an error if it refuses. That used to arrive as an event.
- It sends a ping every 30 seconds, which finds dead connections and keeps quiet
  ones open.
- `react_to_news` refuses an invalid emoji before sending.

### Security

- Events waiting for a slow caller are limited to about 64 MB, and notifications
  above 64 KB are ignored. A hostile node could make a program use gigabytes; now
  it reaches about 170 MB.

## [0.20.1] - 2026-12-28

**Upgrade from 0.20.0:** its messages are accepted by the node but shown empty in
all apps. Already sent ones stay empty: delete them in an app (needs a wallet
registered on-chain) and post again. Do not resend envelopes that were built and
stored with 0.20.0; build them anew.

### Fixed

- News posts, chat messages, edits, reactions, reposts, follows, mutes and
  profile updates were sent as a list of values without field names. The node
  reads both forms, the web, desktop and mobile apps only named fields.
- Message IDs inside a payload (`reply_to`, `target_id`, `original_id`) are sent
  as raw bytes, like sdk-js does. The mobile app ignored a reply's target
  otherwise.

### Added

- `encode_payload`, which encodes every payload `OgmaraClient` builds.
- A payload without field names is refused before signing, also one given to
  `send_dm`.

## [0.20.0] - 2026-12-27

News posting, media, and nodes found through the smart contract. **Upgrade in any case:** no earlier version
could send a signed message or read one back, see Fixed.

### Added

- `OgmaraClient::build_news_post`, `send_envelope` and `post_news`. Building
  and sending are separate so a caller can store the `SignedEnvelope`
  (`msg_id`, `timestamp`, `bytes`) first and resend the same bytes after a lost
  answer. The node answers 409 to a copy, so a retry cannot post twice.
- **Nodes come from the smart contract:** `OgmaraClient::connect` takes the
  registered node of `expected_network` that answers first, or checks the one in
  `node_url`, which must be the registered `https` address without a port. It
  gives up after a minute. A node that anchors with a separate wallet cannot be
  verified this way and needs `node_url` and `expected_node_id` by hand. New `discovery` module with `Registry` and `RegisteredNode`.
- `NewsPost::visibility` (`Public` or `Followers`). Code that builds a `NewsPost`
  literal must add it.
- Media on IPFS: `upload_media` for public files, `upload_encrypted_media`,
  `download_media` and `media_url`.
- `send_chat_message` for chat messages with attachments, a reply or mentions.
- `OgmaraClient::subscribe` opens the live connection of a client.
- `news` module: `validate_news_post`, `validate_upload` and the node's limits,
  checked before signing or sending, and `normalize_tag`, the only form in which the node indexes tags.
- `UploadResult::mime_type`. Code that builds an `UploadResult` literal must
  add it.
- `MessageType::wire_name` and `from_wire_name`, and the constants `UNKNOWN`,
  `CHANNEL_DELETE` and `PRIVATE_CHANNEL_KEY_DISTRIBUTION`.
- `Envelope` carries what the node adds for display: `deleted`, `edited`,
  `last_edited_at`, `muted`, `reactions`, `reaction_counts`, `repost_count`,
  `comment_count`, and for live events `channel_id` and `target_msg_id`.
- `WsEvent::ChannelMembersChanged`, `ChannelDeleted`, `SettingsChanged` and
  `BotCommandsChanged`. The enum is now `#[non_exhaustive]`: a `match` needs a
  `_` arm.
- `NodeInfo::peer_id`.
- LICENSE file (MIT, as already declared in `Cargo.toml`).

### Changed

- reqwest's `multipart` feature is enabled.
- Proof of work runs on a blocking thread instead of stalling the async runtime,
  one at a time, for at most 60 seconds including the wait, and stops when its request is dropped.
- `OgmaraClient::new` refuses node URLs that are not plain `http(s)` addresses
  and drops a trailing slash, which used to break every signed call.
- `SdkError::Api` messages are cut to 500 characters without control characters.
- `get_news_post` returns a `NewsPostResponse` (`post`, `comments`) instead of a
  `serde_json::Value`. The preview of the original that the node adds to a repost
  is not included: decode `NewsRepostPayload` and fetch the post by `original_id`.
- `Envelope` serializes to the node's JSON form instead of number, hex and base64.
- **Everything that is signed needs `ClientConfig::expected_network` and
  `expected_node_id`**, also logging in to read bookmarks or the feed.
  `OgmaraClient::connect` fills in the ID; set it by hand for a node that is not
  registered. See Security.
- `ws::connect` takes the `ClientConfig` instead of a URL.
- `SdkError` is now `#[non_exhaustive]` and has `NodeMismatch`.
- The first unreadable WebSocket event of a connection is logged as a warning.
- Cleared the existing clippy warnings; no change in behaviour.

### Fixed

- **Every signed envelope was undecodable for the node** (HTTP 400): it was
  written in the JSON form, with the message type as a number and the binary
  fields as hex and base64 text. Envelopes now use the node's MessagePack form,
  the same values sdk-js sends. Affects all calls that send a signed message.
- **No message could be read:** `list_news`, `get_channel_messages`, `get_feed`,
  `list_bookmarks` and `get_channel_pins` failed as soon as the answer held one
  message, and every live message and DM was dropped without a trace. The SDK
  expected the type as a number and the bytes as base64; the node sends the
  type's name, arrays of bytes, and `null` as the payload of a deleted message. A type
  this SDK does not know no longer makes a list unreadable.
- `get_known_nodes` listed a node twice, each time with too low a score, because
  it compared the on-chain node ID with the gossip PeerId.
- WebSocket: a node URL with a trailing slash led to a 404, and connecting could
  hang forever (now 30 seconds at most, plus up to 30 for `/health`).
- `wss://` connections panicked in programs that enable more than one rustls
  backend.
- `get_known_nodes` no longer calls a merely connected node on-chain. That now
  needs an anchor or a gossip record the node verified on-chain.
- README: the WebSocket example did not compile, and automatic failover was
  advertised but never existed. The `send_dm` docs named the wrong cipher.
- The first request of a new wallet failed with 401 after its proof of work was
  solved, because the retry repeated auth headers whose nonce was already used.
  The retry is now signed anew.
- A long-running client got stuck when the node forgot the wallet (429). It now
  solves the new challenge. A node that came back with another identity is
  reported as `NodeMismatch`.

### Removed

- `DEFAULT_NODE_URL`, a single server that no longer answers. `ClientConfig`
  has no default node any more; use `OgmaraClient::connect`.
- `ws::connect_with_network`: `ws::connect` always checks the network now.
- `OgmaraClient::discover_nodes`, whose result was never used. See `Registry`.

### Security

- A node could name another node's ID in `/health` and use the login it received
  at that node. The ID must now be the expected one, which `connect` computes
  from the node's registered public key.
- Redirects are no longer followed. They passed the auth headers and signed body
  on to whatever host the node named, and a 302 made a lost post look sent.
- A node that changed its network or ID during a session is noticed when it
  answers 401, and nothing more is signed for it.
- `upload_media` refuses an answer whose size differs from the file.
- Lower limits: 4 MiB for answers returned as `serde_json::Value`, 4 MiB for a
  WebSocket message. JSON error texts are cut to 500 characters.
- The response size limit now also holds for answers without a Content-Length.
- Caller-supplied path parts and cursors (addresses, message IDs) are
  percent-encoded.
- `node_id`, `network` and uploaded CIDs from the node are checked for shape.
- `WalletSigner::from_hex` wipes its copy of the key and no longer quotes part of
  a malformed key. Auth headers are marked sensitive.

## [0.19.0] - 2026-12-16

### Changed

- **Testnet post-quantum activation set: `PQ_KEM_ACTIVATION_MS_TESTNET` =
  `Some(1_799_366_400_000)` (2027-01-08T00:00:00Z)**, the same value as sdk-js
  0.75.0 and l2-node 0.157.0 (protocol §8.1.6). `pq_activation_matches` now
  requires a testnet node to report it. Mainnet unchanged (`Some(0)`).

## [0.18.0] - 2026-12-08

Post-quantum hardening, Phase 4 (protocol §2.4, §8.1, §8.1.6, §8.1.7), the
Rust side of sdk-js 0.74.0; for l2-node 0.156.0+ (`pq_kem_v1`). Classic
wraps and v1 bindings are byte-identical. This crate has no key vault, so
vault v2 is not part of it. Source-level breaks, see Changed:
`WalletSigner::public_key()` now returns an ed25519-dalek **3** `VerifyingKey`;
`Health` and `ClientConfig` gained public fields (struct literals without
`..Default::default()` must add them); `SdkError` gained `NetworkMismatch`
(exhaustive matches must handle it).

### Added

- **X-Wing hybrid KEM** (ML-KEM-768 + X25519, draft-connolly-cfrg-xwing-kem-10)
  in `xwing`: `xwing_keygen`, `xwing_encaps` (refuses an ML-KEM key that fails
  the modulus check or a low-order X25519 half), `xwing_decaps` (never fails
  on the ciphertext's content), `is_valid_xwing_public_key`,
  `xwing_random_seed`, size constants. Composed from RustCrypto `ml-kem`
  0.3.4, `x25519-dalek` and `sha3`, the same construction as sdk-js.
- **Wrap v2:** `wrap_key_v2`, `wrap_key_v2_with` (vectors only),
  `unwrap_key_v2`, `WrapV2Binding`, `WrappedKeyV2`, `WRAP_ALG_XWING`. The wrap
  key binds the key scope, scope kind, epoch and target device.
- **Device KEM key and binding v2:** `generate_device_kem_key`,
  `kem_public_key_hex`, `enc_bind_claim_v2`, `build_device_enc_binding_v2`
  (refuses a `kem_pub` that is not a valid X-Wing key), `KEM_ALG_XWING`,
  `KEM_PUB_HEX_LEN`, `DeviceKemKey` (seed wiped on drop).
- **Activation:** `pq_kem_activation_ms`, `pq_required_at`,
  `pq_activation_matches` (mainnet 0, testnet unset, unknown network = active;
  always pass the CONFIGURED network, never one a node reports).
- `Health::features`, `Health::pq_kem_activation_ms`, `Health::supports`,
  `FEATURE_PQ_KEM_V1`, `FEATURE_KEY_VAULT_V2`; `MessageType` constants for
  0x36, 0x37, 0x38, 0x3A and 0x61.
- `ClientConfig::expected_network` and `ws::connect_with_network`: a node
  whose `/health` reports another network is refused before anything is
  signed for it (protocol §8.1.6), with `SdkError::NetworkMismatch { node,
  expected }`. Pass the same configured value as every `network` argument,
  never the network a node reports.
- `random_bytes::<N>()` (OS CSPRNG).
- `tests/pq_vectors.rs` asserts the shared known-answer vectors
  (`tests/fixtures/pq-vectors.json`, byte-identical to l2-node's and
  sdk-js's): X-Wing official and negative cases, wrap v2 (exact bytes, wrap
  key, the negative open cases) and the binding v2 claims and signature. It
  is the independent check of the values sdk-js generated.

### Changed

- **`ed25519-dalek` 2.2 → 3.0 and `x25519-dalek` 2.0 → 3.0** (curve25519-dalek
  5.x). Keys are now made from OS-random bytes instead of `rand_core` 0.6
  generators; outputs are unchanged (the existing cross-impl vectors pass).
  **Breaking:** `WalletSigner::public_key()` returns the 3.x `VerifyingKey`
  type — a consumer on ed25519-dalek 2 must move to 3 to use it.
- `ClientConfig` gained `expected_network` (`Default` sets `None`);
  **breaking** only for code that builds `ClientConfig` without
  `..Default::default()`.
- **`Health`** gained `features` and `pq_kem_activation_ms` (both
  `#[serde(default)]`, so old nodes still parse). **Breaking** only for code
  that constructs `Health` with a struct literal.
- `ml-kem` is built with `zeroize` (the ML-KEM decapsulation key is wiped on
  drop) and `hazmat` (`encapsulate_deterministic`, used by X-Wing).

Left to the app, as in sdk-js: publish v2 bindings only to nodes that list
`pq_kem_v1`, and never bind a second, different `kem_pub` to an `enc_pub` (a
new KEM key needs a new `enc_pub`, protocol §2.4).

### Security

- curve25519-dalek 5.1.0 clears RUSTSEC-2026-0620; its `.cargo/audit.toml`
  entry is removed (the ignore list is empty).
- **`serde_json` floor 1.0.157** (RUSTSEC-2026-0650, stack overflow parsing a
  `Value` from untrusted input via the `RawValue` token; RUSTSEC-2026-0649).
  Runtime dependency; this crate does not enable `raw_value` itself, but a
  consumer's dependency graph may.

## [0.17.1] - 2026-12-03

### Security

- `tokio` minimum raised from 1.50 to **1.54.1** (RUSTSEC-2026-0386, unsound
  `AsyncFd::new` constructors). Runtime dependency; this floor reaches every
  consumer.
- `url` 2.5.9 (RUSTSEC-2026-0592: stack overflow in `Url::origin()` on nested
  `blob:` URLs) is a transitive runtime dependency via `reqwest`. This crate
  does not ship a `Cargo.lock`, so consumers pick it up with
  `cargo update -p url`; our own builds and CI now resolve 2.5.9.
- Yanked `pin-project-lite` 0.2.17 and `yoke-derive` 0.8.3 no longer resolved
  in our builds (0.2.19 / 0.8.4).
- RUSTSEC-2026-0620 (curve25519-dalek 4.1.3, AVX-512 backend) is recorded in
  `.cargo/audit.toml` instead of fixed: that backend only compiles on a
  nightly toolchain on 4.x and all builds are stable; the worst case is a
  valid signature rejected, never a forgery. The real fix
  (ed25519-dalek / x25519-dalek 3.x, curve25519-dalek >= 5.1.0) is a
  major-version migration and lands with the post-quantum work.

## [0.17.0] - 2026-09-22

Requires l2-node 0.131.0 for message buttons.

### Added

- **Message buttons** (protocol §3.3, matches sdk-js 0.61.0). Any wallet can
  attach a row/grid of interactive buttons to a chat message; pressing one
  sends an ordinary signed `ChatMessage` — deliberately not a new message
  type — with `via_button: true` and `reply_to` pointing at the origin
  message, so it inherits attribution, moderation, and rate limits for free.
  - `MessageButton { label, command }`, `ButtonRow { buttons }`, and five
    `MAX_BUTTON_*`/`MAX_BUTTONS_*` caps mirroring
    `l2-node/src/messages/validation.rs`.
  - `validate_buttons(&[ButtonRow]) -> Result<(), String>` — client-side cap
    and charset validation before signing, mirroring `validate_bot_descriptor`.
  - `client.send_message_with_buttons(channel_id, content, buttons)` attaches
    a row; `client.send_message()` now delegates to it with an empty row, so
    there is exactly one `ChatMessage`-building code path, not two.
  - `client.press_button(channel_id, origin_msg_id, origin_author, command)`
    — builds and sends the press. Validates `command`/`origin_author`
    locally before signing. **`command` and a button's `label` are
    independent, attacker-chosen strings** — any wallet may attach buttons,
    so a button reading "Show chart" can carry `command: "/ban alice"`, and
    this method signs it under the calling wallet with no confirmation step.
    Any interactive caller (a TUI, a bot-management console) MUST surface
    `command` to the human before invoking this — see the doc comment.
  - **This SDK previously had NO message-edit capability at all.** Added
    `client.edit_message(channel_id, target_id, content, buttons)` and the
    `ChatEdit` payload type (`MessageType::CHAT_EDIT = 0x02`, already
    reserved but unused) to close that gap, since the button lifecycle
    mechanism (protocol §3.7) — a bot disabling/replacing/clearing buttons —
    needs it: `buttons: None` leaves the row unchanged, `Some(vec![])`
    clears it, `Some(vec![...])` replaces it wholesale.
  - **Field order on `ChatMessage`/`ChatEdit` is a load-bearing wire
    contract in this SDK**, not incidental: `build_envelope` serializes with
    `rmp_serde::to_vec`, the POSITIONAL array form, so both structs place
    `buttons`/`via_button` exactly where `l2-node/src/messages/types.rs`
    declares them — after three otherwise-unused `enc_content`/`enc_nonce`/
    `key_epoch` placeholder fields this SDK doesn't otherwise implement
    (no channel-encryption support). Verified field-for-field against
    l2-node's structs, and pinned by two new tests that would fail on a
    reorder even though the older element-count tests would not.

### Security

- **`rustls` bumped 0.23.37 → 0.23.45** (RUSTSEC-2026-0285, medium severity —
  TLS 1.3 handshake messages incorrectly accepted across encryption level
  boundaries). Transitive via `reqwest`/`tokio-tungstenite`; not a direct
  dependency, so pinned with `cargo update -p rustls --precise 0.23.45`
  rather than a `Cargo.toml` change. Unrelated to message buttons — caught
  by this release's mandatory pre-finish `cargo audit` gate, fixed in the
  same pass rather than deferred. `cargo audit` is clean after the bump
  (one pre-existing, unrelated `chacha20` "yanked" advisory-database
  warning remains, not a vulnerability).
- `press_button` validates `command` (length, control/bidi charset) and
  `origin_author` (bech32 address shape) locally before signing — previously
  unvalidated, unlike its `send_message_with_buttons`/`edit_message`
  siblings.
- `edit_message` validates `content` (non-empty, ≤4096 bytes) locally before
  signing, mirroring the node's `validate_chat_edit`.

## [0.16.0] - 2026-09-11

Requires l2-node 0.127.0 for the bot endpoints.

### Added

- **Bot self-declaration and command parsing** (protocol §3.11, L2 spec §4.1).
  - `BotDescriptor` / `BotCommand` / `ChannelBot` / `ChannelBotsResponse` types,
    the node's caps as `MAX_BOT_*` consts, and `validate_bot_descriptor()`.
  - `client.get_channel_bots(channel_id)` — the data source for a `/`-command
    picker. Check `scan_capped` and `result_capped`: the node bounds both the
    member scan and the response.
  - `client.set_bot_commands(handle, commands)` and
    `client.clear_bot_identity()`. Caps are validated locally before signing, so
    a bad descriptor is a `SdkError::InvalidInput` rather than an opaque node
    rejection.
  - `commands::parse_command(content, mentions, my_address, my_handle)` — the
    bot author's half of the contract.
- **`client.update_profile(...)`** — the SDK had **no profile write path at
  all** before this. Every field is optional and absent means UNCHANGED, never
  "clear", so updating a display name cannot wipe a bot's command list.
- **`client.get_news_post(msg_id)`** — also previously missing, closed in the
  same pass since this is the SDK a bot itself uses.
- `SdkError::InvalidInput` for caller input that fails local validation before
  anything is signed or sent. Distinct from `SdkError::Api`, which means the
  node rejected something.

### Notes for bot authors

- **Call `set_bot_commands()` unconditionally on every start, and do not track
  what you last published.** That local state desyncs from what a node actually
  holds — after a node wipe, on a fresh node, or on a dropped gossip message —
  and leaves your commands invisible because your bot believes it already
  advertised them. The node compares content and suppresses its broadcast when
  nothing changed, so republishing costs nothing.
- **`parse_command` lowercases the command token only, never the arguments.**
  `/c KLV` yields `args: ["KLV"]`. Mobile keyboards autocapitalise the first
  character of an empty composer, so `/C KLV` must resolve to `c` — but
  lowercasing the whole message turns the ticker into `klv` and sends the bot
  looking up a different asset.
- **A handle naming another bot is decisive over `mentions`.** `mentions` is
  plaintext and set by whoever sent the message, so without that precedence one
  crafted message could name bot B by handle while listing every bot's address
  and make all of them reply. This exact bug shipped in `@ogmara/sdk` 0.57.0 and
  is deliberately not reproduced here.
- **A bare `/foo` with no handle and no mentions is addressed to EVERY bot in
  the channel.** Fall through silently on a command you do not implement, or a
  three-bot channel answers every typo three times.
- **Per-invoker rate limiting is your job.** A command is an ordinary chat
  message, indistinguishable from chat on the wire, so a node cannot identify or
  throttle command traffic. Only your bot knows what a command costs it to
  answer.
- **A bot in a private channel can read everything in it.** Private channels are
  force-encrypted with a symmetric epoch key, so no key opens one message and
  not the rest.

### Notes

- Descriptor length caps are **bytes**, matching the node — a CJK character
  costs three. Rust's `String::len()` is already bytes, so this is naturally
  correct here; the equivalent JS SDK had to be corrected from UTF-16 units.
- `build_envelope` uses `rmp_serde::to_vec` (positional array encoding), so
  `ProfileUpdatePayload`'s field order must match the node's struct exactly —
  `display_name, avatar_cid, bio, bot`. Noted in the code, because reordering
  silently maps values onto the wrong fields.
- `ws.rs` has no typed event enum, so the new `bot_commands_changed` event needs
  no change here; consumers match on the JSON `type` field.
- `BotCommand.args_hint` deliberately does NOT use `skip_serializing_if`. Under
  the positional array encoding a skipped field shrinks the emitted array, which
  decodes only while the skipped field happens to be last — making field order
  load-bearing with nothing enforcing it. Always emitting the slot costs one byte
  and removes the invariant. Pinned by a round-trip test here and by a
  cross-repo decode test in l2-node 0.127.1.
- `ChannelBot.verified` documents what it actually measures: on-chain
  registration, not any review or endorsement of the bot or its commands.

## [0.15.0] - 2026-08-25

Pre-mainnet dependency-security pass. `cargo audit` now reports
**0 vulnerabilities and 0 warnings** for this component (was 1 vulnerability,
2 warnings). Lockfile-only — no source, API, or behaviour changes.

### Security

- **Bumped `h2` 0.4.13 → 0.4.19** (RUSTSEC-2026-0258, unbounded empty DATA
  frames). Reached through `reqwest`. Affects code paths that ship in the SDK,
  though as a library our `Cargo.lock` binds only our own builds and tests —
  downstream consumers resolve `h2` themselves and should re-audit their own
  lockfiles.
- **Bumped `rand` 0.8.5 → 0.8.8 and 0.9.2 → 0.9.5** (RUSTSEC-2026-0097,
  unsoundness with a custom logger using `rand::rng()`). Informational
  advisory, cleared for completeness.

## [0.14.0] - 2026-08-18

### Added

- **`build_dm_sync_auth_claim` + `WalletSigner::dm_sync_claim` + automatic
  header/WS-frame attachment** (l2-node final pre-mainnet audit W5).
  l2-node 0.94.0 now requires a wallet-signed authorization claim before it
  will backfill a wallet's missed DMs to a requesting node — closing a gap
  where any freshly-generated node identity could pull any wallet's entire
  DM history. `OgmaraClient`'s REST auth (`sign_auth`, now returning an
  `AuthAttempt` struct instead of a growing tuple) and `ws::connect` both
  transparently sign (and cache, per target node) this claim and attach it
  — no application code needs to change. The cache re-signs after 4 minutes
  (server freshness window is 5) rather than caching indefinitely — an
  early review pass caught that an unbounded cache would silently and
  permanently break backfill for any long-lived signer once its one claim
  aged past the server's window.

## [0.13.0] - 2026-08-17

### Added

- **`ChannelMutePayload`/`ChannelUnmutePayload` + `mute_user()`/
  `unmute_user()`** (l2-node final pre-mainnet audit W30). First
  moderation-action client support of any kind in sdk-rust — `ban_user`/
  `kick_user`/`unban_user` remain unimplemented here (a separate,
  pre-existing gap, not addressed by this fix). `unmute_user` reverses
  `mute_user` — the node's `remove_channel_mute` existed but had zero
  callers before l2-node 0.93.0, so a permanent mute (`duration_secs: 0`)
  was previously irrevocable from any client. `POST`/`DELETE
  /api/v1/channels/:channel_id/mute/:address`, mirroring the `follow`/
  `unfollow` inline-DELETE pattern (no shared `delete_authenticated`
  helper exists yet in this SDK).

## [0.12.0] - 2026-08-17

### Security

- **Cross-network envelope replay (l2-node final pre-mainnet audit C1) —
  coordinated wire-format cutover.** `WalletSigner::compute_msg_id` /
  `sign_envelope` now fold the target Klever `network` ("testnet"/"mainnet")
  into the msg_id and signing preimage, matching l2-node 0.83.0's
  `PROTOCOL_VERSION` 1 → 2 hard cutover and sdk-js 0.42.0's equivalent fix
  (byte-for-byte parity verified by `cross_impl_vector_matches_sdk_js`).
  `OgmaraClient::build_raw_envelope` (and thus every write method) is now
  network-aware: it resolves the target node's network via the existing
  cached `node_binding()` before building an envelope, so no public API
  signature changed there. `build_device_enc_binding`/`build_device_enc_revoke`
  (`encryption.rs`) gain a new **required** `network: &str` parameter — these
  build wallet-authored envelopes outside `OgmaraClient`, so callers must
  supply it explicitly.
- **Breaking:** hard wire-format cutover paired with l2-node 0.83.0 —
  envelopes built by this version are rejected by any l2-node older than
  0.83.0, and vice versa. Ships together with matching bumps in `sdk-js`,
  `web`, `desktop`, and `mobile`.
- **Same finding, second signing scheme (post-fix internal audit).** The
  envelope fix above doesn't cover `DeviceDelegation`/`DeviceEncBinding`/
  `DeviceEncRevoke` — these sign a fixed **claim string**, never a msg_id,
  so folding `network` into `compute_msg_id` gave them no real protection
  (msg_id is a public hash, not a MAC). Fixed by folding `network` into
  `enc_bind_claim`/`enc_revoke_claim` (`encryption.rs`), now required
  parameters — `cross_impl_vector_matches_sdk_js` re-verified byte-for-byte
  parity against sdk-js's equivalent fix.

### Fixed

- `cargo audit`: bumped `quinn-proto` 0.11.14 → 0.11.16 past a high-severity
  remote memory-exhaustion advisory (RUSTSEC-2026-0185). It's an unused
  optional dependency of `reqwest`'s `http3` feature (not enabled by this
  crate, confirmed absent from `cargo tree`) — build-tooling/lockfile residue
  only, never compiled into the shipped binary — but bumped anyway for
  lockfile hygiene.

## [0.11.0] - 2026-06-15

### Added

- **Encrypted media crypto (P5 / D6 — protocol §8, spec 04 §9).** New `media`
  module: `encrypt_file` / `encrypt_thumbnail` / `decrypt_media` seal file bytes
  with a fresh per-file XChaCha20-Poly1305 key (`aad = "ogmara-media-v1"`) before
  IPFS upload, plus `MediaDescriptor` (the per-file key + real mime/filename that
  rides inside the message's already-encrypted content). Mirrors sdk-js `media.ts`;
  a fixed KAT asserts byte-for-byte parity (`dabfaaef…` for key 1..=32 / nonce
  1..=24 / "ogmara"). The higher-level send/render orchestration stays in the JS
  SDK + clients (no Rust media consumer yet — same scope as the deferred DM mirror).

## [0.10.0] - 2026-06-11

E2E encryption P1 — shared crypto core (matches sdk-js `crypto.ts` byte-for-byte).

### Added

- **`crypto` module** — the symmetric content-encryption + key-wrapping core for
  E2E (protocol §8). Audited primitives wrapped behind Ogmara-native names:
  - `aead_encrypt` / `aead_decrypt` — XChaCha20-Poly1305 (24-byte nonce); `aad`
    binds ciphertext to its envelope.
  - `hkdf_sha256` — HKDF-SHA256 (RFC 5869).
  - `x25519_dh` / `x25519_public` — X25519 DH with all-zero (low-order) rejection.
  - `wrap_key` / `wrap_key_with` / `unwrap_key` + `WrappedKey` — ECIES key wrap to
    a recipient device enc pubkey: `wk = HKDF(X25519(eph, R_pub), salt=context,
    info="ogmara-keywrap-v1")`, `wrapped = AEAD(wk, nonce, K, aad=eph_pub)`.
  - Constants `KEY_LEN` (32), `AEAD_NONCE_LEN` (24), `AEAD_TAG_LEN` (16).
- **Cross-impl test vectors** asserted identically in sdk-js: RFC 5869 HKDF case 1,
  draft-irtf-cfrg-xchacha-03 §A.3.1 AEAD KAT, and an Ogmara deterministic wrap KAT.
- `SdkError::Crypto` variant for opaque crypto failures (no oracle leakage).

### Dependencies

- Added `chacha20poly1305 0.10` and `hkdf 0.12`. `hkdf` is pinned to the `0.12`
  line (not `0.13`) to stay in the `digest 0.10` / `sha2 0.10` ecosystem that
  `ed25519-dalek 2.2` requires — `hkdf 0.13` pulls `hmac 0.13`/`digest 0.11` and
  would fracture the digest trait ecosystem.

## [0.9.1] - 2026-06-08

### Removed

- Cleanup (audit 2026-06-07 Batch 5 / N3): dropped the unused `url` dependency
  and dead imports (`HeaderMap`/`HeaderValue`, `warn`).

## [0.9.0] - 2026-06-08

Transport hardening + PoW (audit 2026-06-07 fix-plan B4.3).

### Added

- **Proof-of-Work flow (W4).** On HTTP 429 `pow_required`, the client solves the
  challenge (SHA-256 leading-zero-bits, matching the node + sdk-js byte-for-byte)
  with a client-side difficulty clamp, verifies, and retries once. New `pow`
  module (`PowChallenge`/`PowSolution`).

### Security

- **Inbound WS frame/message size caps (W2)** via `connect_async_with_config`
  (16 MiB message / 4 MiB frame) — a hostile node can't OOM the client.
- **HTTP response body cap (W3)** — bounded read (32 MiB) before deserialize.

### Changed

- **BREAKING:** `WsSubscription` now `impl Drop` (aborts the background task on
  drop — fixes the W5 idle task/socket leak), so its `events` field is private;
  use `recv()` / `events_mut()`. Added `sha2` dep.

## [0.8.0] - 2026-06-08

### Security

- **Auth host-binding (audit C1, fix-plan B1.3).** `WalletSigner::sign_request`
  now binds each auth signature to the target node's `network` + `node_id` plus
  a fresh single-use `nonce` (CSPRNG), signing
  `ogmara-auth:{network}:{node_id}:{nonce}:{timestamp}:{method}:{path}` and
  sending a new `x-ogmara-nonce` header. A captured header can no longer be
  replayed against another node/network or reused on the same node. The client
  lazily fetches and caches the node identity from `GET /api/v1/health` (now
  returns `node_id`/`network`); the WS connect path fetches it too and includes
  the nonce in its auth frame. Requires l2-node ≥0.61.0.
- **rustls-webpki 0.103.10 → 0.103.13 (RUSTSEC-2026-0098/0099/0104,
  cross-cutting B1.5)** — fixes weakened cert-chain validation + a reachable CRL
  panic on `wss://`/`https://` connections.

### Changed

- **BREAKING:** `WalletSigner::sign_request(method, path) -> (auth, address,
  timestamp)` → `sign_request(network, node_id, method, path) -> (auth, address,
  timestamp, nonce)`. New public items: `auth::NodeBinding`,
  `auth::random_nonce_hex`, `SdkError::Protocol`. `Health` gains optional
  `node_id` / `network` fields. Most consumers use `OgmaraClient` and need no
  changes.

## [0.7.0] - 2026-06-07

### Added

- **Device encryption keys (E2E P0, protocol §2.4)** — new `encryption` module,
  byte-for-byte parity with `sdk-js` v0.24.0 (shared cross-impl test vector):
  - `generate_device_enc_keypair()` / `enc_public_key_hex()` — per-device X25519
    keypair (distinct from the Ed25519 signing key); private key stays on-device.
  - `build_device_enc_binding()` / `build_device_enc_revoke()` — wallet-authored
    `DeviceEncBinding` (0x36) / `DeviceEncRevoke` (0x37) envelopes (author = wallet,
    `msg_id` keyed to the wallet pubkey, signature = wallet Klever-message signature
    over the canonical claim). `enc_bind_claim()` / `enc_revoke_claim()` expose the
    exact claim; `klever_message_hash()` the signing preimage.
  - `normalize_wallet_sig()` — canonicalizes a wallet `signMessage` return (hex /
    base64-of-hex / raw bytes) into the 64 raw Ed25519 signature bytes.
- New dependency `x25519-dalek` (with `static_secrets`).

## [0.6.0] - 2026-06-01

Presence-gossip consumer surface — spec 13 §10 + spec 5 §1.1.
Parity with `sdk-js` v0.19.0. Lands alongside l2-node v0.48.0 which
started serving the `/api/v1/network/presence*` and
`/api/v1/network/identity` endpoints.

### Added

- **`OgmaraClient::get_known_nodes(probe_cache)` — high-level
  merged view** of all network nodes. Joins `/network/nodes` (SC
  view) with `/network/presence` (off-chain gossip cache) by
  libp2p PeerId, returns `Vec<KnownNode>` sorted by `trust_score`
  desc. Each row exposes `attestation` (`OnChain` / `Gossip` /
  `Both` per spec 13 §10.8), `anchoring`, `anchor_age_seconds`,
  optional `reachable_probe_at_ms`, and `trust_score: u8`
  in `0..=100`.
- **`OgmaraClient::get_network_identity(url)`** — wraps
  `GET /api/v1/network/identity`. Optionally targets a non-home
  URL so the Reachable probe (spec 13 §10.9) can verify gossip
  claims.
- **`OgmaraClient::get_presence_records()`** — wraps
  `GET /api/v1/network/presence`.
- **`OgmaraClient::get_presence_record(peer_id)`** — single-record
  lookup, returns `Ok(None)` on 404.
- **New types:** `NetworkIdentity`, `PresenceRecord`,
  `PresenceResponse`, `KnownNode`, `Attestation`. The
  `Attestation` enum serializes kebab-case (`on-chain`, `gossip`,
  `both`) to match the cross-SDK + website JSON shape.
- **`compute_trust_score(&KnownNode) -> u8`** — pure re-scoring
  helper. Locked formula: +50 on-chain base, +30 anchoring (7d),
  +10 cross-source consistency for `Both`, +10 reachable probe
  within 24h. Caps at 100.
- Unit tests (`types::presence_tests`) lock the score-table
  contributions and the 100-cap saturation so future regressions
  on the trust formula are caught at build.

### References

- Spec 13 §10: <https://github.com/Ogmara/ogmara/blob/main/docs/specs/13-node-discovery.md#10-presence-gossip-layer>
- Spec 5 §1.1: <https://github.com/Ogmara/ogmara/blob/main/docs/specs/05-clients.md#11-node-failover--auto-discovery>
- Planning: `docs/planning/presence-gossip-plan.md` (Ogmara hub)

## [0.5.0] - 2026-05-06

### Added
- **`Client::search_users(q, limit)` method** — wraps
  `GET /api/v1/users/search` for `@`-mention autocomplete.
  Case-insensitive prefix search on `display_name`; when `q` starts
  with `klv1...` the L2 node also matches addresses. Returns
  `UserSearchResponse { users: Vec<UserSearchHit> }` with `address`,
  `display_name`, `avatar_cid`, and `verified`. No auth required.
  Pairs with `l2-node` v0.32.0+; older nodes return 404.
- **`UserSearchHit` and `UserSearchResponse` types** added to
  `types.rs` and re-exported via the crate root.

### Notes
- Server clamps `limit` to 1..=50 (default 20) and rejects empty `q`
  with 400. Callers should validate locally before calling.

## [0.4.0] - 2026-05-05

### Added
- **Read-only / broadcast channel awareness (paired with `l2-node` v0.31.0).**
  - New `Channel::threads_enabled: Option<bool>` field reflects the runtime
    threaded-mode flag. Older nodes (pre-0.31.0) won't surface the field;
    `None` is treated identically to `Some(false)`.
  - New `Channel::can_post(&self, address, is_moderator) -> bool` method —
    returns whether a wallet may post `ChatMessage` / `ChatEdit` /
    `ChatDelete` under the channel's runtime posting policy. Returns `true`
    for non-ReadPublic channels and for the creator/moderators of
    ReadPublic channels.
  - New constants exported from the crate root:
    `CHANNEL_TYPE_PUBLIC` (0), `CHANNEL_TYPE_READ_PUBLIC` (1),
    `CHANNEL_TYPE_PRIVATE` (2).

### Notes
- The `Channel.channel_type` doc comment now clarifies it reflects the
  runtime (L2-mutable) value, not the on-chain immutable type.
- This release does NOT add a `ChannelUpdate` envelope builder. Clients
  needing to flip channel type or threads_enabled use the JS SDK or call
  the L2 node API directly. A Rust envelope builder is a future addition.

## [0.3.2] - 2026-04-05

### Added
- `after` parameter on `get_channel_messages` — enables incremental fetching
  of only new messages since a known msg_id cursor

## [0.3.1] - 2026-04-04

### Added
- Auto-extract `@klv1...` mentions from message content in `send_message` —
  the mentions field was hardcoded empty, preventing the L2 node's notification
  engine from detecting mentions in CLI-sent messages

## [0.3.0] - 2026-03-30

### Added

- `AnchorStatus` struct — anchor verification level for network nodes
  (`verified`, `level`, `last_anchor_age_seconds`, `anchoring_since`)
- `SelfAnchorStatus` struct — self-reported anchor status from `/network/stats`
- `NodesResponse` typed response for `GET /api/v1/network/nodes`
- `anchor_status` field on `NodeInfo` (backwards-compatible `Option` with
  `#[serde(default)]`)
- `anchor_status` field on `NetworkStats` (backwards-compatible `Option` with
  `#[serde(default)]`)

### Changed

- `list_nodes()` now returns typed `NodesResponse` instead of raw JSON

## [0.2.0] - 2026-03-30

### Changed
- Default node URL changed to `https://node.ogmara.org`
- URL path encoding via `encode_path()` for defense-in-depth

### Added
- MessageType constants (all 35+ protocol message types)
- News engagement: react_to_news(), repost_news(), list_bookmarks(), save_bookmark(), remove_bookmark()
- News queries: get_news_reactions(), get_news_reposts()
- Channel admin: get_channel_members(), get_channel_pins()
- Response types: NewsReactionsResponse, RepostsResponse, BookmarksResponse, ChannelMembersResponse, ChannelPinsResponse
- Payload types: ReactionPayload, NewsRepostPayload, ModeratorPermissions, ChannelMember

## [0.1.0] - 2026-03-29

### Added
- OgmaraClient HTTP client for all L2 node REST endpoints
  - Public: health, stats, channels, messages, users, news, nodes
  - Authenticated: send message, update profile, send DM
  - Social: follow, unfollow, get feed, get followers, get following
- WalletSigner for Klever wallet signing (Ed25519 + Keccak-256)
  - Klever message format signing for auth headers
  - Ogmara protocol format signing for envelope construction
  - Message ID computation (Keccak-256)
  - Key creation from private key bytes or hex string
- WebSocket subscription client with async event/command channels
  - Authenticated mode (Klever sig in first frame)
  - Channel subscribe/unsubscribe, DM subscription
- Full type definitions: Envelope, Channel, User, ChatMessage, NewsPost,
  Attachment, DmConversation, WsEvent, Health, NetworkStats, etc.
- Custom serde helpers for hex [u8;32] and base64 Vec<u8>
- Node discovery for failover (discover_nodes)
- Error types: Http, Json, WebSocket, Api, InvalidKey, AuthRequired, MsgPack
