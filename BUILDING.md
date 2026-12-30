# Building the Ogmara Rust SDK

## Prerequisites

- **Rust** 1.88+ (via [rustup](https://rustup.rs/))
- System packages: `build-essential pkg-config libssl-dev`

## Build

```bash
git clone https://github.com/Ogmara/sdk-rust.git
cd sdk-rust
cargo build
```

## Test

```bash
cargo test
```

The tests need no network, only local ports.

## Usage

See [README.md](README.md).

See `src/lib.rs` doc comments for full API reference.
