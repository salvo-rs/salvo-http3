# salvo-http3

[![CI](https://github.com/salvo-rs/salvo-http3/actions/workflows/CI.yml/badge.svg?branch=main)](https://github.com/salvo-rs/salvo-http3/actions/workflows/CI.yml)
[![crates.io](https://img.shields.io/crates/v/salvo-http3.svg)](https://crates.io/crates/salvo-http3)
[![API documentation](https://docs.rs/salvo-http3/badge.svg)](https://docs.rs/salvo-http3)

HTTP/3 and WebTransport server support for [Salvo](https://salvo.rs/).
This crate re-exports [h3](https://github.com/hyperium/h3) and adds a
server-side WebTransport session driver. The optional `quinn` feature
exposes the h3-quinn adapter as `salvo_http3::quinn`.

## Installation

Version 0.8 requires Rust 1.95 or newer and uses edition 2024.

```toml
[dependencies]
salvo-http3 = { version = "0.8", features = ["quinn"] }
```

Omit the feature for a different QUIC backend. Applications using Salvo's
built-in integration should use the version selected by their Salvo release.

## Accepting WebTransport sessions

Enable extended CONNECT, datagrams and WebTransport on the HTTP/3 server.
Validate each upgrade while you still own the request and can route ordinary
HTTP requests separately.

If the request arrives before the peer's SETTINGS, acceptance waits for
them while driving the HTTP/3 control stream. Apply your runtime's handshake
timeout to the acceptance future. Once connected, separate tasks may wait
for unidirectional and bidirectional streams or open streams concurrently.

The following helper uses the Quinn adapter, `bytes` 1 and `http` 1.

```rust
use bytes::Bytes;
use salvo_http3::{
    error::StreamError, quinn, server,
    webtransport::server::{ConnectRequest, WebTransportSession},
};

async fn accept_session(
    request: http::Request<()>,
    stream: server::RequestStream<quinn::BidiStream<Bytes>, Bytes>,
    connection: server::Connection<quinn::Connection, Bytes>,
) -> Result<WebTransportSession<quinn::Connection, Bytes>, StreamError> {
    let upgrade = ConnectRequest::new(request.method(), request.extensions().get())?;
    WebTransportSession::accept(upgrade, stream, connection).await
}
```

## Migrating from 0.7

- Pass the validated upgrade to `WebTransportSession::accept`. Both
  `open_bi()` and `open_uni()` now use the active session ID automatically.
- Receive streams through `session.incoming().accept_bi()` and
  `session.incoming().accept_uni()`. Check incoming stream IDs against
  `session.session_id()` before processing their payloads. Stream types are
  aliases for h3 buffered streams.
- Each connection supports one active session. A second WebTransport CONNECT
  receives HTTP 429. Handle regular requests through `AcceptedBi::Request`.
- An empty bidirectional stream yields a stream-local `H3_REQUEST_INCOMPLETE`
  error. Only connection shutdown returns `Ok(None)` from `accept_bi()`.

## Development

Run `typos`, `cargo +nightly fmt --all -- --check`, `cargo test`,
`cargo test --all-features` and `cargo clippy --all-targets --all-features -- -D warnings`.
To release, update the package version on main and push a matching `vX.Y.Z`
tag. CI verifies the tag, publishes to crates.io using `CRATES_TOKEN` and
creates a GitHub release.

Licensed under [Apache-2.0](https://github.com/salvo-rs/salvo-http3/blob/main/LICENSE).
