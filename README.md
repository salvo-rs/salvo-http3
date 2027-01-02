# salvo-http3

[![CI](https://github.com/salvo-rs/salvo-http3/actions/workflows/CI.yml/badge.svg?branch=main)](https://github.com/salvo-rs/salvo-http3/actions/workflows/CI.yml)
[![crates.io](https://img.shields.io/crates/v/salvo-http3.svg)](https://crates.io/crates/salvo-http3)
[![API documentation](https://docs.rs/salvo-http3/badge.svg)](https://docs.rs/salvo-http3)

HTTP/3 and WebTransport server support for [Salvo](https://salvo.rs/).
This crate re-exports [h3](https://github.com/hyperium/h3) and adds a
server-side WebTransport session driver. The optional `quinn` feature
exposes the h3-quinn adapter as `salvo_http3::quinn`.

The WebTransport implementation includes code from hyperium/h3.
See [the original MIT notice](LICENSE-h3).

## Installation

Version 0.9 requires Rust 1.95 or newer and uses edition 2024.

```toml
[dependencies]
salvo-http3 = { version = "0.9", features = ["quinn"] }
```

Omit the feature for a different QUIC backend. Applications using Salvo's
built-in integration should use the version selected by their Salvo release.

## Accepting WebTransport sessions

Use `webtransport::server::server_builder` to enable extended CONNECT,
datagrams and WebTransport, advertise one session, and set a finite buffer
for unclaimed unidirectional extension streams. The example allows 16
per connection. Choose a limit based on memory and stream budgets. Excess
streams are rejected without ending the session.
Validate each upgrade while you still own the request and can route ordinary
HTTP requests separately.

If the request arrives before the peer's SETTINGS, acceptance waits for
them while driving the HTTP/3 control stream. Pass an establishment timeout to
`WebTransportSession::accept_with_timeout` (or a custom deadline future to
`WebTransportSession::accept_until`) so a peer that withholds `SETTINGS` is
closed with `H3_SETTINGS_ERROR` rather than stalling the task. Once connected,
separate tasks may wait for unidirectional and bidirectional streams or open
streams concurrently.

The following helper uses the Quinn adapter, `bytes` 1 and `http` 1.

```rust
use std::time::Duration;

use bytes::Bytes;
use salvo_http3::{
    error::StreamError, quinn, server,
    webtransport::server::{ConnectRequest, WebTransportSession, server_builder},
};

async fn build_connection(
    transport: quinn::Connection,
) -> Result<server::Connection<quinn::Connection, Bytes>, salvo_http3::error::ConnectionError> {
    server_builder(16).build(transport).await
}

async fn accept_session(
    request: http::Request<()>,
    stream: server::RequestStream<quinn::BidiStream<Bytes>, Bytes>,
    connection: server::Connection<quinn::Connection, Bytes>,
) -> Result<WebTransportSession<quinn::Connection, Bytes>, StreamError> {
    let upgrade = ConnectRequest::from_request(&request)?;
    WebTransportSession::accept_with_timeout(
        upgrade,
        stream,
        connection,
        Some(Duration::from_secs(10)),
    )
    .await
}
```

## Driving the session and migrating from 0.8

- Poll `session.closed()` alongside stream acceptance. It drains CONNECT DATA
  and reports the first terminal event to all waiters. The driver does not
  interpret capsules. A peer FIN or reset, or a local `session.close()`,
  prevents new opens and interrupts pending opens. Ordinary HTTP requests
  remain available. Callers retain responsibility for already opened streams.
- `accept_bi()` retains partially received requests across cancellation.
  It returns ready streams even when an earlier stream is blocked. The
  dispatcher resolves up to 16 streams concurrently and allows 30 seconds
  per stream, including sending a 429. Tune these with `with_bi_limits`.
  Polling drives progress. A timeout drops the resolver and reports
  `H3_REQUEST_CANCELLED`. Continue accepting after stream-local errors.
  Splitting the session drops the dispatcher's pending resolutions.
- `datagram_reader()` now returns a session reader. When migrating, handle
  `ReadDatagramError::Stream` for transport errors and forward the complete
  datagram in `ReadDatagramError::Other` to the appropriate consumer. For
  multiple extensions, run one `connection_datagram_reader()` and dispatch
  by stream ID. Multiple readers compete for the same connection queue.

## Migrating from 0.7

- Pass the validated upgrade to `WebTransportSession::accept`. Both
  `open_bi()` and `open_uni()` now use the active session ID automatically.
- Receive streams through `session.incoming().accept_bi()` and
  `session.incoming().accept_uni()`. The dispatcher rejects streams for other session IDs. Stream types are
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
