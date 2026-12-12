# fork from h3

An async HTTP/3 implementation for salvo.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

## WebTransport server API

Validate the incoming request **before** moving the stream and connection into
the session. For an HTTP request called `request`, pass
`ConnectRequest::new(request.method(), request.extensions().get())?` as the
first argument to `WebTransportSession::accept`. The server must enable
WebTransport, datagrams and extended CONNECT.

Use `session.open_bi().await` or `session.open_uni().await`. Both use the
current session ID. Use `session.incoming().accept_bi()` or
`session.incoming().accept_uni()` for incoming streams. This driver supports
one session per connection. An additional WebTransport CONNECT receives HTTP
429 while ordinary requests are returned to the caller. Stream types are now
aliases for the buffered h3 stream with the corresponding QUIC direction.

An empty bidirectional stream now produces a
stream-local `H3_REQUEST_INCOMPLETE` error. Only connection shutdown yields
`Ok(None)` from `accept_bi`.
