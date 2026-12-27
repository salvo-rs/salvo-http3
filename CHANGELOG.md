# Changelog

## 0.9.0 - 2026-12-27

### Breaking changes

- `datagram_reader()` now returns a `SessionDatagramReader`. Handle
  `ReadDatagramError::Other` to route datagrams for another request, or use
  `connection_datagram_reader()` to read the entire connection queue. (#6)

### Added and fixed

- Wait for peer SETTINGS, preserve concurrent wakeups and deliver buffered
  unidirectional streams in FIFO order. (#5, #7)
- Add `closed()`, `close()` and configurable limits for concurrent
  bidirectional stream dispatch. (#6)
- Validate WebTransport CONNECT targets and reject streams from other
  sessions. (#8)
