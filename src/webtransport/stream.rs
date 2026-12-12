//! WebTransport uses the buffered h3 streams directly. The underlying
//! QUIC direction determines which I/O traits are implemented.

use h3::stream::BufRecvStream;

/// A receive-only WebTransport stream.
pub type RecvStream<S, B> = BufRecvStream<S, B>;

/// A send-only WebTransport stream.
pub type SendStream<S, B> = BufRecvStream<S, B>;

/// A bidirectional WebTransport stream. Splitting preserves buffered data.
pub type BidiStream<S, B> = BufRecvStream<S, B>;
