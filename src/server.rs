//! HTTP/3 server builder and connection wrapper.
//!
//! Wraps [`h3::server`] so incoming WebTransport unidirectional streams
//! (`0x54`) have their stream-type and session-ID variable-length integers
//! decoded independently before `h3` processes unidirectional headers. This
//! preserves empty unidirectional streams whose session ID uses a one-byte
//! QUIC varint (`< 64`) while keeping all non-WebTransport unidirectional
//! streams handled by `h3`.
#![deny(missing_docs)]

use std::collections::VecDeque;
use std::future::Future;
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, Bytes};
use h3::error::connection_error_creators::CloseStream;
use h3::error::{Code, ConnectionError, StreamError};
use h3::frame::FrameStream;
use h3::proto::varint::VarInt;
use h3::quic::{self, ConnectionErrorIncoming, OpenStreams, StreamErrorIncoming, StreamId};
pub use h3::server::RequestStream;
use h3::stream::BufRecvStream;
use h3::webtransport::SessionId;
use h3::{ConnectionState, SharedState};
use h3_datagram::datagram_handler::{DatagramReader, DatagramSender, HandleDatagramsExt};
use h3_datagram::quic_traits::DatagramConnectionExt;
use http::Request;

const WEBTRANSPORT_UNI_STREAM_TYPE: u64 = 0x54;
const MAX_EXTRA_PENDING_UNI: usize = 64;
const CRITICAL_UNI_HEADROOM: usize = 4;
const DEFAULT_UNI_HEADER_TIMEOUT: Duration = Duration::from_secs(5);

/// Create a builder of HTTP/3 server connections.
pub fn builder() -> Builder {
    Builder::new()
}

/// Builder of HTTP/3 server connections.
pub struct Builder {
    inner: h3::server::Builder,
    enable_webtransport: bool,
    max_buffered_extension_streams: usize,
    uni_header_timeout: Duration,
}

impl Builder {
    fn new() -> Self {
        Self {
            inner: h3::server::builder(),
            enable_webtransport: false,
            max_buffered_extension_streams: usize::MAX,
            uni_header_timeout: DEFAULT_UNI_HEADER_TIMEOUT,
        }
    }

    /// Limits accepted extension streams buffered while waiting to be claimed by a consumer.
    pub fn max_buffered_extension_streams(&mut self, value: usize) -> &mut Self {
        self.max_buffered_extension_streams = value;
        self.inner.max_buffered_extension_streams(value);
        self
    }

    /// Sets the maximum time an incoming unidirectional stream may spend delivering
    /// its stream-type (and WebTransport session-ID) header before reading is aborted.
    ///
    /// Defaults to 5 seconds.
    pub fn uni_header_timeout(&mut self, timeout: Duration) -> &mut Self {
        self.uni_header_timeout = timeout;
        self
    }

    /// Set the maximum header size this server is willing to accept.
    pub fn max_field_section_size(&mut self, value: u64) -> &mut Self {
        self.inner.max_field_section_size(value);
        self
    }

    /// Send GREASE values to the client.
    #[inline]
    pub fn send_grease(&mut self, value: bool) -> &mut Self {
        self.inner.send_grease(value);
        self
    }

    /// Indicates to the peer that WebTransport is supported.
    #[inline]
    pub fn enable_webtransport(&mut self, value: bool) -> &mut Self {
        self.enable_webtransport = value;
        self.inner.enable_webtransport(value);
        self
    }

    /// Enables the extended CONNECT protocol required for various HTTP/3 extensions.
    pub fn enable_extended_connect(&mut self, value: bool) -> &mut Self {
        self.inner.enable_extended_connect(value);
        self
    }

    /// Limits the maximum number of WebTransport sessions.
    pub fn max_webtransport_sessions(&mut self, value: u64) -> &mut Self {
        self.inner.max_webtransport_sessions(value);
        self
    }

    /// Indicates that the server supports HTTP/3 datagrams.
    pub fn enable_datagram(&mut self, value: bool) -> &mut Self {
        self.inner.enable_datagram(value);
        self
    }

    /// Build an HTTP/3 connection from a QUIC connection.
    pub async fn build<C, B>(&self, conn: C) -> Result<Connection<C, B>, ConnectionError>
    where
        C: quic::Connection<B>,
        B: Buf,
    {
        let adapter = UniStreamAdapter::new(
            conn,
            self.enable_webtransport,
            self.max_buffered_extension_streams,
            self.uni_header_timeout,
        );
        let h3 = self.inner.build(adapter).await?;
        Ok(Connection { h3 })
    }
}

/// Server connection driver.
pub struct Connection<C, B>
where
    C: quic::Connection<B>,
    B: Buf,
{
    pub(crate) h3: h3::server::Connection<UniStreamAdapter<C, B>, B>,
}

impl<C, B> ConnectionState for Connection<C, B>
where
    C: quic::Connection<B>,
    B: Buf,
{
    fn shared_state(&self) -> &SharedState {
        self.h3.shared_state()
    }
}

impl<C, B> Deref for Connection<C, B>
where
    C: quic::Connection<B>,
    B: Buf,
{
    type Target = h3::server::Connection<UniStreamAdapter<C, B>, B>;

    fn deref(&self) -> &Self::Target {
        &self.h3
    }
}

impl<C, B> DerefMut for Connection<C, B>
where
    C: quic::Connection<B>,
    B: Buf,
{
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.h3
    }
}

impl<C, B> Connection<C, B>
where
    C: quic::Connection<B>,
    B: Buf,
{
    /// Create a new HTTP/3 server connection with default settings.
    pub async fn new(conn: C) -> Result<Self, ConnectionError> {
        builder().build(conn).await
    }

    /// Accept an incoming request.
    pub async fn accept(&mut self) -> Result<Option<RequestResolver<C, B>>, ConnectionError> {
        Ok(self
            .h3
            .accept()
            .await?
            .map(|inner| RequestResolver { inner }))
    }

    /// Initiate a graceful shutdown, accepting `max_requests` potentially still in-flight.
    pub async fn shutdown(&mut self, max_requests: usize) -> Result<(), ConnectionError> {
        self.h3.shutdown(max_requests).await
    }

    /// Create a [`RequestResolver`] to handle an incoming request stream.
    pub fn create_resolver(
        &mut self,
        stream: FrameStream<C::BidiStream, B>,
    ) -> RequestResolver<C, B> {
        RequestResolver {
            inner: self.h3.create_resolver(stream),
        }
    }

    /// Polls the connection and accepts an incoming request stream.
    pub fn poll_accept_request_stream(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<C::BidiStream>, ConnectionError>> {
        self.h3.poll_accept_request_stream(cx)
    }

    pub(crate) fn wt_uni_streams(&self) -> &VecDeque<(SessionId, BufRecvStream<C::RecvStream, B>)> {
        &self.h3.inner.conn.wt_uni_streams
    }

    pub(crate) fn wt_uni_streams_mut(
        &mut self,
    ) -> &mut VecDeque<(SessionId, BufRecvStream<C::RecvStream, B>)> {
        &mut self.h3.inner.conn.wt_uni_streams
    }
}

impl<C, B> HandleDatagramsExt<C, B> for Connection<C, B>
where
    C: quic::Connection<B> + DatagramConnectionExt<B>,
    B: Buf,
{
    fn get_datagram_sender(
        &self,
        stream_id: StreamId,
    ) -> DatagramSender<C::SendDatagramHandler, B> {
        HandleDatagramsExt::<UniStreamAdapter<C, B>, B>::get_datagram_sender(&self.h3, stream_id)
    }

    fn get_datagram_reader(&self) -> DatagramReader<C::RecvDatagramHandler> {
        HandleDatagramsExt::<UniStreamAdapter<C, B>, B>::get_datagram_reader(&self.h3)
    }
}

/// Helper struct to await the request headers and return a [`Request`] object.
pub struct RequestResolver<C, B>
where
    C: quic::Connection<B>,
    C::BidiStream: quic::SendStream<B>,
    B: Buf,
{
    pub(crate) inner: h3::server::RequestResolver<UniStreamAdapter<C, B>, B>,
}

impl<C, B> ConnectionState for RequestResolver<C, B>
where
    C: quic::Connection<B>,
    B: Buf,
{
    fn shared_state(&self) -> &SharedState {
        self.inner.shared_state()
    }
}

impl<C, B> CloseStream for RequestResolver<C, B>
where
    C: quic::Connection<B>,
    B: Buf,
{
}

impl<C, B> RequestResolver<C, B>
where
    C: quic::Connection<B>,
    B: Buf,
{
    /// Await the request headers and return a [`Request`] and [`RequestStream`].
    #[allow(clippy::type_complexity)]
    pub async fn resolve_request(
        self,
    ) -> Result<(Request<()>, RequestStream<C::BidiStream, B>), StreamError> {
        self.inner.resolve_request().await
    }
}

#[doc(hidden)]
pub struct UniStreamAdapter<C, B>
where
    C: quic::Connection<B>,
    B: Buf,
{
    pub(crate) inner: C,
    enable_webtransport: bool,
    max_buffered_extension_streams: usize,
    uni_header_timeout: Duration,
    pending_uni: VecDeque<PendingUni<C::RecvStream, B>>,
    pub(crate) wt_uni_streams: VecDeque<(SessionId, BufRecvStream<C::RecvStream, B>)>,
}

impl<C, B> UniStreamAdapter<C, B>
where
    C: quic::Connection<B>,
    B: Buf,
{
    fn new(
        inner: C,
        enable_webtransport: bool,
        max_buffered_extension_streams: usize,
        uni_header_timeout: Duration,
    ) -> Self {
        Self {
            inner,
            enable_webtransport,
            max_buffered_extension_streams,
            uni_header_timeout,
            pending_uni: VecDeque::new(),
            wt_uni_streams: VecDeque::new(),
        }
    }

    /// Maximum number of incomplete unidirectional streams that have already
    /// revealed a multi-byte (non-critical) stream type or `0x54` extension type.
    ///
    /// Critical HTTP/3 peer unidirectional streams (`0x00` Control, `0x02` QPACK
    /// Encoder, `0x03` QPACK Decoder) all use 1-byte varints (`< 0x40`) and
    /// resolve immediately on their first byte, so keeping `CRITICAL_UNI_HEADROOM`
    /// exclusively for 0-byte unclassified streams prevents stalled extension
    /// headers from ever consuming critical-stream headroom.
    fn non_critical_pending_limit(&self) -> usize {
        self.max_buffered_extension_streams
            .clamp(1, MAX_EXTRA_PENDING_UNI)
    }

    fn pending_limit(&self) -> usize {
        self.non_critical_pending_limit()
            .saturating_add(CRITICAL_UNI_HEADROOM)
    }

    fn known_non_critical_count(&self) -> usize {
        self.pending_uni
            .iter()
            .filter(|pending| pending.is_known_non_critical())
            .count()
    }

    fn retain_or_reject_pending(&mut self, mut pending: PendingUni<C::RecvStream, B>) {
        if pending.is_known_non_critical()
            && self.known_non_critical_count() >= self.non_critical_pending_limit()
        {
            pending.reject_excess();
        } else {
            self.pending_uni.push_back(pending);
        }
    }

    fn handle_resolved(
        &mut self,
        resolved: ResolvedUni<C::RecvStream, B>,
    ) -> Option<PrefixedRecvStream<C::RecvStream, B>> {
        match resolved {
            ResolvedUni::WebTransport(id, mut stream) => {
                if self.wt_uni_streams.len() >= self.max_buffered_extension_streams {
                    quic::RecvStream::stop_sending(
                        &mut stream,
                        Code::H3_WEBTRANSPORT_BUFFERED_STREAM_REJECTED.value(),
                    );
                } else {
                    self.wt_uni_streams.push_back((id, stream));
                }
                None
            }
            ResolvedUni::UnsupportedWebTransport(mut stream) => {
                quic::RecvStream::stop_sending(&mut stream, Code::H3_STREAM_CREATION_ERROR.value());
                None
            }
            ResolvedUni::ForwardToH3(prefixed) => Some(prefixed),
        }
    }
}

impl<C, B> OpenStreams<B> for UniStreamAdapter<C, B>
where
    C: quic::Connection<B>,
    B: Buf,
{
    type BidiStream = C::BidiStream;
    type SendStream = C::SendStream;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        self.inner.poll_open_bidi(cx)
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        self.inner.poll_open_send(cx)
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.inner.close(code, reason);
    }
}

impl<C, B> quic::Connection<B> for UniStreamAdapter<C, B>
where
    C: quic::Connection<B>,
    B: Buf,
{
    type RecvStream = PrefixedRecvStream<C::RecvStream, B>;
    type OpenStreams = C::OpenStreams;

    fn poll_accept_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::RecvStream, ConnectionErrorIncoming>> {
        let existing = self.pending_uni.len();
        for _ in 0..existing {
            let Some(mut pending) = self.pending_uni.pop_front() else {
                break;
            };
            match pending.poll_resolve(cx, self.enable_webtransport) {
                Poll::Pending => self.retain_or_reject_pending(pending),
                Poll::Ready(Err(PendingUniEnd::Closed)) => {}
                Poll::Ready(Err(PendingUniEnd::ConnectionError(err))) => {
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(Ok(resolved)) => {
                    if let Some(prefixed) = self.handle_resolved(resolved) {
                        return Poll::Ready(Ok(prefixed));
                    }
                }
            }
        }

        let mut accept_budget = self.pending_limit().saturating_mul(2).max(16);
        while self.pending_uni.len() < self.pending_limit() {
            if accept_budget == 0 {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            accept_budget -= 1;
            let raw = match self.inner.poll_accept_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(raw)) => raw,
            };
            let mut pending = PendingUni::new(raw, self.uni_header_timeout);
            match pending.poll_resolve(cx, self.enable_webtransport) {
                Poll::Pending => self.retain_or_reject_pending(pending),
                Poll::Ready(Err(PendingUniEnd::Closed)) => {}
                Poll::Ready(Err(PendingUniEnd::ConnectionError(err))) => {
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(Ok(resolved)) => {
                    if let Some(prefixed) = self.handle_resolved(resolved) {
                        return Poll::Ready(Ok(prefixed));
                    }
                }
            }
        }

        Poll::Pending
    }

    fn poll_accept_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, ConnectionErrorIncoming>> {
        self.inner.poll_accept_bidi(cx)
    }

    fn opener(&self) -> Self::OpenStreams {
        self.inner.opener()
    }
}

impl<C, B> DatagramConnectionExt<B> for UniStreamAdapter<C, B>
where
    C: quic::Connection<B> + DatagramConnectionExt<B>,
    B: Buf,
{
    type SendDatagramHandler = C::SendDatagramHandler;
    type RecvDatagramHandler = C::RecvDatagramHandler;

    fn send_datagram_handler(&self) -> Self::SendDatagramHandler {
        self.inner.send_datagram_handler()
    }

    fn recv_datagram_handler(&self) -> Self::RecvDatagramHandler {
        self.inner.recv_datagram_handler()
    }
}

#[doc(hidden)]
pub struct PrefixedRecvStream<S, B> {
    prefix: Option<Bytes>,
    stream: BufRecvStream<S, B>,
}

impl<S: quic::RecvStream, B> quic::RecvStream for PrefixedRecvStream<S, B> {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
        if let Some(prefix) = self.prefix.take() {
            return Poll::Ready(Ok(Some(prefix)));
        }
        self.stream.poll_data(cx)
    }

    fn stop_sending(&mut self, error_code: u64) {
        quic::RecvStream::stop_sending(&mut self.stream, error_code);
    }

    fn recv_id(&self) -> StreamId {
        quic::RecvStream::recv_id(&self.stream)
    }
}

enum ResolvedUni<S, B> {
    WebTransport(SessionId, BufRecvStream<S, B>),
    UnsupportedWebTransport(BufRecvStream<S, B>),
    ForwardToH3(PrefixedRecvStream<S, B>),
}

enum PendingUniEnd {
    Closed,
    ConnectionError(ConnectionErrorIncoming),
}

struct PendingUni<S, B> {
    stream: Option<BufRecvStream<S, B>>,
    deadline: futures_timer::Delay,
    raw_type: [u8; VarInt::MAX_SIZE],
    raw_type_len: usize,
    stream_type: Option<u64>,
    raw_id: [u8; VarInt::MAX_SIZE],
    raw_id_len: usize,
}

impl<S: quic::RecvStream, B> PendingUni<S, B> {
    fn new(stream: S, timeout: Duration) -> Self {
        Self {
            stream: Some(BufRecvStream::new(stream)),
            deadline: futures_timer::Delay::new(timeout),
            raw_type: [0; VarInt::MAX_SIZE],
            raw_type_len: 0,
            stream_type: None,
            raw_id: [0; VarInt::MAX_SIZE],
            raw_id_len: 0,
        }
    }

    /// Once at least 1 byte has been read and the stream is still pending, its
    /// stream type is guaranteed to be a multi-byte varint (`>= 64`) or `0x54`,
    /// so it cannot be an HTTP/3 critical stream (`0x00`, `0x02`, `0x03`).
    fn is_known_non_critical(&self) -> bool {
        self.stream_type.is_some() || self.raw_type_len > 0
    }

    fn reject_excess(&mut self) {
        if let Some(mut stream) = self.stream.take() {
            let code = if self.stream_type == Some(WEBTRANSPORT_UNI_STREAM_TYPE) {
                Code::H3_WEBTRANSPORT_BUFFERED_STREAM_REJECTED.value()
            } else {
                Code::H3_STREAM_CREATION_ERROR.value()
            };
            quic::RecvStream::stop_sending(&mut stream, code);
        }
    }

    fn check_deadline<T>(&mut self, cx: &mut Context<'_>) -> Poll<Result<T, PendingUniEnd>> {
        if Pin::new(&mut self.deadline).poll(cx).is_ready() {
            if let Some(mut stream) = self.stream.take() {
                quic::RecvStream::stop_sending(&mut stream, Code::H3_STREAM_CREATION_ERROR.value());
            }
            Poll::Ready(Err(PendingUniEnd::Closed))
        } else {
            Poll::Pending
        }
    }

    fn poll_resolve(
        &mut self,
        cx: &mut Context<'_>,
        enable_webtransport: bool,
    ) -> Poll<Result<ResolvedUni<S, B>, PendingUniEnd>> {
        if self.stream.is_none() {
            return Poll::Ready(Err(PendingUniEnd::Closed));
        }

        let ty = match self.stream_type {
            Some(ty) => ty,
            None => {
                let stream = self.stream.as_mut().expect("checked Some above");
                match poll_stream_varint(stream, &mut self.raw_type, &mut self.raw_type_len, cx) {
                    Poll::Pending => return self.check_deadline(cx),
                    Poll::Ready(Err(end)) => return Poll::Ready(Err(end)),
                    Poll::Ready(Ok(ty)) => {
                        self.stream_type = Some(ty);
                        ty
                    }
                }
            }
        };

        if ty != WEBTRANSPORT_UNI_STREAM_TYPE {
            let stream = self.stream.take().expect("checked Some above");
            let prefix = Bytes::copy_from_slice(&self.raw_type[..self.raw_type_len]);
            return Poll::Ready(Ok(ResolvedUni::ForwardToH3(PrefixedRecvStream {
                prefix: Some(prefix),
                stream,
            })));
        }

        if !enable_webtransport {
            let stream = self.stream.take().expect("checked Some above");
            return Poll::Ready(Ok(ResolvedUni::UnsupportedWebTransport(stream)));
        }

        let raw_id = {
            let stream = self.stream.as_mut().expect("checked Some above");
            match poll_stream_varint(stream, &mut self.raw_id, &mut self.raw_id_len, cx) {
                Poll::Pending => return self.check_deadline(cx),
                Poll::Ready(Err(end)) => return Poll::Ready(Err(end)),
                Poll::Ready(Ok(id)) => id,
            }
        };

        let stream = self.stream.take().expect("checked Some above");
        let Ok(session_id) = SessionId::try_from(raw_id) else {
            return Poll::Ready(Err(PendingUniEnd::Closed));
        };
        Poll::Ready(Ok(ResolvedUni::WebTransport(session_id, stream)))
    }
}

fn poll_stream_varint<S: quic::RecvStream, B>(
    stream: &mut BufRecvStream<S, B>,
    buf: &mut [u8; VarInt::MAX_SIZE],
    len: &mut usize,
    cx: &mut Context<'_>,
) -> Poll<Result<u64, PendingUniEnd>> {
    loop {
        if *len == 0
            && let Some(first) = stream.take_chunk(1)
            && !first.is_empty()
        {
            buf[0] = first[0];
            *len = 1;
        }

        if *len > 0 {
            let target = VarInt::encoded_size(buf[0]);
            while *len < target {
                let Some(chunk) = stream.take_chunk(target - *len) else {
                    break;
                };
                if chunk.is_empty() {
                    break;
                }
                let n = chunk.len();
                buf[*len..*len + n].copy_from_slice(&chunk);
                *len += n;
            }
            if *len == target {
                let mut slice = &buf[..target];
                let decoded = VarInt::decode(&mut slice)
                    .expect("complete RFC 9000 varint slice must decode")
                    .into_inner();
                return Poll::Ready(Ok(decoded));
            }
        }

        if stream.is_eos() {
            return Poll::Ready(Err(PendingUniEnd::Closed));
        }

        match stream.poll_read(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Ok(_eos)) => {}
            Poll::Ready(Err(StreamErrorIncoming::ConnectionErrorIncoming { connection_error })) => {
                return Poll::Ready(Err(PendingUniEnd::ConnectionError(connection_error)));
            }
            Poll::Ready(Err(
                StreamErrorIncoming::StreamTerminated { .. } | StreamErrorIncoming::Unknown(_),
            )) => {
                return Poll::Ready(Err(PendingUniEnd::Closed));
            }
        }
    }
}
