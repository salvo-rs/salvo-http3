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
use std::future::{Future, poll_fn};
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, Bytes};
use h3::error::connection_error_creators::CloseStream;
use h3::error::{Code, ConnectionError, StreamError};
use h3::frame::FrameStream;
use h3::proto::varint::VarInt;
use h3::quic::{self, ConnectionErrorIncoming, OpenStreams, StreamErrorIncoming, StreamId};
use h3::stream::BufRecvStream;
use h3::webtransport::SessionId;
use h3::{ConnectionState, SharedState};
use h3_datagram::datagram_handler::{DatagramReader, DatagramSender, HandleDatagramsExt};
use h3_datagram::quic_traits::DatagramConnectionExt;
use http::{HeaderMap, Request, Response};

const WEBTRANSPORT_UNI_STREAM_TYPE: u64 = 0x54;
const MAX_EXTRA_PENDING_UNI: usize = 64;
const CRITICAL_UNI_HEADROOM: usize = 4;
const DEFAULT_UNI_HEADER_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_MAX_FIELD_SECTION_SIZE: u64 = 256 * 1024;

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
        let mut inner = h3::server::builder();
        inner.max_field_section_size(DEFAULT_MAX_FIELD_SECTION_SIZE);
        Self {
            inner,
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

    /// Set the maximum decoded header field section size this server is willing to accept.
    ///
    /// Defaults to 256 KiB (`262_144` bytes).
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
        let (request, stream) = self.inner.resolve_request().await?;
        Ok((request, RequestStream::from_h3(stream)))
    }
}

type BoxStreamFuture<'a> = Pin<Box<dyn Future<Output = Result<(), StreamError>> + Send + 'a>>;

trait ErasedSend<B>: Send {
    fn send_response(&mut self, resp: Response<()>) -> BoxStreamFuture<'_>;
    fn send_data(&mut self, buf: B) -> BoxStreamFuture<'_>;
    fn stop_stream(&mut self, error_code: Code);
    fn send_trailers(&mut self, trailers: HeaderMap) -> BoxStreamFuture<'_>;
    fn finish(&mut self) -> BoxStreamFuture<'_>;
}

impl<S, B> ErasedSend<B> for h3::server::RequestStream<S, B>
where
    S: quic::SendStream<B> + Send,
    B: Buf + Send,
{
    fn send_response(&mut self, resp: Response<()>) -> BoxStreamFuture<'_> {
        Box::pin(Self::send_response(self, resp))
    }

    fn send_data(&mut self, buf: B) -> BoxStreamFuture<'_> {
        Box::pin(Self::send_data(self, buf))
    }

    fn stop_stream(&mut self, error_code: Code) {
        Self::stop_stream(self, error_code);
    }

    fn send_trailers(&mut self, trailers: HeaderMap) -> BoxStreamFuture<'_> {
        Box::pin(Self::send_trailers(self, trailers))
    }

    fn finish(&mut self) -> BoxStreamFuture<'_> {
        Box::pin(Self::finish(self))
    }
}

trait ErasedRecv: Send {
    fn poll_recv_data(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Bytes>, StreamError>>;
    fn poll_recv_trailers(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<HeaderMap>, StreamError>>;
    fn stop_sending(&mut self, error_code: Code);
}

impl<S, B> ErasedRecv for h3::server::RequestStream<S, B>
where
    S: quic::RecvStream + Send,
    B: Buf + Send,
{
    fn poll_recv_data(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Bytes>, StreamError>> {
        Self::poll_recv_data(self, cx)
            .map_ok(|opt| opt.map(|mut buf| buf.copy_to_bytes(buf.remaining())))
    }

    fn poll_recv_trailers(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<HeaderMap>, StreamError>> {
        Self::poll_recv_trailers(self, cx)
    }

    fn stop_sending(&mut self, error_code: Code) {
        Self::stop_sending(self, error_code);
    }
}

/// Manages request and response transfer for an incoming HTTP/3 request.
///
/// Use [`RequestStream`] to receive request body data/trailers and to send the
/// response headers, body, and trailers. Call [`RequestStream::finish`] to
/// finalize the response stream.
pub struct RequestStream<S, B> {
    inner: RequestStreamInner<S, B>,
}

enum RequestStreamInner<S, B> {
    Unified(h3::server::RequestStream<S, B>),
    Rejoined {
        shared: Arc<SharedState>,
        send: Option<Mutex<Box<dyn ErasedSend<B> + Send>>>,
        recv: Option<Mutex<Box<dyn ErasedRecv + Send>>>,
        send_id: Option<StreamId>,
        recv_id: Option<StreamId>,
        is_0rtt: bool,
    },
}

impl<S, B> From<h3::server::RequestStream<S, B>> for RequestStream<S, B> {
    fn from(stream: h3::server::RequestStream<S, B>) -> Self {
        Self::from_h3(stream)
    }
}

impl<S, B> RequestStream<S, B> {
    pub(crate) fn from_h3(stream: h3::server::RequestStream<S, B>) -> Self {
        Self {
            inner: RequestStreamInner::Unified(stream),
        }
    }

    pub(crate) fn from_split_halves(
        shared: Arc<SharedState>,
        send: RequestStream<S::SendStream, B>,
        recv: RequestStream<S::RecvStream, B>,
        is_0rtt: bool,
    ) -> Self
    where
        S: quic::BidiStream<B>,
        S::SendStream: Send + 'static,
        S::RecvStream: Send + 'static,
        B: Buf + Send + 'static,
    {
        let (send_half, send_id) = match send.inner {
            RequestStreamInner::Unified(stream) => {
                let id = stream.send_id();
                (
                    Some(Mutex::new(Box::new(stream) as Box<dyn ErasedSend<B> + Send>)),
                    Some(id),
                )
            }
            RequestStreamInner::Rejoined { send, send_id, .. } => (send, send_id),
        };
        let (recv_half, recv_id) = match recv.inner {
            RequestStreamInner::Unified(stream) => {
                let id = stream.id();
                (
                    Some(Mutex::new(Box::new(stream) as Box<dyn ErasedRecv + Send>)),
                    Some(id),
                )
            }
            RequestStreamInner::Rejoined { recv, recv_id, .. } => (recv, recv_id),
        };
        Self {
            inner: RequestStreamInner::Rejoined {
                shared,
                send: send_half,
                recv: recv_half,
                send_id,
                recv_id,
                is_0rtt,
            },
        }
    }
}

impl<S, B> ConnectionState for RequestStream<S, B> {
    fn shared_state(&self) -> &SharedState {
        match &self.inner {
            RequestStreamInner::Unified(stream) => stream.shared_state(),
            RequestStreamInner::Rejoined { shared, .. } => shared,
        }
    }
}

impl<S, B> CloseStream for RequestStream<S, B> {}

impl<S, B> RequestStream<S, B>
where
    S: quic::RecvStream,
    B: Buf,
{
    /// Receive data sent from the client.
    ///
    /// Returns a chunk of the request body, or `None` if the request body is finished.
    pub async fn recv_data(&mut self) -> Result<Option<impl Buf + use<S, B>>, StreamError> {
        poll_fn(|cx| self.poll_recv_data(cx)).await
    }

    /// Poll for data sent from the client.
    ///
    /// Returns a chunk of the request body, or `None` if the request body is finished.
    pub fn poll_recv_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<impl Buf + use<S, B>>, StreamError>> {
        match &mut self.inner {
            RequestStreamInner::Unified(stream) => stream
                .poll_recv_data(cx)
                .map_ok(|opt| opt.map(|mut buf| buf.copy_to_bytes(buf.remaining()))),
            RequestStreamInner::Rejoined { recv, .. } => recv
                .as_mut()
                .expect("receive half present on RecvStream RequestStream")
                .get_mut()
                .unwrap_or_else(PoisonError::into_inner)
                .poll_recv_data(cx),
        }
    }

    /// Receive an optional set of trailers for the request.
    pub async fn recv_trailers(&mut self) -> Result<Option<HeaderMap>, StreamError> {
        poll_fn(|cx| self.poll_recv_trailers(cx)).await
    }

    /// Poll for an optional set of trailers for the request.
    pub fn poll_recv_trailers(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<HeaderMap>, StreamError>> {
        match &mut self.inner {
            RequestStreamInner::Unified(stream) => stream.poll_recv_trailers(cx),
            RequestStreamInner::Rejoined { recv, .. } => recv
                .as_mut()
                .expect("receive half present on RecvStream RequestStream")
                .get_mut()
                .unwrap_or_else(PoisonError::into_inner)
                .poll_recv_trailers(cx),
        }
    }

    /// Tell the peer to stop sending into the underlying QUIC stream.
    pub fn stop_sending(&mut self, error_code: Code) {
        match &mut self.inner {
            RequestStreamInner::Unified(stream) => stream.stop_sending(error_code),
            RequestStreamInner::Rejoined { recv, .. } => recv
                .as_mut()
                .expect("receive half present on RecvStream RequestStream")
                .get_mut()
                .unwrap_or_else(PoisonError::into_inner)
                .stop_sending(error_code),
        }
    }

    /// Returns the underlying stream ID.
    pub fn id(&self) -> StreamId {
        match &self.inner {
            RequestStreamInner::Unified(stream) => stream.id(),
            RequestStreamInner::Rejoined { recv_id, .. } => {
                recv_id.expect("receive stream ID present on RecvStream RequestStream")
            }
        }
    }

    /// Check if this stream was opened during 0-RTT.
    ///
    /// See [RFC 8470 Section 5.2](https://www.rfc-editor.org/rfc/rfc8470.html#section-5.2).
    pub fn is_0rtt(&self) -> bool
    where
        S: quic::Is0rtt,
    {
        match &self.inner {
            RequestStreamInner::Unified(stream) => stream.is_0rtt(),
            RequestStreamInner::Rejoined { is_0rtt, .. } => *is_0rtt,
        }
    }
}

impl<S, B> RequestStream<S, B>
where
    S: quic::SendStream<B>,
    B: Buf,
{
    /// Send the HTTP/3 response headers.
    ///
    /// This should be called before sending any body data with [`RequestStream::send_data`].
    pub async fn send_response(&mut self, resp: Response<()>) -> Result<(), StreamError> {
        match &mut self.inner {
            RequestStreamInner::Unified(stream) => stream.send_response(resp).await,
            RequestStreamInner::Rejoined { send, .. } => {
                send.as_mut()
                    .expect("send half present on SendStream RequestStream")
                    .get_mut()
                    .unwrap_or_else(PoisonError::into_inner)
                    .send_response(resp)
                    .await
            }
        }
    }

    /// Send some data on the response body.
    pub async fn send_data(&mut self, buf: B) -> Result<(), StreamError> {
        match &mut self.inner {
            RequestStreamInner::Unified(stream) => stream.send_data(buf).await,
            RequestStreamInner::Rejoined { send, .. } => {
                send.as_mut()
                    .expect("send half present on SendStream RequestStream")
                    .get_mut()
                    .unwrap_or_else(PoisonError::into_inner)
                    .send_data(buf)
                    .await
            }
        }
    }

    /// Stop a stream with an error code.
    ///
    /// The code can be [`Code::H3_NO_ERROR`].
    pub fn stop_stream(&mut self, error_code: Code) {
        match &mut self.inner {
            RequestStreamInner::Unified(stream) => stream.stop_stream(error_code),
            RequestStreamInner::Rejoined { send, .. } => send
                .as_mut()
                .expect("send half present on SendStream RequestStream")
                .get_mut()
                .unwrap_or_else(PoisonError::into_inner)
                .stop_stream(error_code),
        }
    }

    /// Send a set of trailers to end the response.
    ///
    /// [`RequestStream::finish`] must still be called to finalize a request.
    pub async fn send_trailers(&mut self, trailers: HeaderMap) -> Result<(), StreamError> {
        match &mut self.inner {
            RequestStreamInner::Unified(stream) => stream.send_trailers(trailers).await,
            RequestStreamInner::Rejoined { send, .. } => {
                send.as_mut()
                    .expect("send half present on SendStream RequestStream")
                    .get_mut()
                    .unwrap_or_else(PoisonError::into_inner)
                    .send_trailers(trailers)
                    .await
            }
        }
    }

    /// End the response without trailers.
    ///
    /// [`RequestStream::finish`] must be called to finalize a request.
    pub async fn finish(&mut self) -> Result<(), StreamError> {
        match &mut self.inner {
            RequestStreamInner::Unified(stream) => stream.finish().await,
            RequestStreamInner::Rejoined { send, .. } => {
                send.as_mut()
                    .expect("send half present on SendStream RequestStream")
                    .get_mut()
                    .unwrap_or_else(PoisonError::into_inner)
                    .finish()
                    .await
            }
        }
    }

    /// Returns the underlying send stream ID.
    pub fn send_id(&self) -> StreamId {
        match &self.inner {
            RequestStreamInner::Unified(stream) => stream.send_id(),
            RequestStreamInner::Rejoined { send_id, .. } => {
                send_id.expect("send stream ID present on SendStream RequestStream")
            }
        }
    }
}

impl<S, B> RequestStream<S, B>
where
    S: quic::BidiStream<B>,
    B: Buf,
{
    /// Splits the request stream into send and receive halves so they can be
    /// driven on different tasks.
    pub fn split(
        self,
    ) -> (
        RequestStream<S::SendStream, B>,
        RequestStream<S::RecvStream, B>,
    ) {
        match self.inner {
            RequestStreamInner::Unified(stream) => {
                let (send, recv) = stream.split();
                (RequestStream::from_h3(send), RequestStream::from_h3(recv))
            }
            RequestStreamInner::Rejoined {
                shared,
                send,
                recv,
                send_id,
                recv_id,
                is_0rtt,
            } => (
                RequestStream {
                    inner: RequestStreamInner::Rejoined {
                        shared: shared.clone(),
                        send,
                        recv: None,
                        send_id,
                        recv_id: None,
                        is_0rtt,
                    },
                },
                RequestStream {
                    inner: RequestStreamInner::Rejoined {
                        shared,
                        send: None,
                        recv,
                        send_id: None,
                        recv_id,
                        is_0rtt,
                    },
                },
            ),
        }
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

    /// Maximum number of incomplete unidirectional streams whose decoded type
    /// or non-zero upper varint prefix has already ruled out every critical
    /// HTTP/3 stream type (`0x00`, `0x02`, `0x03`).
    ///
    /// Keeping `CRITICAL_UNI_HEADROOM` reserved for 0-byte unclassified streams
    /// and all-zero-prefix multi-byte varints (which RFC 9000 §16 still permits
    /// to decode to `0x00`, `0x02`, or `0x03`) prevents stalled extension
    /// headers from starving or prematurely rejecting fragmented critical streams.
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

#[inline]
const fn is_critical_uni_stream_type(ty: u64) -> bool {
    // RFC 9114 §6.2.1 (Control = 0x00) and RFC 9204 §4.2 (QPACK Encoder = 0x02,
    // QPACK Decoder = 0x03). Rejecting any of these is fatal (`H3_CLOSED_CRITICAL_STREAM`).
    matches!(ty, 0x00 | 0x02 | 0x03)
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

    /// Returns `true` only once the prefix read so far rules out every critical
    /// HTTP/3 unidirectional stream type (`0x00`, `0x02`, `0x03`), including
    /// non-minimal 2-, 4-, or 8-byte RFC 9000 §16 varint encodings whose upper
    /// value bits are all zero (e.g. `0x40 0x00` or `0x80 0x00 0x00 0x00`).
    fn is_known_non_critical(&self) -> bool {
        if let Some(ty) = self.stream_type {
            return !is_critical_uni_stream_type(ty);
        }
        if self.raw_type_len == 0 {
            return false;
        }
        // While the varint is still incomplete (`1 <= raw_type_len < encoded_size`),
        // every byte read so far sits above the least-significant byte (weight >= 256).
        // Any non-zero value bit guarantees a decoded stream type >= 256 (> 0x03);
        // all-zero value bits could still complete to 0x00, 0x02, or 0x03.
        (self.raw_type[0] & 0x3f) != 0
            || self.raw_type[1..self.raw_type_len]
                .iter()
                .any(|&byte| byte != 0)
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
