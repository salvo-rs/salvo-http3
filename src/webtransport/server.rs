//! Provides the server side WebTransport session

use std::borrow::Cow;
use std::collections::VecDeque;
use std::future::{Future, poll_fn};
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use bytes::Buf;
use h3::error::connection_error_creators::CloseStream;
use h3::error::internal_error::InternalConnectionError;
use h3::error::{Code, ConnectionError, StreamError};
use h3::ext::Protocol;
use h3::frame::FrameStream;
use h3::proto::frame::Frame;
use h3::quic::{self, OpenStreams, SendStreamUnframed, WriteBuf};
use h3::server::{Connection, RequestStream};
use h3::stream::{BidiStreamHeader, BufRecvStream, UniStreamHeader};
use h3::webtransport::SessionId;
use h3::{ConnectionState, SharedState};
use h3_datagram::datagram_handler::{DatagramSender, HandleDatagramsExt};
use h3_datagram::quic_traits;
use http::{Method, Request, Response, StatusCode};

use super::stream::{BidiStream, RecvStream, SendStream};

/// A checked WebTransport CONNECT request. Construct it before giving up
/// ownership of the connection and request stream.
#[derive(Debug)]
pub struct ConnectRequest(());

impl ConnectRequest {
    /// Validate the extended CONNECT target before accepting the session.
    pub fn from_request<T>(request: &Request<T>) -> Result<Self, StreamError> {
        let uri = request.uri();
        if uri.scheme() != Some(&http::uri::Scheme::HTTPS)
            || uri.authority().is_none()
            || !uri.path().starts_with('/')
        {
            return Err(StreamError::StreamError {
                code: Code::H3_MESSAGE_ERROR,
                reason: "expected an HTTPS WebTransport target with authority and path".into(),
            });
        }
        Self::new(request.method(), request.extensions().get())
    }

    /// Check the method and protocol for callers that already validated the URI.
    /// Prefer [Self::from_request] when the full request is available.
    pub fn new(method: &Method, protocol: Option<&Protocol>) -> Result<Self, StreamError> {
        if !Self::matches(method, protocol) {
            return Err(StreamError::StreamError {
                code: Code::H3_MESSAGE_ERROR,
                reason: "expected a WebTransport CONNECT request".into(),
            });
        }
        Ok(Self(()))
    }

    fn matches(method: &Method, protocol: Option<&Protocol>) -> bool {
        method == Method::CONNECT && protocol == Some(&Protocol::WEB_TRANSPORT)
    }
}

async fn send_acceptance(
    webtransport: bool,
    datagrams: bool,
    extended_connect: bool,
    send: impl AsyncFnOnce(Response<()>) -> Result<(), StreamError>,
) -> Result<(), StreamError> {
    if !(webtransport && datagrams && extended_connect) {
        return Err(StreamError::StreamError {
            code: Code::H3_INTERNAL_ERROR,
            reason: "server must enable WebTransport, datagrams and extended CONNECT".into(),
        });
    }
    send(
        Response::builder()
            .header("sec-webtransport-http3-draft", "draft02")
            .status(StatusCode::OK)
            .body(())
            .expect("static WebTransport response"),
    )
    .await
}

mod datagrams;
pub use datagrams::*;

/// Configure a single WebTransport session and a finite per-connection
/// budget for unclaimed unidirectional extension streams.
pub fn server_builder(max_buffered_uni: usize) -> h3::server::Builder {
    let mut builder = h3::server::builder();
    builder
        .enable_webtransport(true)
        .enable_extended_connect(true)
        .enable_datagram(true)
        .max_webtransport_sessions(1)
        .max_buffered_extension_streams(max_buffered_uni);
    builder
}

/// The first terminal event observed on the session's CONNECT stream.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum SessionClose {
    /// The peer ended the CONNECT request body.
    EndOfStream,
    /// The peer reset the stream.
    Reset(Code),
    /// The local endpoint cancelled the session.
    Local,
    /// The underlying HTTP/3 connection failed.
    ConnectionError,
    /// The CONNECT stream failed for another reason.
    StreamError,
}

struct Control<S, B> {
    stream: RequestStream<S, B>,
    closed: Option<SessionClose>,
}

/// WebTransport session driver.
///
/// Maintains the session using the underlying HTTP/3 connection.
///
/// Similar to [`h3::server::Connection`](https://docs.rs/h3/latest/h3/server/struct.Connection.html) it is generic over the QUIC implementation and Buffer.
pub struct WebTransportSession<C, B>
where
    C: quic::Connection<B> + quic_traits::DatagramConnectionExt<B>,
    Connection<C, B>: HandleDatagramsExt<C, B>,
    B: Buf,
{
    // See: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3/#section-2-3
    session_id: SessionId,
    /// The underlying HTTP/3 connection
    incoming: IncomingStreams<C, B>,
    control: Mutex<Control<C::BidiStream, B>>,
    close_wake: Arc<AcceptWake>,
    /// Shared State
    ///
    /// Shared state is already in incoming.conn, but with this it is not necessary to lock the
    /// mutex
    shared: Arc<SharedState>,
}

impl<C, B> ConnectionState for WebTransportSession<C, B>
where
    C: quic::Connection<B> + quic_traits::DatagramConnectionExt<B>,
    Connection<C, B>: HandleDatagramsExt<C, B>,
    B: Buf,
{
    fn shared_state(&self) -> &SharedState {
        &self.shared
    }
}

impl<C, B> WebTransportSession<C, B>
where
    Connection<C, B>: HandleDatagramsExt<C, B>,
    C: quic::Connection<B> + quic_traits::DatagramConnectionExt<B>,
    B: Buf,
{
    /// Split the session into the underlying connection and stream. This drops
    /// any pending first-frame resolutions or upgrade rejections.
    #[allow(clippy::type_complexity)]
    pub fn split(self) -> (Mutex<Connection<C, B>>, RequestStream<C::BidiStream, B>) {
        let WebTransportSession {
            incoming, control, ..
        } = self;

        (incoming.conn, control.into_inner().unwrap().stream)
    }

    /// Accepts a *CONNECT* request for establishing a WebTransport session.
    ///
    /// Validate the incoming request with [ConnectRequest::new] before calling.
    /// If CONNECT arrives before the client's SETTINGS, this drives the control
    /// stream until SETTINGS arrive. Apply a handshake deadline at the caller.
    pub async fn accept(
        _request: ConnectRequest,
        mut stream: RequestStream<C::BidiStream, B>,
        mut conn: Connection<C, B>,
    ) -> Result<Self, StreamError> {
        if !stream.send_id().is_request() {
            return Err(StreamError::StreamError {
                code: Code::H3_MESSAGE_ERROR,
                reason: "expected a client-initiated bidirectional stream".into(),
            });
        }
        let shared = conn.inner.shared.clone();
        // h3 returns owned defaults until it receives SETTINGS. The first
        // control frame must be SETTINGS. Even a pending poll can install
        // them if h3 subsequently waits to send its GREASE stream.
        let config = poll_fn(|cx| {
            if let Cow::Borrowed(settings) = shared.settings() {
                return Poll::Ready(Ok(*settings));
            }
            let _ = conn
                .inner
                .poll_control(cx)
                .map_err(StreamError::ConnectionError)?;
            match shared.settings() {
                Cow::Borrowed(settings) => Poll::Ready(Ok(*settings)),
                Cow::Owned(_) => Poll::Pending,
            }
        })
        .await?;

        if !config.enable_webtransport() {
            return Err(StreamError::ConnectionError(
                conn.inner
                    .handle_connection_error(InternalConnectionError::new(
                        Code::H3_SETTINGS_ERROR,
                        "webtransport is not supported by client".to_string(),
                    )),
            ));
        }

        if !config.enable_datagram() {
            return Err(StreamError::ConnectionError(
                conn.inner
                    .handle_connection_error(InternalConnectionError::new(
                        Code::H3_SETTINGS_ERROR,
                        "datagrams are not supported by client".to_string(),
                    )),
            ));
        }

        let local = conn.inner.config.settings;
        send_acceptance(
            local.enable_webtransport(),
            local.enable_datagram(),
            local.enable_extended_connect(),
            async |response| stream.send_response(response).await,
        )
        .await?;

        let session_id = stream.send_id().into();
        Ok(Self {
            session_id,
            incoming: IncomingStreams::new(conn, session_id),
            control: Mutex::new(Control {
                stream,
                closed: None,
            }),
            close_wake: Arc::default(),
            shared,
        })
    }

    /// Set the maximum number of concurrently resolving bidirectional streams
    /// and the time budget for each first frame, including any 429 response.
    /// Defaults to 16 streams and 30 seconds. Configure before sharing the session.
    pub fn with_bi_limits(mut self, limit: NonZeroUsize, timeout: Duration) -> Self {
        self.incoming.limit = limit.get();
        self.incoming.timeout = timeout;
        self
    }

    /// Wait for CONNECT to end. All waiters see the same terminal event.
    ///
    /// Poll this alongside the incoming dispatcher to observe idle peer closure.
    /// This driver drains CONNECT DATA without interpreting capsule payloads.
    /// A peer half-close prevents new opens but leaves ordinary HTTP requests usable.
    pub async fn closed(&self) -> SessionClose {
        let mut waiter = None;
        poll_fn(|cx| {
            let wake = self.close_wake.register(&mut waiter, cx);
            let mut control = self.control.lock().unwrap();
            if let Some(reason) = control.closed {
                return Poll::Ready(reason);
            }
            let reason = match control
                .stream
                .poll_recv_data(&mut Context::from_waker(&wake))
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(Some(_))) => {
                    drop(control);
                    wake.wake();
                    return Poll::Pending;
                }
                Poll::Ready(Ok(None)) => SessionClose::EndOfStream,
                Poll::Ready(Err(StreamError::RemoteTerminate { code })) => {
                    SessionClose::Reset(code)
                }
                Poll::Ready(Err(StreamError::ConnectionError(_))) => SessionClose::ConnectionError,
                Poll::Ready(Err(_)) => SessionClose::StreamError,
            };
            control.closed = Some(reason);
            drop(control);
            wake.wake();
            Poll::Ready(reason)
        })
        .await
    }

    /// Abort this CONNECT stream locally. Existing application streams remain
    /// owned by the caller. This does not shut down the HTTP/3 connection.
    pub fn close(&self) {
        let mut control = self.control.lock().unwrap();
        if control.closed.is_none() {
            control.closed = Some(SessionClose::Local);
            control.stream.stop_sending(Code::H3_REQUEST_CANCELLED);
            control.stream.stop_stream(Code::H3_REQUEST_CANCELLED);
            drop(control);
            self.close_wake.wake_by_ref();
        }
    }

    async fn while_open<T>(
        &self,
        operation: impl Future<Output = Result<T, StreamError>>,
    ) -> Result<T, StreamError> {
        let mut closed = std::pin::pin!(self.closed());
        let mut operation = std::pin::pin!(operation);
        poll_fn(|cx| {
            if let Poll::Ready(reason) = closed.as_mut().poll(cx) {
                return Poll::Ready(Err(session_ended(reason)));
            }
            let result = operation.as_mut().poll(cx);
            if let Some(reason) = self.control.lock().unwrap().closed {
                return Poll::Ready(Err(session_ended(reason)));
            }
            result
        })
        .await
    }

    /// Sends a datagram
    ///
    /// TODO: maybe make async. `quinn` does not require an async send
    pub fn datagram_sender(&self) -> DatagramSender<C::SendDatagramHandler, B> {
        self.incoming
            .conn
            .lock()
            .unwrap()
            .get_datagram_sender(self.control.lock().unwrap().stream.send_id())
    }

    /// Access incoming streams and HTTP requests at the connection level.
    pub fn incoming(&self) -> &IncomingStreams<C, B> {
        &self.incoming
    }

    // Backends can store one pending operation per direction in an opener.
    // Each caller must retain its own opener while waiting for stream credit.
    fn opener(&self) -> C::OpenStreams {
        self.incoming.conn.lock().unwrap().inner.conn.opener()
    }

    /// Open a bidirectional stream belonging to this session.
    pub async fn open_bi(&self) -> Result<BidiStream<C::BidiStream, B>, StreamError>
    where
        C::BidiStream: SendStreamUnframed<B>,
    {
        self.while_open(async {
            let mut opener = self.opener();
            let opened = poll_fn(|cx| opener.poll_open_bidi(cx))
                .await
                .map_err(|err| self.handle_quic_stream_error(err))?;
            let mut stream = BufRecvStream::new(opened);
            let header = BidiStreamHeader::WebTransportBidi(self.session_id).into();
            write_header(header, |cx, buf| {
                stream
                    .poll_send(cx, buf)
                    .map_err(|err| self.handle_quic_stream_error(err))
            })
            .await?;
            Ok(stream)
        })
        .await
    }

    /// Open a unidirectional stream belonging to this session.
    pub async fn open_uni(&self) -> Result<SendStream<C::SendStream, B>, StreamError>
    where
        C::SendStream: SendStreamUnframed<B>,
    {
        self.while_open(async {
            let mut opener = self.opener();
            let opened = poll_fn(|cx| opener.poll_open_send(cx))
                .await
                .map_err(|err| self.handle_quic_stream_error(err))?;
            let mut stream = BufRecvStream::new(opened);
            let header = UniStreamHeader::WebTransportUni(self.session_id).into();
            write_header(header, |cx, buf| {
                stream
                    .poll_send(cx, buf)
                    .map_err(|err| self.handle_quic_stream_error(err))
            })
            .await?;
            Ok(stream)
        })
        .await
    }

    /// Returns the session id
    pub fn session_id(&self) -> SessionId {
        self.session_id
    }
}

impl<C, B> CloseStream for WebTransportSession<C, B>
where
    Connection<C, B>: HandleDatagramsExt<C, B>,
    C: quic::Connection<B> + quic_traits::DatagramConnectionExt<B>,
    B: Buf,
{
}

fn session_ended(reason: SessionClose) -> StreamError {
    StreamError::StreamError {
        code: Code::H3_REQUEST_CANCELLED,
        reason: format!("WebTransport session ended: {reason:?}"),
    }
}

async fn write_header(
    mut header: WriteBuf<&'static [u8]>,
    mut send: impl FnMut(
        &mut Context<'_>,
        &mut WriteBuf<&'static [u8]>,
    ) -> Poll<Result<usize, StreamError>>,
) -> Result<(), StreamError> {
    while header.has_remaining() {
        let previous = header.remaining();
        poll_fn(|cx| send(cx, &mut header)).await?;
        if header.remaining() == previous {
            return Err(StreamError::StreamError {
                code: Code::H3_INTERNAL_ERROR,
                reason: "WebTransport stream made no progress writing its header".into(),
            });
        }
    }
    Ok(())
}

// h3 polls incoming unidirectional streams from *both* accept paths.
// Give the transport one stable waker, even when callers are separate
// tasks. Each pending accept owns its registration, so cancellation drops
// the task reference without disturbing the other waiters.
#[derive(Default)]
struct AcceptWake(Mutex<Vec<Weak<Waker>>>);

impl AcceptWake {
    fn register(self: &Arc<Self>, slot: &mut Option<Arc<Waker>>, cx: &Context<'_>) -> Waker {
        if !slot.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
            let current = Arc::new(cx.waker().clone());
            *slot = Some(Arc::clone(&current));
            let mut waiters = self.0.lock().unwrap();
            waiters.retain(|w| w.strong_count() != 0);
            waiters.push(Arc::downgrade(&current));
        }
        Waker::from(self.clone())
    }
}

impl Wake for AcceptWake {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        // Never call a task's waker under the registration lock.
        let waiters = self.0.lock().unwrap().clone();
        for waiter in waiters.iter().filter_map(Weak::upgrade) {
            waiter.wake_by_ref();
        }
    }
}

type BiResult<C, B> = Result<Option<AcceptedBi<C, B>>, StreamError>;
type PendingBi<C, B> = Pin<Box<dyn Future<Output = BiResult<C, B>> + Send>>;

/// Connection-level dispatcher for a single WebTransport session.
/// Additional WebTransport CONNECT requests receive HTTP 429. Ordinary
/// requests are delivered to the caller along with labelled streams.
pub struct IncomingStreams<C: quic::Connection<B>, B: Buf> {
    conn: Mutex<Connection<C, B>>,
    session_id: SessionId,
    wake: Arc<AcceptWake>,
    pending: Mutex<VecDeque<PendingBi<C, B>>>,
    limit: usize,
    timeout: Duration,
}

impl<C: quic::Connection<B>, B: Buf> IncomingStreams<C, B> {
    fn new(conn: Connection<C, B>, session_id: SessionId) -> Self {
        Self {
            conn: Mutex::new(conn),
            session_id,
            wake: Arc::default(),
            pending: Mutex::default(),
            limit: 16,
            timeout: Duration::from_secs(30),
        }
    }

    /// Accept an incoming unidirectional stream from the client.
    ///
    /// Buffered streams are returned in the order h3 queued them. This
    /// does not imply a transport-level ordering between QUIC streams.
    pub fn accept_uni(&self) -> AcceptUni<'_, C, B> {
        AcceptUni {
            incoming: self,
            waiter: None,
        }
    }

    /// Accepts an incoming bidirectional stream or request.
    ///
    /// Only connection shutdown yields `Ok(None)`. A stream ending before its
    /// first frame is reset and reported as `H3_REQUEST_INCOMPLETE` by h3.
    ///
    /// Dropping this future leaves accepted streams in the dispatcher for
    /// the next caller. Polling drives all pending resolutions, in readiness
    /// order. A timeout drops just that resolver and reports H3_REQUEST_CANCELLED.
    pub async fn accept_bi(&self) -> BiResult<C, B>
    where
        C: 'static,
        C::BidiStream: Send + 'static,
        <C::BidiStream as quic::RecvStream>::Buf: Send,
        B: Send + 'static,
    {
        let mut waiter = None;
        poll_fn(|cx| {
            let waker = self.wake.register(&mut waiter, cx);
            let cx = &mut Context::from_waker(&waker);
            let mut pending = self.pending.lock().unwrap();
            // Poll each existing resolver once before admitting more work.
            for _ in 0..pending.len() {
                let mut task = pending.pop_front().unwrap();
                match task.as_mut().poll(cx) {
                    Poll::Pending => pending.push_back(task),
                    Poll::Ready(Ok(None)) => {}
                    Poll::Ready(result) => return Poll::Ready(result),
                }
            }
            for _ in 0..self.limit {
                if pending.len() >= self.limit {
                    return Poll::Pending;
                }
                let mut conn = self.conn.lock().unwrap();
                let stream = match conn.poll_accept_request_stream(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(Some(stream))) => stream,
                    Poll::Ready(result) => {
                        pending.clear();
                        return Poll::Ready(match result {
                            Err(err) if !err.is_h3_no_error() => {
                                Err(StreamError::ConnectionError(err))
                            }
                            _ => Ok(None),
                        });
                    }
                };
                let resolver = conn.create_resolver(FrameStream::new(BufRecvStream::new(stream)));
                drop(conn);
                let mut task = Box::pin(resolve_bi(resolver, self.timeout, self.session_id));
                match task.as_mut().poll(cx) {
                    Poll::Pending => pending.push_back(task),
                    Poll::Ready(Ok(None)) => {}
                    Poll::Ready(result) => return Poll::Ready(result),
                }
            }
            // A burst of immediately rejected upgrades must yield to the executor.
            if pending.len() < self.limit {
                cx.waker().wake_by_ref();
            }
            Poll::Pending
        })
        .await
    }
}

const WT_SESSION_GONE: u64 = 0x170d7b68;

async fn resolve_bi<C: quic::Connection<B>, B: Buf>(
    mut resolver: h3::server::RequestResolver<C, B>,
    timeout: Duration,
    session_id: SessionId,
) -> BiResult<C, B> {
    let mut deadline = futures_timer::Delay::new(timeout);
    let mut resolve = std::pin::pin!(async move {
        let frame = poll_fn(|cx| resolver.frame_stream.poll_next(cx)).await;
        if let Ok(Some(Frame::WebTransportStream(id))) = frame {
            let mut stream = resolver.frame_stream.into_inner();
            if id != session_id {
                quic::RecvStream::stop_sending(&mut stream, WT_SESSION_GONE);
                quic::SendStream::reset(&mut stream, WT_SESSION_GONE);
                return Ok(None);
            }
            return Ok(Some(AcceptedBi::BidiStream(id, stream)));
        }
        let (req, mut resp) = resolver.accept_with_frame(frame)?.resolve().await?;
        if ConnectRequest::matches(req.method(), req.extensions().get()) {
            let mut response = Response::new(());
            *response.status_mut() = StatusCode::TOO_MANY_REQUESTS;
            resp.send_response(response).await?;
            resp.finish().await?;
            Ok(None)
        } else {
            Ok(Some(AcceptedBi::Request(Box::new(req), resp)))
        }
    });
    poll_fn(|cx| {
        if Pin::new(&mut deadline).poll(cx).is_ready() {
            return Poll::Ready(Err(StreamError::StreamError {
                code: Code::H3_REQUEST_CANCELLED,
                reason: "timed out resolving incoming stream".into(),
            }));
        }
        resolve.as_mut().poll(cx)
    })
    .await
}

/// An accepted incoming bidirectional stream.
pub enum AcceptedBi<C: quic::Connection<B>, B: Buf> {
    /// An incoming bidirectional stream
    BidiStream(SessionId, BidiStream<C::BidiStream, B>),
    /// An incoming HTTP/3 request, passed through a webtransport session.
    ///
    /// Additional WebTransport CONNECT requests are handled by the dispatcher.
    Request(Box<Request<()>>, RequestStream<C::BidiStream, B>),
}

/// Future for [`IncomingStreams::accept_uni`]
pub struct AcceptUni<'a, C, B>
where
    C: quic::Connection<B>,
    B: Buf,
{
    incoming: &'a IncomingStreams<C, B>,
    waiter: Option<Arc<Waker>>,
}

impl<'a, C, B> Future for AcceptUni<'a, C, B>
where
    C: quic::Connection<B>,
    B: Buf,
{
    type Output = Result<Option<(SessionId, RecvStream<C::RecvStream, B>)>, ConnectionError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let waker = this.incoming.wake.register(&mut this.waiter, cx);
        let mut conn = this.incoming.conn.lock().unwrap();
        // Deliver queued work first. Polling a full queue would cause h3
        // to reject a new stream even though we are about to free a slot.
        if conn.inner.accepted_streams_mut().wt_uni_streams.is_empty()
            && let Err(err) = conn
                .inner
                .poll_accept_recv(&mut Context::from_waker(&waker))
        {
            this.waiter = None;
            return if err.is_h3_no_error() {
                Poll::Ready(Ok(None))
            } else {
                Poll::Ready(Err(err))
            };
        }

        // accept_bi can also append here. Keep h3's Vec as the only queue
        // so every buffered stream counts against the connection limit.
        let streams = &mut conn.inner.accepted_streams_mut().wt_uni_streams;
        if streams.is_empty() {
            return Poll::Pending;
        }
        let (id, mut stream) = streams.remove(0);
        if id != this.incoming.session_id {
            quic::RecvStream::stop_sending(&mut stream, WT_SESSION_GONE);
            drop(conn);
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        this.waiter = None;
        Poll::Ready(Ok(Some((id, stream))))
    }
}

#[cfg(test)]
mod tests;
