//! Provides the server side WebTransport session

use std::borrow::Cow;
use std::collections::VecDeque;
use std::future::{Future, poll_fn};
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use h3::error::connection_error_creators::CloseStream;
use h3::error::internal_error::InternalConnectionError;
use h3::error::{Code, ConnectionError, LocalError, StreamError};
use h3::ext::Protocol;
use h3::frame::FrameStream;
use h3::proto::frame::Frame;
use h3::proto::varint::VarInt;
use h3::quic::{self, OpenStreams, SendStreamUnframed, StreamId, WriteBuf};
use h3::stream::{BidiStreamHeader, BufRecvStream, UniStreamHeader};
use h3::webtransport::SessionId;
use h3::{ConnectionState, SharedState};
use h3_datagram::datagram_handler::{DatagramSender, HandleDatagramsExt};
use h3_datagram::quic_traits;
use http::{Method, Request, Response, StatusCode};

use super::stream::{BidiStream, RecvStream, SendStream};
use crate::server::{Builder, Connection, RequestResolver, RequestStream, builder};

/// Capsule type for `CLOSE_WEBTRANSPORT_SESSION`.
pub const CLOSE_WEBTRANSPORT_SESSION_TYPE: u64 = 0x2843;

/// Capsule type for `DRAIN_WEBTRANSPORT_SESSION`.
pub const DRAIN_WEBTRANSPORT_SESSION_TYPE: u64 = 0x78ae;

/// Maximum UTF-8 byte length permitted in a `CLOSE_WEBTRANSPORT_SESSION` reason phrase.
pub const MAX_CLOSE_REASON_BYTES: usize = 1024;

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
pub fn server_builder(max_buffered_uni: usize) -> Builder {
    let mut server = builder();
    server
        .enable_webtransport(true)
        .enable_extended_connect(true)
        .enable_datagram(true)
        .max_webtransport_sessions(1)
        .max_buffered_extension_streams(max_buffered_uni);
    server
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

type ConnectSendStream<C, B> =
    RequestStream<<<C as OpenStreams<B>>::BidiStream as quic::BidiStream<B>>::SendStream, B>;
type ConnectRecvStream<C, B> =
    RequestStream<<<C as OpenStreams<B>>::BidiStream as quic::BidiStream<B>>::RecvStream, B>;

struct Control<R> {
    recv_stream: R,
    is_0rtt: bool,
    sending: bool,
    pending_stop_stream: Option<Code>,
    closing: bool,
    draining: bool,
    close_capsule: Option<(u32, String)>,
    closed: Option<SessionClose>,
    parser: CapsuleParser,
}

impl<R> Control<R> {
    fn new(recv_stream: R, is_0rtt: bool) -> Self {
        Self {
            recv_stream,
            is_0rtt,
            sending: false,
            pending_stop_stream: None,
            closing: false,
            draining: false,
            close_capsule: None,
            closed: None,
            parser: CapsuleParser::default(),
        }
    }
}

/// WebTransport session driver.
///
/// Maintains the session using the underlying HTTP/3 connection.
///
/// Similar to [`crate::server::Connection`] it is generic over the QUIC implementation and Buffer.
pub struct WebTransportSession<C, B>
where
    C: quic::Connection<B> + quic_traits::DatagramConnectionExt<B>,
    C::BidiStream: quic::BidiStream<B>,
    Connection<C, B>: HandleDatagramsExt<C, B>,
    B: Buf,
{
    // See: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3/#section-2-3
    session_id: SessionId,
    connect_id: StreamId,
    /// The underlying HTTP/3 connection
    incoming: IncomingStreams<C, B>,
    control: Mutex<Control<ConnectRecvStream<C, B>>>,
    control_send: Mutex<Option<ConnectSendStream<C, B>>>,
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
    C::BidiStream: quic::BidiStream<B>,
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
    C::BidiStream: quic::BidiStream<B>,
    B: Buf,
{
    /// Split the session into the underlying connection and stream. This drops
    /// any pending first-frame resolutions or upgrade rejections.
    #[allow(clippy::type_complexity)]
    pub fn split(self) -> (Mutex<Connection<C, B>>, RequestStream<C::BidiStream, B>)
    where
        <C::BidiStream as quic::BidiStream<B>>::SendStream: Send + 'static,
        <C::BidiStream as quic::BidiStream<B>>::RecvStream: Send + 'static,
        B: Send + 'static,
    {
        let WebTransportSession {
            incoming,
            control,
            control_send,
            shared,
            ..
        } = self;

        let control = control.into_inner().unwrap_or_else(PoisonError::into_inner);
        let send_stream = control_send
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner)
            .expect("exclusive ownership of WebTransportSession implies no active capsule send");
        let stream = RequestStream::from_split_halves(
            shared,
            send_stream,
            control.recv_stream,
            control.is_0rtt,
        );
        (incoming.conn, stream)
    }

    /// Accepts a *CONNECT* request for establishing a WebTransport session.
    ///
    /// Validate the incoming request with [`ConnectRequest::from_request`] or
    /// [`ConnectRequest::new`] before calling. If `CONNECT` arrives before the
    /// client's `SETTINGS`, this drives the control stream until `SETTINGS`
    /// arrive without an establishment deadline.
    ///
    /// Prefer [`Self::accept_with_timeout`] or [`Self::accept_until`] to bound
    /// the establishment handshake so a peer that withholds `SETTINGS` is
    /// closed with [`Code::H3_SETTINGS_ERROR`] instead of stalling the task.
    pub async fn accept(
        request: ConnectRequest,
        stream: RequestStream<C::BidiStream, B>,
        conn: Connection<C, B>,
    ) -> Result<Self, StreamError>
    where
        C::BidiStream: quic::Is0rtt,
    {
        Self::accept_with_timeout(request, stream, conn, None).await
    }

    /// Accepts a *CONNECT* request for establishing a WebTransport session,
    /// enforcing an optional establishment `timeout`.
    ///
    /// The `timeout` bounds the entire session-establishment handshake:
    /// waiting for the peer's HTTP/3 `SETTINGS` frame on the control stream
    /// and sending the `200 OK` acceptance response headers on the `CONNECT`
    /// stream.
    ///
    /// - If `timeout` is `None`, waits without a deadline (equivalent to [`Self::accept`]).
    /// - If `timeout` elapses before peer `SETTINGS` arrive, closes the HTTP/3 connection with
    ///   [`Code::H3_SETTINGS_ERROR`] and returns [`StreamError::ConnectionError`].
    /// - If `timeout` elapses while sending the `200 OK` acceptance response after valid `SETTINGS`
    ///   have arrived, aborts the `CONNECT` stream with [`Code::H3_REQUEST_CANCELLED`].
    ///
    /// Once establishment completes and `Ok(session)` is returned, the timer
    /// is dropped and does not affect subsequent WebTransport streams,
    /// capsules, or datagrams.
    pub async fn accept_with_timeout(
        request: ConnectRequest,
        stream: RequestStream<C::BidiStream, B>,
        conn: Connection<C, B>,
        timeout: Option<Duration>,
    ) -> Result<Self, StreamError>
    where
        C::BidiStream: quic::Is0rtt,
    {
        Self::accept_until(request, stream, conn, OptionalDelay::new(timeout)).await
    }

    /// Accepts a *CONNECT* request for establishing a WebTransport session,
    /// aborting establishment if `deadline` resolves before handshake
    /// completion.
    ///
    /// This runtime-agnostic variant accepts any timer or cancellation future
    /// (for example, `tokio::time::sleep` or `tokio::time::sleep_until`).
    ///
    /// - If `deadline` resolves while waiting for peer `SETTINGS`, closes the HTTP/3 connection
    ///   with [`Code::H3_SETTINGS_ERROR`] and returns [`StreamError::ConnectionError`].
    /// - If `deadline` resolves while sending the `200 OK` acceptance response after valid
    ///   `SETTINGS` have arrived, aborts the `CONNECT` stream with [`Code::H3_REQUEST_CANCELLED`].
    pub async fn accept_until(
        _request: ConnectRequest,
        mut stream: RequestStream<C::BidiStream, B>,
        mut conn: Connection<C, B>,
        deadline: impl Future<Output = ()>,
    ) -> Result<Self, StreamError>
    where
        C::BidiStream: quic::Is0rtt,
    {
        let connect_id = stream.send_id();
        if !connect_id.is_request() {
            return Err(StreamError::StreamError {
                code: Code::H3_MESSAGE_ERROR,
                reason: "expected a client-initiated bidirectional stream".into(),
            });
        }
        let mut deadline = std::pin::pin!(deadline);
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
            if let Cow::Borrowed(settings) = shared.settings() {
                return Poll::Ready(Ok(*settings));
            }
            if deadline.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Err(StreamError::ConnectionError(
                    conn.inner
                        .handle_connection_error(InternalConnectionError::new(
                            Code::H3_SETTINGS_ERROR,
                            "timed out waiting for client SETTINGS".to_string(),
                        )),
                )));
            }
            Poll::Pending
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
        let acceptance = {
            let mut accept_fut = std::pin::pin!(send_acceptance(
                local.enable_webtransport(),
                local.enable_datagram(),
                local.enable_extended_connect(),
                async |response| stream.send_response(response).await,
            ));
            poll_fn(|cx| match accept_fut.as_mut().poll(cx) {
                Poll::Ready(result) => Poll::Ready(Some(result)),
                Poll::Pending => {
                    if deadline.as_mut().poll(cx).is_ready() {
                        Poll::Ready(None)
                    } else {
                        Poll::Pending
                    }
                }
            })
            .await
        };
        match acceptance {
            Some(Ok(())) => {}
            Some(Err(err)) => return Err(err),
            None => {
                stream.stop_sending(Code::H3_REQUEST_CANCELLED);
                stream.stop_stream(Code::H3_REQUEST_CANCELLED);
                return Err(StreamError::StreamError {
                    code: Code::H3_REQUEST_CANCELLED,
                    reason: "timed out sending WebTransport acceptance response".into(),
                });
            }
        }

        let is_0rtt = stream.is_0rtt();
        let (send_stream, recv_stream) = stream.split();
        let session_id = connect_id.into();
        Ok(Self {
            session_id,
            connect_id,
            incoming: IncomingStreams::new(conn, session_id, shared.clone()),
            control: Mutex::new(Control::new(recv_stream, is_0rtt)),
            control_send: Mutex::new(Some(send_stream)),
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
    /// Incrementally parses `DRAIN_WEBTRANSPORT_SESSION` (`0x78ae`) and bounded
    /// `CLOSE_WEBTRANSPORT_SESSION` (`0x2843`, reason up to [`MAX_CLOSE_REASON_BYTES`])
    /// capsules across HTTP/3 `DATA` frames while streaming-skipping unknown capsules
    /// per RFC 9297 Section 3.2. Malformed or truncated capsules terminate the CONNECT
    /// stream with [`Code::H3_MESSAGE_ERROR`] and resolve to [`SessionClose::StreamError`].
    pub async fn closed(&self) -> SessionClose {
        let mut waiter = None;
        poll_fn(|cx| self.poll_control_recv(&mut waiter, cx)).await
    }

    /// Returns `true` if a `DRAIN_WEBTRANSPORT_SESSION` capsule has been received
    /// from the peer or sent locally via [`Self::drain_session`].
    pub fn is_draining(&self) -> bool {
        match self.control.lock() {
            Ok(control) => control.draining,
            Err(poisoned) => poisoned.into_inner().draining,
        }
    }

    /// Wait until a `DRAIN_WEBTRANSPORT_SESSION` capsule is observed (`true`),
    /// or return `false` if the session closes first without draining.
    pub async fn draining(&self) -> bool {
        let mut waiter = None;
        poll_fn(|cx| {
            if self.is_draining() {
                return Poll::Ready(true);
            }
            match self.poll_control_recv(&mut waiter, cx) {
                Poll::Ready(_) => Poll::Ready(self.is_draining()),
                Poll::Pending => {
                    if self.is_draining() {
                        Poll::Ready(true)
                    } else {
                        Poll::Pending
                    }
                }
            }
        })
        .await
    }

    /// Returns the `(code, reason)` received in a valid peer `CLOSE_WEBTRANSPORT_SESSION`
    /// capsule after the CONNECT request body has cleanly ended.
    pub fn last_close_capsule(&self) -> Option<(u32, String)> {
        match self.control.lock() {
            Ok(control) => control.close_capsule.clone(),
            Err(_) => None,
        }
    }

    fn stop_send_if_idle(&self, code: Code) {
        let mut send_guard = match self.control_send.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(send_stream) = send_guard.as_mut() {
            send_stream.stop_stream(code);
        }
    }

    fn poll_control_recv(
        &self,
        waiter: &mut Option<Arc<Waker>>,
        cx: &mut Context<'_>,
    ) -> Poll<SessionClose> {
        let wake = self.close_wake.register(waiter, cx);
        let mut stop_send = None;
        let mut control = match self.control.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                let mut guard = poisoned.into_inner();
                let reason = match guard.closed {
                    Some(reason) => reason,
                    None => {
                        guard.recv_stream.stop_sending(Code::H3_INTERNAL_ERROR);
                        guard
                            .pending_stop_stream
                            .get_or_insert(Code::H3_INTERNAL_ERROR);
                        stop_send = Some(Code::H3_INTERNAL_ERROR);
                        guard.closed = Some(SessionClose::StreamError);
                        SessionClose::StreamError
                    }
                };
                drop(guard);
                if let Some(code) = stop_send {
                    self.stop_send_if_idle(code);
                }
                wake.wake();
                return Poll::Ready(reason);
            }
        };
        if let Some(reason) = control.closed {
            return Poll::Ready(reason);
        }

        let mut saw_drain = false;
        let mut newly_draining = false;
        let mut steps = 32usize;
        let outcome = loop {
            if steps == 0 {
                if newly_draining {
                    drop(control);
                    wake.wake();
                } else {
                    drop(control);
                }
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            steps -= 1;

            match control
                .recv_stream
                .poll_recv_data(&mut Context::from_waker(&wake))
            {
                Poll::Pending => {
                    if newly_draining {
                        drop(control);
                        wake.wake();
                    }
                    return Poll::Pending;
                }
                Poll::Ready(Ok(Some(mut chunk))) => {
                    match control.parser.feed(&mut chunk, &mut saw_drain) {
                        Ok(()) => {
                            if saw_drain && !control.draining {
                                control.draining = true;
                                newly_draining = true;
                            }
                        }
                        Err(()) => {
                            control.recv_stream.stop_sending(Code::H3_MESSAGE_ERROR);
                            control
                                .pending_stop_stream
                                .get_or_insert(Code::H3_MESSAGE_ERROR);
                            stop_send = Some(Code::H3_MESSAGE_ERROR);
                            break SessionClose::StreamError;
                        }
                    }
                }
                Poll::Ready(Ok(None)) => {
                    break match control.parser.finish() {
                        Ok(close_capsule) => {
                            control.close_capsule = close_capsule;
                            SessionClose::EndOfStream
                        }
                        Err(()) => {
                            control.recv_stream.stop_sending(Code::H3_MESSAGE_ERROR);
                            control
                                .pending_stop_stream
                                .get_or_insert(Code::H3_MESSAGE_ERROR);
                            stop_send = Some(Code::H3_MESSAGE_ERROR);
                            SessionClose::StreamError
                        }
                    };
                }
                Poll::Ready(Err(StreamError::RemoteTerminate { code })) => {
                    break SessionClose::Reset(code);
                }
                Poll::Ready(Err(StreamError::ConnectionError(_))) => {
                    break SessionClose::ConnectionError;
                }
                Poll::Ready(Err(_)) => break SessionClose::StreamError,
            }
        };

        if saw_drain {
            control.draining = true;
        }
        control.closed = Some(outcome);
        drop(control);
        if let Some(code) = stop_send {
            self.stop_send_if_idle(code);
        }
        wake.wake();
        Poll::Ready(outcome)
    }

    /// Send a `DRAIN_WEBTRANSPORT_SESSION` (`0x78ae`) capsule on the CONNECT stream,
    /// requesting that the peer gracefully drain the session without closing it yet.
    pub async fn drain_session(&self) -> Result<(), StreamError>
    where
        B: From<Bytes>,
    {
        let payload = encode_drain_capsule();
        self.send_capsule_frame(B::from(payload), false).await
    }

    /// Send a `CLOSE_WEBTRANSPORT_SESSION` (`0x2843`) capsule on the CONNECT stream
    /// and finish the response body cleanly.
    ///
    /// Returns an [`Code::H3_MESSAGE_ERROR`] [`StreamError`] without modifying the
    /// stream if `reason` exceeds [`MAX_CLOSE_REASON_BYTES`] (1024 bytes).
    pub async fn close_session(&self, code: u32, reason: &str) -> Result<(), StreamError>
    where
        B: From<Bytes>,
    {
        let payload = encode_close_capsule(code, reason)?;
        self.send_capsule_frame(B::from(payload), true).await
    }

    async fn send_capsule_frame(&self, frame_data: B, finish: bool) -> Result<(), StreamError> {
        let mut waiter = None;
        let mut guard = poll_fn(|cx| {
            let _ = self.close_wake.register(&mut waiter, cx);
            let mut control = self.control.lock().map_err(|_| poisoned_stream_error())?;
            if let Some(reason) = control.closed {
                return Poll::Ready(Err(session_ended(reason)));
            }
            if control.closing {
                return Poll::Ready(Err(session_ended(SessionClose::Local)));
            }
            if control.sending {
                return Poll::Pending;
            }
            control.sending = true;
            let mut should_wake = false;
            if finish {
                control.closing = true;
                should_wake = true;
            } else if !control.draining {
                control.draining = true;
                should_wake = true;
            }
            drop(control);

            let send_stream = match self.control_send.lock() {
                Ok(mut guard) => guard.take(),
                Err(_) => None,
            };
            let Some(send_stream) = send_stream else {
                if let Ok(mut control) = self.control.lock() {
                    if finish && control.closed.is_none() {
                        control.closed = Some(SessionClose::StreamError);
                    }
                    control.sending = false;
                }
                self.close_wake.wake_by_ref();
                return Poll::Ready(Err(poisoned_stream_error()));
            };
            let guard = RestoreControlSend {
                session: self,
                stream: Some(send_stream),
                is_close: finish,
                completed: false,
            };
            if should_wake {
                self.close_wake.wake_by_ref();
            }
            Poll::Ready(Ok(guard))
        })
        .await?;

        let result = {
            let stream = guard.stream.as_mut().expect("send stream checked out");
            let mut send_fut = std::pin::pin!(async {
                stream.send_data(frame_data).await?;
                if finish {
                    stream.finish().await?;
                }
                Ok::<(), StreamError>(())
            });
            let mut recv_waiter = None;
            poll_fn(|cx| {
                if let Poll::Ready(reason) = self.poll_control_recv(&mut recv_waiter, cx) {
                    return Poll::Ready(Err(session_ended(reason)));
                }
                send_fut.as_mut().poll(cx)
            })
            .await
        };

        if result.is_ok() {
            guard.completed = true;
        }
        drop(guard);
        result
    }

    /// Abort this CONNECT stream locally. Existing application streams remain
    /// owned by the caller. This does not shut down the HTTP/3 connection.
    pub fn close(&self) {
        let mut should_stop_send = false;
        {
            let mut control = match self.control.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            if control.closed.is_none() {
                control.closed = Some(SessionClose::Local);
                control.recv_stream.stop_sending(Code::H3_REQUEST_CANCELLED);
                control
                    .pending_stop_stream
                    .get_or_insert(Code::H3_REQUEST_CANCELLED);
                should_stop_send = true;
            }
        }
        if should_stop_send {
            self.stop_send_if_idle(Code::H3_REQUEST_CANCELLED);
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
            match self.control.lock() {
                Ok(control) => {
                    if let Some(reason) = control.closed {
                        return Poll::Ready(Err(session_ended(reason)));
                    }
                    if control.closing {
                        return Poll::Ready(Err(session_ended(SessionClose::Local)));
                    }
                }
                Err(_) => return Poll::Ready(Err(poisoned_stream_error())),
            }
            let result = operation.as_mut().poll(cx);
            match self.control.lock() {
                Ok(control) => {
                    if let Some(reason) = control.closed {
                        return Poll::Ready(Err(session_ended(reason)));
                    }
                    if control.closing {
                        return Poll::Ready(Err(session_ended(SessionClose::Local)));
                    }
                }
                Err(_) => return Poll::Ready(Err(poisoned_stream_error())),
            }
            result
        })
        .await
    }

    /// Sends a datagram
    ///
    /// TODO: maybe make async. `quinn` does not require an async send
    pub fn datagram_sender(&self) -> DatagramSender<C::SendDatagramHandler, B> {
        match self.incoming.conn.lock() {
            Ok(conn) => conn.get_datagram_sender(self.connect_id),
            Err(poisoned) => {
                self.incoming.mark_connection_poisoned();
                poisoned.into_inner().get_datagram_sender(self.connect_id)
            }
        }
    }

    /// Access incoming streams and HTTP requests at the connection level.
    pub fn incoming(&self) -> &IncomingStreams<C, B> {
        &self.incoming
    }

    // Backends can store one pending operation per direction in an opener.
    // Each caller must retain its own opener while waiting for stream credit.
    fn opener(&self) -> Result<C::OpenStreams, StreamError> {
        let conn =
            self.incoming.conn.lock().map_err(|_| {
                StreamError::ConnectionError(self.incoming.mark_connection_poisoned())
            })?;
        Ok(conn.inner.conn.inner.opener())
    }

    /// Open a bidirectional stream belonging to this session.
    pub async fn open_bi(&self) -> Result<BidiStream<C::BidiStream, B>, StreamError>
    where
        C::BidiStream: SendStreamUnframed<B>,
    {
        self.while_open(async {
            let mut opener = self.opener()?;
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
            let mut opener = self.opener()?;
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

struct RestoreControlSend<'a, C, B>
where
    C: quic::Connection<B> + quic_traits::DatagramConnectionExt<B>,
    C::BidiStream: quic::BidiStream<B>,
    Connection<C, B>: HandleDatagramsExt<C, B>,
    B: Buf,
{
    session: &'a WebTransportSession<C, B>,
    stream: Option<ConnectSendStream<C, B>>,
    is_close: bool,
    completed: bool,
}

impl<C, B> Drop for RestoreControlSend<'_, C, B>
where
    C: quic::Connection<B> + quic_traits::DatagramConnectionExt<B>,
    C::BidiStream: quic::BidiStream<B>,
    Connection<C, B>: HandleDatagramsExt<C, B>,
    B: Buf,
{
    fn drop(&mut self) {
        let Some(mut send_stream) = self.stream.take() else {
            return;
        };

        let finish_close = self.is_close && self.completed;
        let aborted_write = !self.completed;

        // Check for a pending stop code while `control.sending` still prevents
        // concurrent senders from checking out `control_send`. Any cancelled or
        // failed capsule write must reset the CONNECT send half so a partially
        // written DATA frame or un-FIN'd CLOSE capsule cannot be followed by
        // trailing capsules.
        let pre_restore_stop = if finish_close {
            None
        } else {
            let mut control = match self.session.control.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            if let Some(code) = control.pending_stop_stream.take() {
                Some(code)
            } else if aborted_write || control.closed.is_some() {
                Some(Code::H3_REQUEST_CANCELLED)
            } else {
                None
            }
        };
        if let Some(code) = pre_restore_stop {
            send_stream.stop_stream(code);
        }

        // Restore the send half before clearing `control.sending` so a concurrent
        // caller or subsequent `split()` never observes an empty slot.
        {
            let mut send_guard = match self.session.control_send.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            *send_guard = Some(send_stream);
        }

        let post_restore_stop = {
            let mut control = match self.session.control.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            let post_stop = if finish_close {
                control.recv_stream.stop_sending(Code::H3_NO_ERROR);
                if control.closed.is_none() {
                    control.closed = Some(SessionClose::Local);
                }
                control.pending_stop_stream = None;
                None
            } else if aborted_write {
                if control.closed.is_none() {
                    control.recv_stream.stop_sending(Code::H3_REQUEST_CANCELLED);
                    control.closed = Some(SessionClose::Local);
                }
                control.pending_stop_stream = None;
                None
            } else if pre_restore_stop.is_none() {
                if let Some(code) = control.pending_stop_stream.take() {
                    Some(code)
                } else if control.closed.is_some() {
                    Some(Code::H3_REQUEST_CANCELLED)
                } else {
                    None
                }
            } else {
                control.pending_stop_stream = None;
                None
            };
            control.sending = false;
            post_stop
        };
        if let Some(code) = post_restore_stop {
            self.session.stop_send_if_idle(code);
        }
        self.session.close_wake.wake_by_ref();
    }
}

impl<C, B> CloseStream for WebTransportSession<C, B>
where
    Connection<C, B>: HandleDatagramsExt<C, B>,
    C: quic::Connection<B> + quic_traits::DatagramConnectionExt<B>,
    C::BidiStream: quic::BidiStream<B>,
    B: Buf,
{
}

enum OptionalDelay {
    Pending,
    Elapsed,
    Timer(futures_timer::Delay),
}

impl OptionalDelay {
    fn new(timeout: Option<Duration>) -> Self {
        match timeout {
            None => Self::Pending,
            Some(duration) if duration.is_zero() => Self::Elapsed,
            Some(duration) => Self::Timer(futures_timer::Delay::new(duration)),
        }
    }
}

impl Future for OptionalDelay {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        match self.get_mut() {
            Self::Pending => Poll::Pending,
            Self::Elapsed => Poll::Ready(()),
            Self::Timer(delay) => Pin::new(delay).poll(cx),
        }
    }
}

fn session_ended(reason: SessionClose) -> StreamError {
    StreamError::StreamError {
        code: Code::H3_REQUEST_CANCELLED,
        reason: format!("WebTransport session ended: {reason:?}"),
    }
}

fn poisoned_stream_error() -> StreamError {
    StreamError::StreamError {
        code: Code::H3_INTERNAL_ERROR,
        reason: "WebTransport session state poisoned".into(),
    }
}

fn poisoned_connection_error() -> InternalConnectionError {
    InternalConnectionError::new(
        Code::H3_INTERNAL_ERROR,
        "HTTP/3 connection state poisoned".to_string(),
    )
}

fn encode_drain_capsule() -> Bytes {
    let mut buf = BytesMut::with_capacity(8);
    VarInt::try_from(DRAIN_WEBTRANSPORT_SESSION_TYPE)
        .expect("static capsule type fits in VarInt")
        .encode(&mut buf);
    VarInt::from_u32(0).encode(&mut buf);
    buf.freeze()
}

fn encode_close_capsule(code: u32, reason: &str) -> Result<Bytes, StreamError> {
    if reason.len() > MAX_CLOSE_REASON_BYTES {
        return Err(StreamError::StreamError {
            code: Code::H3_MESSAGE_ERROR,
            reason: format!(
                "WebTransport close reason length {} exceeds {} bytes",
                reason.len(),
                MAX_CLOSE_REASON_BYTES
            ),
        });
    }
    let payload_len = 4 + reason.len();
    let mut buf = BytesMut::with_capacity(16 + payload_len);
    VarInt::try_from(CLOSE_WEBTRANSPORT_SESSION_TYPE)
        .expect("static capsule type fits in VarInt")
        .encode(&mut buf);
    VarInt::try_from(payload_len)
        .expect("bounded close payload fits in VarInt")
        .encode(&mut buf);
    buf.put_u32(code);
    buf.put_slice(reason.as_bytes());
    Ok(buf.freeze())
}

struct CapsuleParser {
    state: CapsuleState,
    pending_close: Option<(u32, String)>,
}

impl Default for CapsuleParser {
    fn default() -> Self {
        Self {
            state: CapsuleState::ReadType {
                buf: [0; VarInt::MAX_SIZE],
                len: 0,
            },
            pending_close: None,
        }
    }
}

enum CapsuleState {
    ReadType {
        buf: [u8; VarInt::MAX_SIZE],
        len: usize,
    },
    ReadLen {
        capsule_type: u64,
        buf: [u8; VarInt::MAX_SIZE],
        len: usize,
    },
    ReadClosePayload {
        payload: Vec<u8>,
        expected: usize,
    },
    SkipUnknown {
        remaining: u64,
    },
    AfterClose,
}

impl CapsuleParser {
    fn feed<D: Buf>(&mut self, data: &mut D, saw_drain: &mut bool) -> Result<(), ()> {
        while data.has_remaining() {
            match &mut self.state {
                CapsuleState::ReadType { buf, len } => {
                    if let Some(capsule_type) = feed_varint(data, buf, len) {
                        self.state = CapsuleState::ReadLen {
                            capsule_type,
                            buf: [0; VarInt::MAX_SIZE],
                            len: 0,
                        };
                    }
                }
                CapsuleState::ReadLen {
                    capsule_type,
                    buf,
                    len,
                } => {
                    let ty = *capsule_type;
                    if let Some(capsule_len) = feed_varint(data, buf, len) {
                        match ty {
                            DRAIN_WEBTRANSPORT_SESSION_TYPE => {
                                if capsule_len != 0 {
                                    return Err(());
                                }
                                *saw_drain = true;
                                self.state = CapsuleState::ReadType {
                                    buf: [0; VarInt::MAX_SIZE],
                                    len: 0,
                                };
                            }
                            CLOSE_WEBTRANSPORT_SESSION_TYPE => {
                                let max_len = 4 + MAX_CLOSE_REASON_BYTES as u64;
                                if !(4..=max_len).contains(&capsule_len) {
                                    return Err(());
                                }
                                let expected = capsule_len as usize;
                                self.state = CapsuleState::ReadClosePayload {
                                    payload: Vec::with_capacity(expected),
                                    expected,
                                };
                            }
                            _ => {
                                if capsule_len == 0 {
                                    self.state = CapsuleState::ReadType {
                                        buf: [0; VarInt::MAX_SIZE],
                                        len: 0,
                                    };
                                } else {
                                    self.state = CapsuleState::SkipUnknown {
                                        remaining: capsule_len,
                                    };
                                }
                            }
                        }
                    }
                }
                CapsuleState::ReadClosePayload { payload, expected } => {
                    while payload.len() < *expected && data.has_remaining() {
                        let chunk = data.chunk();
                        if chunk.is_empty() {
                            break;
                        }
                        let take = (*expected - payload.len()).min(chunk.len());
                        payload.extend_from_slice(&chunk[..take]);
                        data.advance(take);
                    }
                    if payload.len() == *expected {
                        let code =
                            u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                        let reason = std::str::from_utf8(&payload[4..])
                            .map_err(|_| ())?
                            .to_owned();
                        self.pending_close = Some((code, reason));
                        self.state = CapsuleState::AfterClose;
                    }
                }
                CapsuleState::SkipUnknown { remaining } => {
                    let step = (*remaining).min(data.remaining() as u64);
                    data.advance(step as usize);
                    *remaining -= step;
                    if *remaining == 0 {
                        self.state = CapsuleState::ReadType {
                            buf: [0; VarInt::MAX_SIZE],
                            len: 0,
                        };
                    }
                }
                CapsuleState::AfterClose => {
                    // draft-ietf-webtrans-http3: no bytes may follow CLOSE_WEBTRANSPORT_SESSION.
                    self.pending_close = None;
                    return Err(());
                }
            }
        }
        Ok(())
    }

    fn finish(&mut self) -> Result<Option<(u32, String)>, ()> {
        match self.state {
            CapsuleState::ReadType { len: 0, .. } => Ok(None),
            CapsuleState::AfterClose => Ok(self.pending_close.take()),
            _ => {
                self.pending_close = None;
                Err(())
            }
        }
    }
}

fn feed_varint<D: Buf>(
    data: &mut D,
    buf: &mut [u8; VarInt::MAX_SIZE],
    len: &mut usize,
) -> Option<u64> {
    if *len == 0 && data.has_remaining() {
        buf[0] = data.get_u8();
        *len = 1;
    }
    if *len == 0 {
        return None;
    }
    let target = VarInt::encoded_size(buf[0]);
    while *len < target && data.has_remaining() {
        let chunk = data.chunk();
        if chunk.is_empty() {
            break;
        }
        let take = (target - *len).min(chunk.len());
        buf[*len..*len + take].copy_from_slice(&chunk[..take]);
        data.advance(take);
        *len += take;
    }
    if *len == target {
        let mut slice = &buf[..target];
        Some(
            VarInt::decode(&mut slice)
                .expect("complete RFC 9000 varint slice must decode")
                .into_inner(),
        )
    } else {
        None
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
            let mut waiters = self.0.lock().unwrap_or_else(PoisonError::into_inner);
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
        let waiters = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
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
    shared: Arc<SharedState>,
    session_id: SessionId,
    wake: Arc<AcceptWake>,
    pending: Mutex<VecDeque<PendingBi<C, B>>>,
    limit: usize,
    timeout: Duration,
}

impl<C: quic::Connection<B>, B: Buf> IncomingStreams<C, B> {
    fn new(conn: Connection<C, B>, session_id: SessionId, shared: Arc<SharedState>) -> Self {
        Self {
            conn: Mutex::new(conn),
            shared,
            session_id,
            wake: Arc::default(),
            pending: Mutex::default(),
            limit: 16,
            timeout: Duration::from_secs(30),
        }
    }

    pub(crate) fn mark_connection_poisoned(&self) -> ConnectionError {
        let internal = poisoned_connection_error();
        let _ = self.shared.set_conn_error_and_wake(internal.clone());
        ConnectionError::Local {
            error: LocalError::from(internal),
        }
    }

    /// Accept an incoming unidirectional stream from the client.
    ///
    /// Buffered streams are returned in FIFO arrival order. This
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
            let mut pending = match self.pending.lock() {
                Ok(guard) => guard,
                Err(poisoned) => {
                    poisoned.into_inner().clear();
                    return Poll::Ready(Err(StreamError::ConnectionError(
                        self.mark_connection_poisoned(),
                    )));
                }
            };
            // Poll each existing resolver once before admitting more work.
            for _ in 0..pending.len() {
                let Some(mut task) = pending.pop_front() else {
                    break;
                };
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
                let Ok(mut conn) = self.conn.lock() else {
                    pending.clear();
                    return Poll::Ready(Err(StreamError::ConnectionError(
                        self.mark_connection_poisoned(),
                    )));
                };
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
    mut resolver: RequestResolver<C, B>,
    timeout: Duration,
    session_id: SessionId,
) -> BiResult<C, B> {
    let mut deadline = futures_timer::Delay::new(timeout);
    let mut resolve = std::pin::pin!(async move {
        let frame = poll_fn(|cx| resolver.inner.frame_stream.poll_next(cx)).await;
        if let Ok(Some(Frame::WebTransportStream(id))) = frame {
            let mut stream = resolver.inner.frame_stream.into_inner();
            if id != session_id {
                quic::RecvStream::stop_sending(&mut stream, WT_SESSION_GONE);
                quic::SendStream::reset(&mut stream, WT_SESSION_GONE);
                return Ok(None);
            }
            return Ok(Some(AcceptedBi::BidiStream(id, stream)));
        }
        let (req, mut resp) = resolver.inner.accept_with_frame(frame)?.resolve().await?;
        if ConnectRequest::matches(req.method(), req.extensions().get()) {
            let mut response = Response::new(());
            *response.status_mut() = StatusCode::TOO_MANY_REQUESTS;
            resp.send_response(response).await?;
            resp.finish().await?;
            Ok(None)
        } else {
            Ok(Some(AcceptedBi::Request(
                Box::new(req),
                RequestStream::from_h3(resp),
            )))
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
        let Ok(mut conn) = this.incoming.conn.lock() else {
            this.waiter = None;
            return Poll::Ready(Err(this.incoming.mark_connection_poisoned()));
        };
        // Deliver queued work first. Polling a full queue would reject a new
        // stream on the transport even though we are about to free a slot.
        if conn.wt_uni_streams().is_empty()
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

        // accept_bi can also append here. Keep the connection's VecDeque as the
        // single FIFO queue so every buffered stream counts against the limit.
        let Some((id, mut stream)) = conn.wt_uni_streams_mut().pop_front() else {
            return Poll::Pending;
        };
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
