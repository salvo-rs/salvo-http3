//! Provides the server side WebTransport session

use std::borrow::Cow;
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, Wake, Waker};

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
use h3_datagram::datagram_handler::{DatagramReader, DatagramSender, HandleDatagramsExt};
use h3_datagram::quic_traits;
use http::{Method, Request, Response, StatusCode};

use super::stream::{BidiStream, RecvStream, SendStream};

/// A checked WebTransport CONNECT request. Construct it before giving up
/// ownership of the connection and request stream.
#[derive(Debug)]
pub struct ConnectRequest(());

impl ConnectRequest {
    /// Check the method and the HTTP/3 extended CONNECT protocol.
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
    connect_stream: RequestStream<C::BidiStream, B>,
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
    /// Split the session into the underlying connection and stream.
    #[allow(clippy::type_complexity)]
    pub fn split(self) -> (Mutex<Connection<C, B>>, RequestStream<C::BidiStream, B>) {
        let WebTransportSession {
            incoming,
            connect_stream,
            ..
        } = self;

        (incoming.conn, connect_stream)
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
            incoming: IncomingStreams::new(conn),
            connect_stream: stream,
            shared,
        })
    }

    /// Receive a datagram from the client
    pub fn datagram_reader(&self) -> DatagramReader<C::RecvDatagramHandler> {
        self.incoming.conn.lock().unwrap().get_datagram_reader()
    }

    /// Sends a datagram
    ///
    /// TODO: maybe make async. `quinn` does not require an async send
    pub fn datagram_sender(&self) -> DatagramSender<C::SendDatagramHandler, B> {
        self.incoming
            .conn
            .lock()
            .unwrap()
            .get_datagram_sender(self.connect_stream.send_id())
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
    }

    /// Open a unidirectional stream belonging to this session.
    pub async fn open_uni(&self) -> Result<SendStream<C::SendStream, B>, StreamError>
    where
        C::SendStream: SendStreamUnframed<B>,
    {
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
            let mut waiters = self.0.lock().unwrap();
            waiters.retain(|w| w.strong_count() != 0);
            waiters.push(Arc::downgrade(&current));
            drop(waiters);
            *slot = Some(current);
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

/// Connection-level dispatcher for a single WebTransport session.
/// Additional WebTransport CONNECT requests receive HTTP 429. Ordinary
/// requests are delivered to the caller along with labelled streams.
pub struct IncomingStreams<C: quic::Connection<B>, B: Buf> {
    conn: Mutex<Connection<C, B>>,
    wake: Arc<AcceptWake>,
}

impl<C: quic::Connection<B>, B: Buf> IncomingStreams<C, B> {
    fn new(conn: Connection<C, B>) -> Self {
        Self {
            conn: Mutex::new(conn),
            wake: Arc::default(),
        }
    }

    /// Accept an incoming unidirectional stream from the client.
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
    pub async fn accept_bi(&self) -> Result<Option<AcceptedBi<C, B>>, StreamError> {
        loop {
            let stream = {
                let mut waiter = None;
                poll_fn(|cx| {
                    let waker = self.wake.register(&mut waiter, cx);
                    let mut conn = self.conn.lock().unwrap();
                    conn.poll_accept_request_stream(&mut Context::from_waker(&waker))
                })
                .await
            };

            let stream = match stream {
                Ok(Some(s)) => FrameStream::new(BufRecvStream::new(s)),
                Ok(None) => return Ok(None),
                Err(err) if err.is_h3_no_error() => return Ok(None),
                Err(err) => return Err(StreamError::ConnectionError(err)),
            };

            let mut resolver = { self.conn.lock().unwrap().create_resolver(stream) };
            // Read the first frame.
            //
            // This will determine if it is a webtransport bi-stream or a request stream
            let frame = poll_fn(|cx| resolver.frame_stream.poll_next(cx)).await;

            match frame {
                Ok(Some(Frame::WebTransportStream(session_id))) => {
                    let stream = resolver.frame_stream.into_inner();
                    return Ok(Some(AcceptedBi::BidiStream(session_id, stream)));
                }
                // Make the underlying HTTP/3 connection handle the rest
                frame => {
                    let (req, mut resp) = resolver.accept_with_frame(frame)?.resolve().await?;
                    if ConnectRequest::matches(req.method(), req.extensions().get()) {
                        // This driver owns one session. Refuse another upgrade on
                        // its own stream without closing the active session.
                        let mut response = Response::new(());
                        *response.status_mut() = StatusCode::TOO_MANY_REQUESTS;
                        resp.send_response(response).await?;
                        resp.finish().await?;
                        continue;
                    }
                    return Ok(Some(AcceptedBi::Request(Box::new(req), resp)));
                }
            }
        }
    }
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
        if let Err(err) = conn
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

        // Get the currently available streams
        let streams = conn.inner.accepted_streams_mut();
        if let Some((id, stream)) = streams.wt_uni_streams.pop() {
            this.waiter = None;
            return Poll::Ready(Ok(Some((id, stream))));
        }

        Poll::Pending
    }
}

#[cfg(test)]
mod tests;
