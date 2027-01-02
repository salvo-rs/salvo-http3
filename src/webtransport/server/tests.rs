use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::Bytes;
use h3::proto::frame::{SettingId, Settings};
use h3::quic::{ConnectionErrorIncoming, StreamErrorIncoming, StreamId};

use super::*;

#[test]
fn only_webtransport_connect_requests_pass_validation() {
    let wt = &Protocol::WEB_TRANSPORT;
    assert!(ConnectRequest::new(&Method::CONNECT, Some(wt)).is_ok());
    assert!(ConnectRequest::new(&Method::GET, Some(wt)).is_err());
    assert!(ConnectRequest::new(&Method::CONNECT, None).is_err());
    assert!(ConnectRequest::new(&Method::CONNECT, Some(&Protocol::CONNECT_UDP)).is_err());
}

#[test]
fn all_server_capabilities_are_required_before_acceptance() {
    for bits in 0..8 {
        let mut sent = Vec::new();
        let result = {
            let attempt = send_acceptance(
                bits & 1 != 0,
                bits & 2 != 0,
                bits & 4 != 0,
                async |response| {
                    sent.push(response);
                    Ok(())
                },
            );
            std::pin::pin!(attempt).poll(&mut Context::from_waker(Waker::noop()))
        };
        if bits == 7 {
            assert!(matches!(result, Poll::Ready(Ok(()))));
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0].status(), StatusCode::OK);
            assert_eq!(sent[0].headers()["sec-webtransport-http3-draft"], "draft02");
        } else {
            assert!(matches!(result, Poll::Ready(Err(_))));
            assert!(sent.is_empty());
        }
    }
}

fn headers() -> [WriteBuf<&'static [u8]>; 2] {
    let id = SessionId::try_from(68).unwrap();
    [
        BidiStreamHeader::WebTransportBidi(id).into(),
        UniStreamHeader::WebTransportUni(id).into(),
    ]
}

#[test]
fn partial_writes_and_backpressure_do_not_duplicate_headers() {
    for (header, mut original) in headers().into_iter().zip(headers()) {
        let expected = original.copy_to_bytes(original.remaining());
        let mut written = Vec::new();
        let mut pending = false;
        {
            let mut write = std::pin::pin!(write_header(header, |cx, buf| {
                pending = !pending;
                if pending {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                } else {
                    written.push(buf.get_u8());
                    Poll::Ready(Ok(1))
                }
            }));
            let mut cx = Context::from_waker(Waker::noop());
            for _ in 0..expected.len() {
                assert!(write.as_mut().poll(&mut cx).is_pending());
            }
            assert!(matches!(write.as_mut().poll(&mut cx), Poll::Ready(Ok(()))));
        }
        assert_eq!(written, expected);
    }
}

#[test]
fn failed_or_stalled_writes_return_errors() {
    let mut cx = Context::from_waker(Waker::noop());
    for header in headers() {
        let write = write_header(header, |_, _| Poll::Ready(Ok(0)));
        assert!(matches!(
            std::pin::pin!(write).poll(&mut cx),
            Poll::Ready(Err(_))
        ));
    }
    for header in headers() {
        let write = write_header(header, |_, _| Poll::Ready(Err(StreamError::RemoteClosing)));
        assert!(matches!(
            std::pin::pin!(write).poll(&mut cx),
            Poll::Ready(Err(StreamError::RemoteClosing))
        ));
    }
}

// Use the real h3 server and request resolver over a controllable transport.
fn ready<T>(future: impl Future<Output = T>) -> T {
    match std::pin::pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("unexpected wait for transport data"),
    }
}

#[test]
fn empty_stream_then_valid_stream_then_connection_close() {
    let session = SessionId::try_from(68).unwrap();
    let mut header: WriteBuf<&'static [u8]> = BidiStreamHeader::WebTransportBidi(session).into();
    let mut owner: WriteBuf<&'static [u8]> =
        BidiStreamHeader::WebTransportBidi(SessionId::try_from(64).unwrap()).into();
    let transport = MockConnection {
        input: [
            MockStream::new(72, None),
            MockStream::new(76, Some(owner.copy_to_bytes(owner.remaining()))),
            MockStream::new(80, Some(header.copy_to_bytes(header.remaining()))),
        ]
        .into(),
        close_code: Some(Code::H3_NO_ERROR),
        ..Default::default()
    };
    let conn = ready(
        crate::server::builder()
            .enable_webtransport(true)
            .send_grease(false)
            .build(transport),
    )
    .unwrap();
    let shared = conn.inner.shared.clone();
    let incoming = IncomingStreams::new(conn, SessionId::try_from(68).unwrap(), shared);
    assert!(matches!(
        ready(incoming.accept_bi()),
        Err(StreamError::StreamError {
            code: Code::H3_REQUEST_INCOMPLETE,
            ..
        })
    ));
    let Some(AcceptedBi::BidiStream(id, stream)) = ready(incoming.accept_bi()).unwrap() else {
        panic!("lost the next WebTransport stream");
    };
    assert_eq!(id, session);
    assert_eq!(
        quic::RecvStream::recv_id(&stream),
        StreamId::try_from(80).unwrap()
    );
    assert!(ready(incoming.accept_bi()).unwrap().is_none());
}

#[test]
fn abnormal_connection_close_is_an_error() {
    let transport = MockConnection {
        close_code: Some(Code::H3_INTERNAL_ERROR),
        ..Default::default()
    };
    let conn = ready(crate::server::builder().send_grease(false).build(transport)).unwrap();
    let shared = conn.inner.shared.clone();
    let incoming = IncomingStreams::new(conn, SessionId::try_from(68).unwrap(), shared);
    assert!(matches!(
        ready(incoming.accept_bi()),
        Err(StreamError::ConnectionError(_))
    ));
}

#[derive(Default)]
struct Signal(AtomicBool);

impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}

impl Signal {
    fn fired(&self) -> bool {
        self.0.swap(false, Ordering::Relaxed)
    }
}

fn settings_stream(webtransport: bool, datagram: bool) -> MockStream {
    let mut settings = Settings::default();
    settings
        .insert(SettingId::ENABLE_WEBTRANSPORT, webtransport as u64)
        .unwrap();
    settings
        .insert(SettingId::H3_DATAGRAM, datagram as u64)
        .unwrap();
    let mut frame: WriteBuf<&'static [u8]> = Frame::Settings(settings).into();
    let mut data = vec![0]; // HTTP/3 control stream type
    data.extend_from_slice(&frame.copy_to_bytes(frame.remaining()));
    MockStream::new(2, Some(data.into()))
}

fn http_stream(id: u64, connect: bool) -> MockStream {
    let mut ext = http::Extensions::new();
    if connect {
        ext.insert(Protocol::WEB_TRANSPORT);
    }
    let header = h3::proto::headers::Header::request(
        if connect {
            Method::CONNECT
        } else {
            Method::GET
        },
        "https://example.org/session".parse().unwrap(),
        http::HeaderMap::new(),
        ext,
    )
    .unwrap();
    let mut body = Vec::new();
    h3::qpack::encode_stateless(&mut body, header).unwrap();
    let mut frame: WriteBuf<&'static [u8]> = Frame::Headers(body.into()).into();
    MockStream::new(id, Some(frame.copy_to_bytes(frame.remaining())))
}

async fn handshake(
    mut transport: MockConnection,
) -> Result<WebTransportSession<MockConnection, Bytes>, StreamError> {
    let mut request = http_stream(0, true);
    request.gate = Some(transport.control.clone());
    transport.input.push_front(request);
    let mut conn = server_builder(16)
        .send_grease(false)
        .build(transport)
        .await
        .unwrap();
    let resolver = conn.accept().await.unwrap().unwrap();
    let (req, stream) = resolver.resolve_request().await?;
    let upgrade = ConnectRequest::from_request(&req)?;
    WebTransportSession::accept(upgrade, stream, conn).await
}

#[test]
fn connect_before_settings_waits_for_the_control_stream() {
    let transport = MockConnection::default();
    let incoming = transport.incoming.clone();
    let signal = Arc::new(Signal::default());
    let waker = Waker::from(signal.clone());
    let mut cx = Context::from_waker(&waker);
    let mut accept = std::pin::pin!(handshake(transport));
    assert!(accept.as_mut().poll(&mut cx).is_pending());
    incoming
        .lock()
        .unwrap()
        .deliver(settings_stream(true, true));
    assert!(signal.fired());
    assert!(matches!(accept.as_mut().poll(&mut cx), Poll::Ready(Ok(_))));
}

#[test]
fn delayed_settings_still_validate_capabilities_and_propagate_control_errors() {
    for (stream, expected) in [
        (settings_stream(false, true), Code::H3_SETTINGS_ERROR),
        (settings_stream(true, false), Code::H3_SETTINGS_ERROR),
        (
            MockStream::new(2, Some(Bytes::from_static(&[0, 1, 0]))),
            Code::H3_MISSING_SETTINGS,
        ),
    ] {
        let transport = MockConnection::default();
        let incoming = transport.incoming.clone();
        let mut accept = std::pin::pin!(handshake(transport));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(accept.as_mut().poll(&mut cx).is_pending());
        incoming.lock().unwrap().deliver(stream);
        assert!(matches!(
            accept.as_mut().poll(&mut cx),
            Poll::Ready(Err(StreamError::ConnectionError(ConnectionError::Local {
                error: h3::error::LocalError::Application { code, .. }, ..
            }))) if code == expected
        ));
    }
}

#[test]
fn uni_accept_is_woken_regardless_of_poll_order_or_bi_cancellation() {
    for (bi_last, cancel) in [(true, false), (true, true), (false, false)] {
        let transport = MockConnection::default();
        let input = transport.incoming.clone();
        input.lock().unwrap().stream = Some(settings_stream(true, true));
        let session = ready(handshake(transport)).unwrap();
        let a = Arc::new(Signal::default());
        let b = Arc::new(Signal::default());
        let wa = Waker::from(a.clone());
        let wb = Waker::from(b.clone());
        let mut ca = Context::from_waker(&wa);
        let mut cb = Context::from_waker(&wb);
        let mut uni = std::pin::pin!(session.incoming().accept_uni());
        let mut bi = Box::pin(session.incoming().accept_bi());
        if bi_last {
            assert!(uni.as_mut().poll(&mut ca).is_pending());
        }
        assert!(bi.as_mut().poll(&mut cb).is_pending());
        if !bi_last {
            assert!(uni.as_mut().poll(&mut ca).is_pending());
        }
        let mut bi = (!cancel).then_some(bi);
        let mut header: WriteBuf<&'static [u8]> =
            UniStreamHeader::WebTransportUni(session.session_id()).into();
        input.lock().unwrap().deliver(MockStream::new(
            6,
            Some(Bytes::from(
                [header.copy_to_bytes(header.remaining()).as_ref(), b"x"].concat(),
            )),
        ));
        assert_eq!(b.fired(), !cancel);
        if let Some(bi) = bi.as_mut() {
            assert!(bi.as_mut().poll(&mut cb).is_pending());
        }
        assert!(a.fired());
        let Poll::Ready(Ok(Some((id, _)))) = uni.as_mut().poll(&mut ca) else {
            panic!("the uni accept was woken without its stream");
        };
        assert_eq!(id, session.session_id());
    }
}

#[test]
fn concurrent_opens_have_independent_stream_credit_waiters() {
    for bidi in [false, true] {
        let transport = MockConnection::default();
        transport.incoming.lock().unwrap().stream = Some(settings_stream(true, true));
        let opening = transport.opening.clone();
        let session = ready(handshake(transport)).unwrap();
        let open = || async {
            let stream = if bidi {
                session.open_bi().await?
            } else {
                session.open_uni().await?
            };
            Ok::<_, StreamError>(quic::SendStream::send_id(&stream))
        };
        let a = Arc::new(Signal::default());
        let b = Arc::new(Signal::default());
        let wa = Waker::from(a.clone());
        let wb = Waker::from(b.clone());
        let mut ca = Context::from_waker(&wa);
        let mut cb = Context::from_waker(&wb);
        let mut first = std::pin::pin!(open());
        let mut second = std::pin::pin!(open());
        assert!(first.as_mut().poll(&mut ca).is_pending());
        assert!(second.as_mut().poll(&mut cb).is_pending());
        for slot in opening.lock().unwrap().iter_mut() {
            slot.take().unwrap().wake();
        }
        assert!(a.fired() && b.fired());
        let first_id = ready(first).unwrap();
        let second_id = ready(second).unwrap();
        assert_ne!(first_id, second_id);
    }
}

#[derive(Default)]
struct Incoming {
    stream: Option<MockStream>,
    waiter: Option<Waker>,
}

impl Incoming {
    fn deliver(&mut self, stream: MockStream) {
        self.stream = Some(stream);
        self.waiter.take().unwrap().wake();
    }
}

type OpenWaiters = Arc<Mutex<Vec<Option<Waker>>>>;

type ClosedLog = Arc<Mutex<Vec<(Code, Bytes)>>>;

#[derive(Default)]
struct MockConnection {
    control: Arc<Mutex<Gate>>,
    input: VecDeque<MockStream>,
    next_uni_id: u64,
    close_code: Option<Code>,
    incoming: Arc<Mutex<Incoming>>,
    opening: OpenWaiters,
    closed_with: ClosedLog,
}

impl quic::Connection<Bytes> for MockConnection {
    type RecvStream = MockStream;
    type OpenStreams = MockOpener;

    fn poll_accept_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<MockStream, ConnectionErrorIncoming>> {
        let mut incoming = self.incoming.lock().unwrap();
        if let Some(stream) = incoming.stream.take() {
            return Poll::Ready(Ok(stream));
        }
        // As with Quinn's accept future, only the latest registration wins.
        incoming.waiter = Some(cx.waker().clone());
        Poll::Pending
    }

    fn poll_accept_bidi(
        &mut self,
        _: &mut Context<'_>,
    ) -> Poll<Result<MockStream, ConnectionErrorIncoming>> {
        if let Some(stream) = self.input.pop_front() {
            Poll::Ready(Ok(stream))
        } else if let Some(code) = self.close_code {
            Poll::Ready(Err(ConnectionErrorIncoming::ApplicationClose {
                error_code: code.value(),
            }))
        } else {
            Poll::Pending
        }
    }

    fn opener(&self) -> MockOpener {
        MockOpener {
            waiters: self.opening.clone(),
            slot: None,
            closed_with: self.closed_with.clone(),
        }
    }
}

impl OpenStreams<Bytes> for MockConnection {
    type BidiStream = MockStream;
    type SendStream = MockStream;

    fn poll_open_bidi(
        &mut self,
        _: &mut Context<'_>,
    ) -> Poll<Result<MockStream, StreamErrorIncoming>> {
        unreachable!()
    }

    fn poll_open_send(
        &mut self,
        _: &mut Context<'_>,
    ) -> Poll<Result<MockStream, StreamErrorIncoming>> {
        let id = 3 + self.next_uni_id;
        self.next_uni_id += 4;
        Poll::Ready(Ok(MockStream::new(id, None)))
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.closed_with
            .lock()
            .unwrap()
            .push((code, Bytes::copy_from_slice(reason)));
    }
}

// The underlying transport is shared. Each opener has one pending operation.
struct MockOpener {
    waiters: OpenWaiters,
    slot: Option<usize>,
    closed_with: ClosedLog,
}

impl MockOpener {
    fn poll_open(
        &mut self,
        cx: &mut Context<'_>,
        base: u64,
    ) -> Poll<Result<MockStream, StreamErrorIncoming>> {
        let mut waiters = self.waiters.lock().unwrap();
        let slot = *self.slot.get_or_insert_with(|| {
            waiters.push(Some(cx.waker().clone()));
            waiters.len() - 1
        });
        if let Some(waker) = &mut waiters[slot] {
            waker.clone_from(cx.waker());
            return Poll::Pending;
        }
        Poll::Ready(Ok(MockStream::new(base + slot as u64 * 4, None)))
    }
}

impl OpenStreams<Bytes> for MockOpener {
    type BidiStream = MockStream;
    type SendStream = MockStream;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<MockStream, StreamErrorIncoming>> {
        self.poll_open(cx, 1)
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<MockStream, StreamErrorIncoming>> {
        self.poll_open(cx, 15)
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.closed_with
            .lock()
            .unwrap()
            .push((code, Bytes::copy_from_slice(reason)));
    }
}

impl quic_traits::DatagramConnectionExt<Bytes> for MockConnection {
    type SendDatagramHandler = Self;
    type RecvDatagramHandler = Self;

    fn send_datagram_handler(&self) -> Self {
        unreachable!()
    }

    fn recv_datagram_handler(&self) -> Self {
        unreachable!()
    }
}

impl quic_traits::SendDatagram<Bytes> for MockConnection {
    fn send_datagram<T: Into<h3_datagram::datagram::EncodedDatagram<Bytes>>>(
        &mut self,
        _: T,
    ) -> Result<(), quic_traits::SendDatagramErrorIncoming> {
        unreachable!()
    }
}

impl quic_traits::RecvDatagram for MockConnection {
    type Buffer = Bytes;

    fn poll_incoming_datagram(
        &mut self,
        _: &mut Context<'_>,
    ) -> Poll<Result<Bytes, ConnectionErrorIncoming>> {
        unreachable!()
    }
}

impl SendStreamUnframed<Bytes> for MockStream {
    fn poll_send<D: Buf>(
        &mut self,
        _: &mut Context<'_>,
        data: &mut D,
    ) -> Poll<Result<usize, StreamErrorIncoming>> {
        let n = data.remaining();
        data.advance(n);
        Poll::Ready(Ok(n))
    }
}

#[derive(Default)]
struct Gate {
    open: bool,
    reset: bool,
    extra_data: Option<Bytes>,
    waiter: Option<Waker>,
}

impl Gate {
    fn release(&mut self) {
        self.open = true;
        if let Some(waiter) = self.waiter.take() {
            waiter.wake();
        }
    }
}

#[derive(Default)]
struct SendGate {
    blocked: bool,
    finish_blocked: bool,
    waiter: Option<Waker>,
    reset_code: Option<u64>,
    sent: BytesMut,
    finished: bool,
}

type StopSendingLog = Arc<Mutex<Vec<(u64, u64)>>>;

struct MockStream {
    id: u64,
    data: Option<Bytes>,
    is_0rtt: bool,
    stay_open: bool,
    gate_after_initial: bool,
    gate: Option<Arc<Mutex<Gate>>>,
    send_gate: Option<Arc<Mutex<SendGate>>>,
    stop_sending_codes: Option<StopSendingLog>,
}

impl MockStream {
    fn new(id: u64, data: Option<Bytes>) -> Self {
        Self {
            id,
            data,
            is_0rtt: false,
            stay_open: false,
            gate_after_initial: false,
            gate: None,
            send_gate: None,
            stop_sending_codes: None,
        }
    }
}

impl quic::Is0rtt for MockStream {
    fn is_0rtt(&self) -> bool {
        self.is_0rtt
    }
}

impl quic::BidiStream<Bytes> for MockStream {
    type SendStream = MockStream;
    type RecvStream = MockStream;

    fn split(mut self) -> (Self::SendStream, Self::RecvStream) {
        let send = MockStream {
            id: self.id,
            data: None,
            is_0rtt: self.is_0rtt,
            stay_open: false,
            gate_after_initial: false,
            gate: None,
            send_gate: self.send_gate.take(),
            stop_sending_codes: None,
        };
        (send, self)
    }
}

impl quic::RecvStream for MockStream {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        if let Some(gate) = &self.gate
            && ((!self.gate_after_initial && self.id != 0) || self.data.is_none())
        {
            let mut gate = gate.lock().unwrap();
            if !gate.open {
                gate.waiter = Some(cx.waker().clone());
                return Poll::Pending;
            }
            if gate.reset {
                return Poll::Ready(Err(StreamErrorIncoming::StreamTerminated {
                    error_code: Code::H3_REQUEST_CANCELLED.value(),
                }));
            }
            if let Some(extra) = gate.extra_data.take() {
                return Poll::Ready(Ok(Some(extra)));
            }
        }
        // The control stream (and explicitly stalled partial-header streams) stays open.
        if (self.id == 2 || self.stay_open) && self.data.is_none() {
            return Poll::Pending;
        }
        Poll::Ready(Ok(self.data.take()))
    }

    fn stop_sending(&mut self, code: u64) {
        if let Some(recorded) = &self.stop_sending_codes {
            recorded.lock().unwrap().push((self.id, code));
        }
    }

    fn recv_id(&self) -> StreamId {
        StreamId::try_from(self.id).unwrap()
    }
}

impl quic::SendStream<Bytes> for MockStream {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        if let Some(send_gate) = &self.send_gate {
            let mut gate = send_gate.lock().unwrap();
            if gate.blocked {
                gate.waiter = Some(cx.waker().clone());
                return Poll::Pending;
            }
        }
        Poll::Ready(Ok(()))
    }

    fn send_data<T: Into<WriteBuf<Bytes>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
        if let Some(send_gate) = &self.send_gate {
            let mut buf = data.into();
            let bytes = buf.copy_to_bytes(buf.remaining());
            send_gate.lock().unwrap().sent.extend_from_slice(&bytes);
        }
        Ok(())
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        if self.id == 12 {
            return Poll::Pending;
        }
        if let Some(send_gate) = &self.send_gate {
            let mut gate = send_gate.lock().unwrap();
            if gate.finish_blocked {
                gate.waiter = Some(cx.waker().clone());
                return Poll::Pending;
            }
            gate.finished = true;
        }
        Poll::Ready(Ok(()))
    }

    fn reset(&mut self, code: u64) {
        assert!(
            code == Code::H3_REQUEST_INCOMPLETE.value()
                || code == Code::H3_REQUEST_CANCELLED.value()
                || code == Code::H3_MESSAGE_ERROR.value()
                || code == Code::H3_INTERNAL_ERROR.value()
                || code == WT_SESSION_GONE
        );
        if let Some(send_gate) = &self.send_gate {
            send_gate.lock().unwrap().reset_code = Some(code);
        }
    }

    fn send_id(&self) -> StreamId {
        StreamId::try_from(self.id).unwrap()
    }
}

fn configured_transport() -> MockConnection {
    let transport = MockConnection::default();
    transport.incoming.lock().unwrap().stream = Some(settings_stream(true, true));
    transport
}

#[test]
fn pending_headers_survive_cancellation_and_do_not_hold_up_requests() {
    let mut transport = configured_transport();
    let gate = Arc::new(Mutex::new(Gate::default()));
    let mut slow = http_stream(4, false);
    slow.gate = Some(gate.clone());
    transport.input.push_back(slow);
    let session = ready(handshake(transport)).unwrap();
    let incoming = session.incoming();
    {
        let mut first = std::pin::pin!(incoming.accept_bi());
        assert!(
            first
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
    }
    incoming
        .conn
        .lock()
        .unwrap()
        .inner
        .conn
        .inner
        .input
        .extend([
            http_stream(8, false),
            http_stream(12, true), // 429 finish waits for transport credit
            http_stream(16, false),
        ]);
    for id in [8, 16, 4] {
        if id == 4 {
            gate.lock().unwrap().release();
        }
        let Some(AcceptedBi::Request(_, stream)) = ready(incoming.accept_bi()).unwrap() else {
            panic!()
        };
        assert_eq!(stream.id(), StreamId::try_from(id).unwrap());
    }
}

#[test]
fn pending_work_is_bounded_and_timeout_releases_its_slot() {
    let mut transport = configured_transport();
    let mut slow = http_stream(4, false);
    slow.gate = Some(Arc::default());
    transport.input.extend([slow, http_stream(8, false)]);
    let session = ready(handshake(transport))
        .unwrap()
        .with_bi_limits(NonZeroUsize::MIN, Duration::from_millis(100));
    let incoming = session.incoming();
    let mut first = std::pin::pin!(incoming.accept_bi());
    let waker = Waker::from(Arc::new(ThreadWake(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    assert!(first.as_mut().poll(&mut cx).is_pending());
    assert_eq!(incoming.pending.lock().unwrap().len(), 1);
    assert_eq!(
        incoming.conn.lock().unwrap().inner.conn.inner.input.len(),
        1
    );
    let start = std::time::Instant::now();
    loop {
        std::thread::park_timeout(Duration::from_millis(250));
        if let Poll::Ready(result) = first.as_mut().poll(&mut cx) {
            assert!(matches!(
                result,
                Err(StreamError::StreamError {
                    code: Code::H3_REQUEST_CANCELLED,
                    ..
                })
            ));
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(5));
    }
    assert!(matches!(
        ready(incoming.accept_bi()),
        Ok(Some(AcceptedBi::Request(..)))
    ));
}

struct ThreadWake(std::thread::Thread);
impl Wake for ThreadWake {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

#[test]
fn connect_end_notifies_every_waiter_and_blocks_opens_but_not_http() {
    for reason in [
        SessionClose::EndOfStream,
        SessionClose::Reset(Code::H3_REQUEST_CANCELLED),
        SessionClose::Local,
    ] {
        let mut transport = configured_transport();
        let control = transport.control.clone();
        transport.input.push_back(http_stream(4, false));
        let session = ready(handshake(transport)).unwrap();
        let mut a = std::pin::pin!(session.closed());
        let mut b = std::pin::pin!(session.closed());
        let mut opening = std::pin::pin!(session.open_uni());
        let first = Arc::new(Signal::default());
        let second = Arc::new(Signal::default());
        for (waiter, signal) in [(a.as_mut(), &first), (b.as_mut(), &second)] {
            assert!(
                waiter
                    .poll(&mut Context::from_waker(&Waker::from(signal.clone())))
                    .is_pending()
            );
        }
        assert!(
            opening
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        if reason == SessionClose::Local {
            session.close();
        } else {
            let mut gate = control.lock().unwrap();
            gate.reset = matches!(reason, SessionClose::Reset(_));
            gate.release();
        }
        assert!(first.fired() && second.fired());
        assert_eq!(ready(a), reason);
        assert_eq!(ready(b), reason);
        session.close();
        assert_eq!(ready(session.closed()), reason);
        assert!(ready(opening).is_err());
        assert!(ready(session.open_bi()).is_err());
        assert!(matches!(
            ready(session.incoming().accept_bi()),
            Ok(Some(AcceptedBi::Request(..)))
        ));
    }
}

#[test]
fn queued_uni_streams_keep_their_turn_under_continuous_arrivals() {
    let transport = configured_transport();
    let input = transport.incoming.clone();
    let conn = ready(server_builder(3).send_grease(false).build(transport)).unwrap();
    let shared = conn.inner.shared.clone();
    let incoming = IncomingStreams::new(conn, SessionId::try_from(68).unwrap(), shared);
    let mut bi = std::pin::pin!(incoming.accept_bi());
    let mut cx = Context::from_waker(Waker::noop());
    assert!(bi.as_mut().poll(&mut cx).is_pending());

    let deliver = |id| {
        let [_, mut header] = headers();
        input.lock().unwrap().deliver(MockStream::new(
            id,
            Some(header.copy_to_bytes(header.remaining())),
        ));
    };
    let next = || {
        let (session, stream) = ready(incoming.accept_uni()).unwrap().unwrap();
        assert_eq!(session, SessionId::try_from(68).unwrap());
        quic::RecvStream::recv_id(&stream)
    };

    // Drive the shared h3 connection until all three slots are occupied.
    for id in [6, 10, 14] {
        deliver(id);
        assert!(bi.as_mut().poll(&mut cx).is_pending());
    }
    for id in (18..=54).step_by(4) {
        deliver(id);
        assert_eq!(next(), StreamId::try_from(id - 12).unwrap());
        // The new arrival must stay on the transport until space is free.
        assert!(input.lock().unwrap().stream.is_some());
        assert!(bi.as_mut().poll(&mut cx).is_pending());
    }
    for id in [46, 50, 54] {
        assert_eq!(next(), StreamId::try_from(id).unwrap());
    }
}

#[test]
fn builder_advertises_one_session_and_limits_buffered_streams() {
    let mut transport = configured_transport();
    transport.input.push_back(http_stream(4, false));
    let mut conn = ready(server_builder(1).send_grease(false).build(transport)).unwrap();
    let settings = Settings::try_from(conn.inner.config).unwrap();
    assert_eq!(settings.get(SettingId::WEBTRANSPORT_MAX_SESSIONS), Some(1));
    let mut cx = Context::from_waker(Waker::noop());
    let _ = conn.inner.poll_accept_recv(&mut cx);
    for id in [6, 10] {
        let [_, mut header] = headers();
        conn.inner
            .conn
            .inner
            .incoming
            .lock()
            .unwrap()
            .deliver(MockStream::new(
                id,
                Some(header.copy_to_bytes(header.remaining())),
            ));
        let _ = conn.inner.poll_accept_recv(&mut cx);
    }
    assert_eq!(conn.wt_uni_streams().len(), 1);
    let shared = conn.inner.shared.clone();
    let incoming = IncomingStreams::new(conn, SessionId::try_from(68).unwrap(), shared);
    let (_, stream) = ready(incoming.accept_uni()).unwrap().unwrap();
    assert_eq!(
        quic::RecvStream::recv_id(&stream),
        StreamId::try_from(6).unwrap()
    );
    assert!(matches!(
        ready(incoming.accept_bi()),
        Ok(Some(AcceptedBi::Request(..)))
    ));
}

#[test]
fn connect_requires_an_https_target() {
    for (target, valid) in [
        ("example.org:443", false),
        ("/chat", false),
        ("http://example.org/chat", false),
        ("https://example.org/chat", true),
    ] {
        let request = Request::builder()
            .method(Method::CONNECT)
            .uri(target)
            .extension(Protocol::WEB_TRANSPORT)
            .body(())
            .unwrap();
        assert_eq!(ConnectRequest::from_request(&request).is_ok(), valid);
    }
}

#[test]
fn foreign_uni_stream_is_skipped_before_session_delivery() {
    let transport = configured_transport();
    let input = transport.incoming.clone();
    let session = ready(handshake(transport)).unwrap();
    let mut accept = std::pin::pin!(session.incoming().accept_uni());
    for (id, owner) in [
        (6, SessionId::try_from(68).unwrap()),
        (10, session.session_id()),
    ] {
        let mut header: WriteBuf<&'static [u8]> = UniStreamHeader::WebTransportUni(owner).into();
        input.lock().unwrap().deliver(MockStream::new(
            id,
            Some(Bytes::from(
                [header.copy_to_bytes(header.remaining()).as_ref(), b"x"].concat(),
            )),
        ));
        let result = accept
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()));
        if id == 6 {
            assert!(result.is_pending());
        } else {
            assert!(
                matches!(result, Poll::Ready(Ok(Some((found, _)))) if found == session.session_id())
            );
        }
    }
}

#[test]
fn one_byte_session_id_empty_uni_stream_is_delivered() {
    let transport = configured_transport();
    let input = transport.incoming.clone();
    let session = ready(handshake(transport)).unwrap();
    assert_eq!(session.session_id(), SessionId::try_from(0).unwrap());

    // Stream type 0x54 (two-byte varint 0x40, 0x54) + 1-byte session ID 0x00 + immediate FIN.
    input.lock().unwrap().deliver(MockStream::new(
        6,
        Some(Bytes::from_static(b"\x40\x54\x00")),
    ));

    let (id, mut stream) = ready(session.incoming().accept_uni()).unwrap().unwrap();
    assert_eq!(id, SessionId::try_from(0).unwrap());
    assert_eq!(
        quic::RecvStream::recv_id(&stream),
        StreamId::try_from(6).unwrap()
    );
    assert!(matches!(
        quic::RecvStream::poll_data(&mut stream, &mut Context::from_waker(Waker::noop())),
        Poll::Ready(Ok(None))
    ));
}

#[test]
fn fragmented_one_byte_session_id_uni_stream_resolves_across_chunks() {
    struct ChunkedStream {
        id: u64,
        chunks: VecDeque<Bytes>,
        eos: bool,
    }

    impl quic::RecvStream for ChunkedStream {
        type Buf = Bytes;

        fn poll_data(
            &mut self,
            _: &mut Context<'_>,
        ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
            if let Some(chunk) = self.chunks.pop_front() {
                return Poll::Ready(Ok(Some(chunk)));
            }
            if self.eos {
                Poll::Ready(Ok(None))
            } else {
                Poll::Pending
            }
        }

        fn stop_sending(&mut self, _: u64) {}

        fn recv_id(&self) -> StreamId {
            StreamId::try_from(self.id).unwrap()
        }
    }

    struct ChunkedConn(VecDeque<ChunkedStream>);

    impl OpenStreams<Bytes> for ChunkedConn {
        type BidiStream = MockStream;
        type SendStream = MockStream;

        fn poll_open_bidi(
            &mut self,
            _: &mut Context<'_>,
        ) -> Poll<Result<MockStream, StreamErrorIncoming>> {
            Poll::Pending
        }

        fn poll_open_send(
            &mut self,
            _: &mut Context<'_>,
        ) -> Poll<Result<MockStream, StreamErrorIncoming>> {
            Poll::Ready(Ok(MockStream::new(3, None)))
        }

        fn close(&mut self, _: Code, _: &[u8]) {}
    }

    impl quic::Connection<Bytes> for ChunkedConn {
        type RecvStream = ChunkedStream;
        type OpenStreams = Self;

        fn poll_accept_recv(
            &mut self,
            _: &mut Context<'_>,
        ) -> Poll<Result<ChunkedStream, ConnectionErrorIncoming>> {
            match self.0.pop_front() {
                Some(s) => Poll::Ready(Ok(s)),
                None => Poll::Pending,
            }
        }

        fn poll_accept_bidi(
            &mut self,
            _: &mut Context<'_>,
        ) -> Poll<Result<MockStream, ConnectionErrorIncoming>> {
            Poll::Pending
        }

        fn opener(&self) -> Self {
            Self(VecDeque::new())
        }
    }

    // First stream has header split 1 byte at a time ([0x40], [0x54], [0x04]) and immediate FIN;
    // second stream has [0x40, 0x54, 0x3f] (session 63, max 1-byte varint) while still open!
    let streams = VecDeque::from([
        ChunkedStream {
            id: 6,
            chunks: VecDeque::from([
                Bytes::from_static(b"\x40"),
                Bytes::from_static(b"\x54"),
                Bytes::from_static(b"\x04"),
            ]),
            eos: true,
        },
        ChunkedStream {
            id: 10,
            chunks: VecDeque::from([Bytes::from_static(b"\x40\x54\x3f")]),
            eos: false,
        },
    ]);

    let mut conn = ready(
        server_builder(8)
            .send_grease(false)
            .build(ChunkedConn(streams)),
    )
    .unwrap();
    let mut cx = Context::from_waker(Waker::noop());
    assert!(conn.inner.poll_accept_recv(&mut cx).is_ok());
    assert_eq!(conn.wt_uni_streams().len(), 2);

    let (first_id, mut first) = conn.wt_uni_streams_mut().pop_front().unwrap();
    assert_eq!(first_id, SessionId::try_from(4).unwrap());
    assert!(matches!(
        quic::RecvStream::poll_data(&mut first, &mut cx),
        Poll::Ready(Ok(None))
    ));

    let (second_id, mut second) = conn.wt_uni_streams_mut().pop_front().unwrap();
    assert_eq!(second_id, SessionId::try_from(63).unwrap());
    assert!(quic::RecvStream::poll_data(&mut second, &mut cx).is_pending());
}

#[test]
fn capsule_parser_handles_fragmented_unknown_drain_and_close_capsules() {
    let mut wire = BytesMut::new();
    // Unknown capsule 0x1234 with 5 bytes payload (streaming-skipped).
    VarInt::from_u32(0x1234).encode(&mut wire);
    VarInt::from_u32(5).encode(&mut wire);
    wire.put_slice(b"hello");
    // DRAIN_WEBTRANSPORT_SESSION (0x78ae, length 0).
    wire.put_slice(&encode_drain_capsule());
    // Another unknown capsule with 0-byte payload.
    VarInt::from_u32(0x21).encode(&mut wire);
    VarInt::from_u32(0).encode(&mut wire);
    // CLOSE_WEBTRANSPORT_SESSION (0x2843) with code 4242 and UTF-8 reason.
    wire.put_slice(&encode_close_capsule(4242, "graceful shutdown").unwrap());

    let mut parser = CapsuleParser::default();
    let mut saw_drain = false;
    for byte in wire.freeze().iter().copied() {
        let single = [byte];
        let mut slice = &single[..];
        parser.feed(&mut slice, &mut saw_drain).unwrap();
    }
    assert!(saw_drain);
    assert_eq!(
        parser.finish().unwrap(),
        Some((4242, "graceful shutdown".to_string()))
    );
}

#[test]
fn capsule_parser_rejects_oversized_malformed_and_truncated_capsules() {
    // 1. CLOSE_WEBTRANSPORT_SESSION reason > 1024 bytes is rejected immediately at length varint.
    let mut oversized = BytesMut::new();
    VarInt::try_from(CLOSE_WEBTRANSPORT_SESSION_TYPE)
        .unwrap()
        .encode(&mut oversized);
    VarInt::try_from(4 + MAX_CLOSE_REASON_BYTES + 1)
        .unwrap()
        .encode(&mut oversized);
    let mut parser = CapsuleParser::default();
    let mut saw_drain = false;
    assert!(
        parser
            .feed(&mut oversized.freeze(), &mut saw_drain)
            .is_err()
    );

    // 2. CLOSE_WEBTRANSPORT_SESSION length < 4 (missing 32-bit error code).
    let mut too_short = BytesMut::new();
    VarInt::try_from(CLOSE_WEBTRANSPORT_SESSION_TYPE)
        .unwrap()
        .encode(&mut too_short);
    VarInt::from_u32(3).encode(&mut too_short);
    let mut parser = CapsuleParser::default();
    assert!(
        parser
            .feed(&mut too_short.freeze(), &mut saw_drain)
            .is_err()
    );

    // 3. CLOSE_WEBTRANSPORT_SESSION with invalid UTF-8 reason.
    let mut bad_utf8 = BytesMut::new();
    VarInt::try_from(CLOSE_WEBTRANSPORT_SESSION_TYPE)
        .unwrap()
        .encode(&mut bad_utf8);
    VarInt::from_u32(6).encode(&mut bad_utf8);
    bad_utf8.put_u32(7);
    bad_utf8.put_slice(&[0xff, 0xfe]);
    let mut parser = CapsuleParser::default();
    assert!(parser.feed(&mut bad_utf8.freeze(), &mut saw_drain).is_err());

    // 4. Trailing byte after CLOSE_WEBTRANSPORT_SESSION.
    let mut trailing = BytesMut::from(encode_close_capsule(0, "ok").unwrap().as_ref());
    trailing.put_u8(0);
    let mut parser = CapsuleParser::default();
    assert!(parser.feed(&mut trailing.freeze(), &mut saw_drain).is_err());

    // 5. Non-empty DRAIN_WEBTRANSPORT_SESSION.
    let mut bad_drain = BytesMut::new();
    VarInt::try_from(DRAIN_WEBTRANSPORT_SESSION_TYPE)
        .unwrap()
        .encode(&mut bad_drain);
    VarInt::from_u32(1).encode(&mut bad_drain);
    bad_drain.put_u8(0);
    let mut parser = CapsuleParser::default();
    assert!(
        parser
            .feed(&mut bad_drain.freeze(), &mut saw_drain)
            .is_err()
    );

    // 6. Truncated unknown capsule at EOF.
    let mut truncated = BytesMut::new();
    VarInt::from_u32(0x5555).encode(&mut truncated);
    VarInt::from_u32(10).encode(&mut truncated);
    truncated.put_slice(b"short");
    let mut parser = CapsuleParser::default();
    parser
        .feed(&mut truncated.freeze(), &mut saw_drain)
        .unwrap();
    assert!(parser.finish().is_err());

    // 7. Outbound close_session rejects > 1024-byte reason.
    let huge_reason = "x".repeat(MAX_CLOSE_REASON_BYTES + 1);
    assert!(matches!(
        encode_close_capsule(1, &huge_reason),
        Err(StreamError::StreamError {
            code: Code::H3_MESSAGE_ERROR,
            ..
        })
    ));
}

#[test]
fn connect_stream_parses_capsules_and_outbound_close_ends_session() {
    // Inbound DRAIN + CLOSE capsules inside HTTP/3 DATA frames on CONNECT stream.
    let transport = configured_transport();
    let mut capsule_bytes = BytesMut::new();
    capsule_bytes.put_slice(&encode_drain_capsule());
    capsule_bytes.put_slice(&encode_close_capsule(99, "bye").unwrap());
    let mut data_frame: WriteBuf<Bytes> = Frame::Data(capsule_bytes.freeze()).into();

    let mut connect = http_stream(0, true);
    let mut connect_bytes = BytesMut::from(connect.data.take().unwrap().as_ref());
    connect_bytes.put(data_frame.copy_to_bytes(data_frame.remaining()));
    connect.data = Some(connect_bytes.freeze());

    let mut transport = transport;
    transport.input.push_front(connect);
    let mut conn = ready(server_builder(16).send_grease(false).build(transport)).unwrap();
    let resolver = ready(conn.accept()).unwrap().unwrap();
    let (req, stream) = ready(resolver.resolve_request()).unwrap();
    let upgrade = ConnectRequest::from_request(&req).unwrap();
    let session = ready(WebTransportSession::accept(upgrade, stream, conn)).unwrap();

    assert!(ready(session.draining()));
    assert!(session.is_draining());
    assert_eq!(ready(session.closed()), SessionClose::EndOfStream);
    assert_eq!(session.last_close_capsule(), Some((99, "bye".to_string())));

    // Outbound drain_session + close_session transitions session to Local closed.
    let transport = configured_transport();
    let session = ready(handshake(transport)).unwrap();
    assert!(!session.is_draining());
    ready(session.drain_session()).unwrap();
    assert!(session.is_draining());
    assert!(ready(session.draining()));
    ready(session.close_session(7, "server done")).unwrap();
    assert_eq!(ready(session.closed()), SessionClose::Local);
    assert!(ready(session.open_uni()).is_err());
}

#[test]
fn poisoned_locks_do_not_panic_and_transition_to_error_states() {
    // 1. Poison `control` lock: `closed()`, `close()`, `last_close_capsule()`, `open_uni()`,
    //    `split()` do not panic.
    let transport = configured_transport();
    let session = ready(handshake(transport)).unwrap();
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = session.control.lock().unwrap();
        panic!("simulate panic while holding control mutex");
    }));
    assert!(session.control.is_poisoned());
    assert_eq!(ready(session.closed()), SessionClose::StreamError);
    assert_eq!(session.last_close_capsule(), None);
    session.close();
    assert!(ready(session.open_uni()).is_err());
    let (_conn, _stream) = session.split();

    // 2. Poison `incoming.conn` lock: `accept_uni()`, `accept_bi()`, `open_bi()` return errors
    //    without panicking.
    let transport = configured_transport();
    let session = ready(handshake(transport)).unwrap();
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = session.incoming().conn.lock().unwrap();
        panic!("simulate panic while holding conn mutex");
    }));
    assert!(session.incoming().conn.is_poisoned());
    assert!(ready(session.incoming().accept_uni()).is_err());
    assert!(ready(session.incoming().accept_bi()).is_err());
    assert!(ready(session.open_bi()).is_err());
}

#[test]
fn session_split_preserves_connect_stream_is_0rtt_flag() {
    for expected_0rtt in [false, true] {
        let mut transport = configured_transport();
        let mut request = http_stream(0, true);
        request.is_0rtt = expected_0rtt;
        request.gate = Some(transport.control.clone());
        transport.input.push_front(request);

        let mut conn = ready(server_builder(16).send_grease(false).build(transport)).unwrap();
        let resolver = ready(conn.accept()).unwrap().unwrap();
        let (req, stream) = ready(resolver.resolve_request()).unwrap();
        assert_eq!(stream.is_0rtt(), expected_0rtt);

        let upgrade = ConnectRequest::from_request(&req).unwrap();
        let session = ready(WebTransportSession::accept(upgrade, stream, conn)).unwrap();

        let (_conn, rejoined) = session.split();
        assert_eq!(rejoined.is_0rtt(), expected_0rtt);

        let (_tx, rx) = rejoined.split();
        assert_eq!(rx.is_0rtt(), expected_0rtt);
    }
}

#[test]
fn backpressured_outgoing_capsule_writes_keep_connect_reception_active() {
    for (send_close, peer_reset) in [(false, false), (true, false), (true, true)] {
        let mut transport = configured_transport();
        let recv_gate = transport.control.clone();
        let send_gate = Arc::new(Mutex::new(SendGate::default()));
        let mut request = http_stream(0, true);
        request.gate = Some(recv_gate.clone());
        request.send_gate = Some(send_gate.clone());
        transport.input.push_front(request);

        let mut conn = ready(server_builder(16).send_grease(false).build(transport)).unwrap();
        let resolver = ready(conn.accept()).unwrap().unwrap();
        let (req, stream) = ready(resolver.resolve_request()).unwrap();
        let upgrade = ConnectRequest::from_request(&req).unwrap();
        let session = ready(WebTransportSession::accept(upgrade, stream, conn)).unwrap();

        // Simulate QUIC send flow-control backpressure on the CONNECT response body.
        send_gate.lock().unwrap().blocked = true;

        let send_sig = Arc::new(Signal::default());
        let recv_sig = Arc::new(Signal::default());
        let send_waker = Waker::from(send_sig.clone());
        let recv_waker = Waker::from(recv_sig.clone());
        let mut cx_send = Context::from_waker(&send_waker);
        let mut cx_recv = Context::from_waker(&recv_waker);

        let mut send_fut: Pin<Box<dyn Future<Output = Result<(), StreamError>>>> = if send_close {
            Box::pin(session.close_session(1000, "server closing"))
        } else {
            Box::pin(session.drain_session())
        };
        assert!(
            send_fut.as_mut().poll(&mut cx_send).is_pending(),
            "outgoing capsule write should pause on send flow-control backpressure"
        );

        let mut closed_fut = std::pin::pin!(session.closed());
        assert!(
            closed_fut.as_mut().poll(&mut cx_recv).is_pending(),
            "closed() must remain pending until peer sends close/FIN/reset"
        );

        // Deliver peer CLOSE_WEBTRANSPORT_SESSION + FIN (or RESET_STREAM) while
        // the outgoing capsule write is still blocked on flow-control credit.
        {
            let mut gate = recv_gate.lock().unwrap();
            if peer_reset {
                gate.reset = true;
            } else {
                let close_bytes =
                    encode_close_capsule(4321, "peer closed while send blocked").unwrap();
                let mut data_frame: WriteBuf<Bytes> = Frame::Data(close_bytes).into();
                gate.extra_data = Some(data_frame.copy_to_bytes(data_frame.remaining()));
            }
            gate.release();
        }

        assert!(
            recv_sig.fired(),
            "peer CONNECT activity must wake closed() even while capsule write is blocked"
        );
        let expected_close = if peer_reset {
            SessionClose::Reset(Code::H3_REQUEST_CANCELLED)
        } else {
            SessionClose::EndOfStream
        };
        assert_eq!(
            closed_fut.as_mut().poll(&mut cx_recv),
            Poll::Ready(expected_close)
        );
        if !peer_reset {
            assert_eq!(
                session.last_close_capsule(),
                Some((4321, "peer closed while send blocked".to_string()))
            );
        }

        assert!(
            send_sig.fired(),
            "peer CONNECT closure must also wake the stalled outgoing capsule write"
        );
        assert!(matches!(
            send_fut.as_mut().poll(&mut cx_send),
            Poll::Ready(Err(StreamError::StreamError {
                code: Code::H3_REQUEST_CANCELLED,
                ..
            }))
        ));
        assert_eq!(
            send_gate.lock().unwrap().reset_code,
            Some(Code::H3_REQUEST_CANCELLED.value()),
            "aborted outgoing capsule write must reset the CONNECT send half"
        );
    }
}

#[test]
fn stalled_uni_headers_preserve_critical_headroom_and_expire_zero_byte_slots() {
    struct QueuedUniConn {
        uni_queue: Arc<Mutex<VecDeque<MockStream>>>,
        uni_waiter: Arc<Mutex<Option<Waker>>>,
        bidi: VecDeque<MockStream>,
    }

    impl OpenStreams<Bytes> for QueuedUniConn {
        type BidiStream = MockStream;
        type SendStream = MockStream;

        fn poll_open_bidi(
            &mut self,
            _: &mut Context<'_>,
        ) -> Poll<Result<MockStream, StreamErrorIncoming>> {
            Poll::Pending
        }

        fn poll_open_send(
            &mut self,
            _: &mut Context<'_>,
        ) -> Poll<Result<MockStream, StreamErrorIncoming>> {
            Poll::Ready(Ok(MockStream::new(3, None)))
        }

        fn close(&mut self, _: Code, _: &[u8]) {}
    }

    impl quic::Connection<Bytes> for QueuedUniConn {
        type RecvStream = MockStream;
        type OpenStreams = MockOpener;

        fn poll_accept_recv(
            &mut self,
            cx: &mut Context<'_>,
        ) -> Poll<Result<MockStream, ConnectionErrorIncoming>> {
            if let Some(stream) = self.uni_queue.lock().unwrap().pop_front() {
                return Poll::Ready(Ok(stream));
            }
            *self.uni_waiter.lock().unwrap() = Some(cx.waker().clone());
            Poll::Pending
        }

        fn poll_accept_bidi(
            &mut self,
            _: &mut Context<'_>,
        ) -> Poll<Result<MockStream, ConnectionErrorIncoming>> {
            match self.bidi.pop_front() {
                Some(stream) => Poll::Ready(Ok(stream)),
                None => Poll::Pending,
            }
        }

        fn opener(&self) -> MockOpener {
            MockOpener {
                waiters: Arc::default(),
                slot: None,
                closed_with: Arc::default(),
            }
        }
    }

    impl quic_traits::DatagramConnectionExt<Bytes> for QueuedUniConn {
        type SendDatagramHandler = MockConnection;
        type RecvDatagramHandler = MockConnection;

        fn send_datagram_handler(&self) -> MockConnection {
            unreachable!()
        }

        fn recv_datagram_handler(&self) -> MockConnection {
            unreachable!()
        }
    }

    // 1) Incomplete `0x40 0x54` extension headers cannot consume the 4 critical headroom slots:
    //    SETTINGS (`0x00`) still resolves immediately!
    let stopped = Arc::new(Mutex::new(Vec::new()));
    let mut initial_uni = VecDeque::new();
    for i in 0..8 {
        let mut incomplete_wt = MockStream::new(6 + i * 4, Some(Bytes::from_static(b"\x40\x54")));
        incomplete_wt.stay_open = true;
        incomplete_wt.stop_sending_codes = Some(stopped.clone());
        initial_uni.push_back(incomplete_wt);
    }
    initial_uni.push_back(settings_stream(true, true));

    let control = Arc::new(Mutex::new(Gate::default()));
    let mut connect = http_stream(0, true);
    connect.gate = Some(control);
    let transport = QueuedUniConn {
        uni_queue: Arc::new(Mutex::new(initial_uni)),
        uni_waiter: Arc::default(),
        bidi: VecDeque::from([connect]),
    };

    let mut builder = server_builder(2);
    builder.send_grease(false);
    let mut conn = ready(builder.build(transport)).unwrap();
    let resolver = ready(conn.accept()).unwrap().unwrap();
    let (req, stream) = ready(resolver.resolve_request()).unwrap();
    let upgrade = ConnectRequest::from_request(&req).unwrap();
    let _session = ready(WebTransportSession::accept(upgrade, stream, conn)).unwrap();
    assert_eq!(
        stopped.lock().unwrap().len(),
        6,
        "6 excess incomplete 0x54 headers beyond max_buffered_extension_streams (2) must be rejected immediately"
    );

    // 2) Peer opens `pending_limit()` (2 + 4 = 6) completely silent 0-byte unidirectional streams
    //    (stalling every pending slot), followed by the HTTP/3 SETTINGS control stream and a valid
    //    WebTransport uni stream. After `uni_header_timeout` (40ms), the stalled slots expire via
    //    `stop_sending` and SETTINGS + WebTransport uni delivery succeed!
    let stopped_zero = Arc::new(Mutex::new(Vec::new()));
    let stalled_gate = Arc::new(Mutex::new(Gate::default()));
    let mut zero_byte_queue = VecDeque::new();
    for i in 0..6 {
        let mut silent = MockStream::new(6 + i * 4, None);
        silent.gate = Some(stalled_gate.clone());
        silent.stop_sending_codes = Some(stopped_zero.clone());
        zero_byte_queue.push_back(silent);
    }
    zero_byte_queue.push_back(settings_stream(true, true));
    zero_byte_queue.push_back(MockStream::new(
        34,
        Some(Bytes::from_static(b"\x40\x54\x00hello")),
    ));

    let control = Arc::new(Mutex::new(Gate::default()));
    let mut connect = http_stream(0, true);
    connect.gate = Some(control);
    let transport = QueuedUniConn {
        uni_queue: Arc::new(Mutex::new(zero_byte_queue)),
        uni_waiter: Arc::default(),
        bidi: VecDeque::from([connect]),
    };

    let mut builder = server_builder(2);
    builder
        .send_grease(false)
        .uni_header_timeout(Duration::from_millis(40));
    let mut conn = ready(builder.build(transport)).unwrap();
    let resolver = ready(conn.accept()).unwrap().unwrap();
    let (req, stream) = ready(resolver.resolve_request()).unwrap();
    let upgrade = ConnectRequest::from_request(&req).unwrap();

    let waker = Waker::from(Arc::new(ThreadWake(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut accept_fut = std::pin::pin!(WebTransportSession::accept(upgrade, stream, conn));
    assert!(
        accept_fut.as_mut().poll(&mut cx).is_pending(),
        "accept should initially wait while all 6 pending slots are occupied by 0-byte streams"
    );

    let start = std::time::Instant::now();
    let session = loop {
        std::thread::park_timeout(Duration::from_millis(100));
        if let Poll::Ready(res) = accept_fut.as_mut().poll(&mut cx) {
            break res.unwrap();
        }
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "timed out waiting for stalled 0-byte uni header slots to expire"
        );
    };
    assert!(
        !stopped_zero.lock().unwrap().is_empty(),
        "at least one stalled 0-byte uni stream must expire to unblock SETTINGS"
    );

    let (sid, mut wt_uni) = ready(session.incoming().accept_uni()).unwrap().unwrap();
    assert_eq!(sid, SessionId::try_from(0).unwrap());
    let Poll::Ready(Ok(Some(payload))) = quic::RecvStream::poll_data(&mut wt_uni, &mut cx) else {
        panic!("expected payload from WebTransport uni stream queued behind stalled streams");
    };
    assert_eq!(payload.chunk(), b"hello");

    // Keep driving uni acceptance until any remaining staggered 40ms deadlines elapse.
    let mut sweep_fut = std::pin::pin!(session.incoming().accept_uni());
    while stopped_zero.lock().unwrap().len() < 6 {
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "timed out waiting for remaining stalled 0-byte uni streams to receive STOP_SENDING"
        );
        assert!(sweep_fut.as_mut().poll(&mut cx).is_pending());
        if stopped_zero.lock().unwrap().len() == 6 {
            break;
        }
        std::thread::park_timeout(Duration::from_millis(20));
    }
    assert_eq!(
        stopped_zero.lock().unwrap().len(),
        6,
        "all 6 stalled 0-byte uni streams must receive STOP_SENDING upon header timeout"
    );

    // 3) Non-minimal fragmented QUIC varint encodings of critical HTTP/3 stream types (2-byte `0x40
    //    0x00` Control, 4-byte `0x80 0x00 0x00 0x02` QPACK Encoder, and 8-byte `0xc0 0x00 ... 0x03`
    //    QPACK Decoder) must retain critical-stream headroom even when
    //    `non_critical_pending_limit()` is already saturated by incomplete `0x54` WebTransport
    //    headers, whereas a non-zero multi-byte prefix (`0x41`, `0x80 0x01`) is immediately
    //    rejected as non-critical.
    for (ctrl_prefix, ctrl_rest) in [
        (&b"\x40"[..], &b"\x00"[..]),
        (&b"\x80\x00"[..], &b"\x00\x00"[..]),
        (&b"\xc0\x00\x00\x00"[..], &b"\x00\x00\x00\x00"[..]),
    ] {
        let stopped_frag = Arc::new(Mutex::new(Vec::new()));
        let mut frag_queue = VecDeque::new();

        // Fill `non_critical_pending_limit()` (2) with stalled `0x40 0x54` WebTransport streams.
        for i in 0..2 {
            let mut incomplete_wt =
                MockStream::new(6 + i * 4, Some(Bytes::from_static(b"\x40\x54")));
            incomplete_wt.stay_open = true;
            incomplete_wt.stop_sending_codes = Some(stopped_frag.clone());
            frag_queue.push_back(incomplete_wt);
        }

        // Non-zero multi-byte prefixes (`0x41`, `0x80 0x01`) cannot decode to <= 0x03 and must
        // be rejected immediately without consuming critical headroom.
        for (id, non_crit_prefix) in [(14, &b"\x41"[..]), (18, &b"\x80\x01"[..])] {
            let mut non_crit = MockStream::new(id, Some(Bytes::copy_from_slice(non_crit_prefix)));
            non_crit.stay_open = true;
            non_crit.stop_sending_codes = Some(stopped_frag.clone());
            frag_queue.push_back(non_crit);
        }

        // Fragmented Control stream (`0x00` encoded in 2, 4, or 8 bytes) + fragmented QPACK
        // Encoder (`0x40 0x02`) and QPACK Decoder (`0x80 0x00 0x00 0x03`) streams.
        let mut raw_settings = settings_stream(true, true).data.unwrap();
        assert_eq!(raw_settings.split_to(1).as_ref(), b"\x00");
        let mut ctrl_tail = BytesMut::from(ctrl_rest);
        ctrl_tail.extend_from_slice(&raw_settings);

        let ctrl_gate = Arc::new(Mutex::new(Gate {
            open: false,
            reset: false,
            extra_data: Some(ctrl_tail.freeze()),
            waiter: None,
        }));
        let mut frag_ctrl = MockStream::new(2, Some(Bytes::copy_from_slice(ctrl_prefix)));
        frag_ctrl.gate_after_initial = true;
        frag_ctrl.gate = Some(ctrl_gate.clone());
        frag_ctrl.stop_sending_codes = Some(stopped_frag.clone());
        frag_queue.push_back(frag_ctrl);

        let qpack_enc_gate = Arc::new(Mutex::new(Gate {
            open: false,
            reset: false,
            extra_data: Some(Bytes::from_static(b"\x02")),
            waiter: None,
        }));
        let mut frag_qpack_enc = MockStream::new(22, Some(Bytes::from_static(b"\x40")));
        frag_qpack_enc.stay_open = true;
        frag_qpack_enc.gate_after_initial = true;
        frag_qpack_enc.gate = Some(qpack_enc_gate.clone());
        frag_qpack_enc.stop_sending_codes = Some(stopped_frag.clone());
        frag_queue.push_back(frag_qpack_enc);

        let qpack_dec_gate = Arc::new(Mutex::new(Gate {
            open: false,
            reset: false,
            extra_data: Some(Bytes::from_static(b"\x00\x03")),
            waiter: None,
        }));
        let mut frag_qpack_dec = MockStream::new(26, Some(Bytes::from_static(b"\x80\x00")));
        frag_qpack_dec.stay_open = true;
        frag_qpack_dec.gate_after_initial = true;
        frag_qpack_dec.gate = Some(qpack_dec_gate.clone());
        frag_qpack_dec.stop_sending_codes = Some(stopped_frag.clone());
        frag_queue.push_back(frag_qpack_dec);

        // Also feed an ambiguous `0x40` prefix (stream 30) that later completes its stream-type
        // varint to `0x54` (WebTransport, still missing session_id): while only `0x40` is read,
        // it must not be rejected, and once `0x54` arrives it must be immediately rejected as
        // excess non-critical (`H3_WEBTRANSPORT_BUFFERED_STREAM_REJECTED`).
        let disguised_wt_gate = Arc::new(Mutex::new(Gate {
            open: false,
            reset: false,
            extra_data: Some(Bytes::from_static(b"\x54")),
            waiter: None,
        }));
        let mut disguised_wt = MockStream::new(30, Some(Bytes::from_static(b"\x40")));
        disguised_wt.stay_open = true;
        disguised_wt.gate_after_initial = true;
        disguised_wt.gate = Some(disguised_wt_gate.clone());
        disguised_wt.stop_sending_codes = Some(stopped_frag.clone());
        frag_queue.push_back(disguised_wt);

        let connect_gate = Arc::new(Mutex::new(Gate::default()));
        let mut connect = http_stream(0, true);
        connect.gate = Some(connect_gate);
        let transport = QueuedUniConn {
            uni_queue: Arc::new(Mutex::new(frag_queue)),
            uni_waiter: Arc::default(),
            bidi: VecDeque::from([connect]),
        };

        let mut builder = server_builder(2);
        builder.send_grease(false);
        let mut conn = ready(builder.build(transport)).unwrap();
        let resolver = ready(conn.accept()).unwrap().unwrap();
        let (req, stream) = ready(resolver.resolve_request()).unwrap();
        let upgrade = ConnectRequest::from_request(&req).unwrap();

        let waker = Waker::from(Arc::new(ThreadWake(std::thread::current())));
        let mut cx = Context::from_waker(&waker);
        let mut accept_fut = std::pin::pin!(WebTransportSession::accept(upgrade, stream, conn));
        assert!(
            accept_fut.as_mut().poll(&mut cx).is_pending(),
            "accept should wait while fragmented control stream header is still incomplete"
        );

        let rejected_ids: Vec<u64> = stopped_frag
            .lock()
            .unwrap()
            .iter()
            .map(|&(id, _)| id)
            .collect();
        assert_eq!(
            rejected_ids,
            vec![14, 18],
            "only non-zero multi-byte prefixes (14, 18) may be rejected; critical candidates (2, 22, 26) must remain in critical headroom"
        );

        // Deliver the remaining bytes of the Control, QPACK, and disguised-WebTransport headers.
        disguised_wt_gate.lock().unwrap().release();
        ctrl_gate.lock().unwrap().release();
        qpack_enc_gate.lock().unwrap().release();
        qpack_dec_gate.lock().unwrap().release();

        let Poll::Ready(Ok(session)) = accept_fut.as_mut().poll(&mut cx) else {
            panic!(
                "fragmented non-minimal Control stream prefix {ctrl_prefix:?} must complete handshake once remaining bytes arrive"
            );
        };
        // Drive one more uni poll so QPACK (22, 26) forward cleanly to h3 and stream 30 is swept.
        assert!(
            std::pin::pin!(session.incoming().accept_uni())
                .poll(&mut cx)
                .is_pending()
        );
        assert_eq!(
            stopped_frag.lock().unwrap().as_slice(),
            &[
                (14, Code::H3_STREAM_CREATION_ERROR.value()),
                (18, Code::H3_STREAM_CREATION_ERROR.value()),
                (30, Code::H3_WEBTRANSPORT_BUFFERED_STREAM_REJECTED.value()),
            ],
            "disguised 0x40->0x54 stream (30) must be evicted once revealed, while critical streams (2, 22, 26) must never receive STOP_SENDING"
        );
    }
}

fn block_on_thread<T>(future: impl Future<Output = T>) -> T {
    let waker = Waker::from(Arc::new(ThreadWake(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut future = std::pin::pin!(future);
    loop {
        match future.as_mut().poll(&mut cx) {
            Poll::Ready(value) => return value,
            Poll::Pending => std::thread::park(),
        }
    }
}

#[test]
fn concurrent_drain_and_close_across_threads_never_lose_send_slot_or_close_capsule() {
    for iter in 0..400u32 {
        let mut transport = configured_transport();
        let recv_gate = transport.control.clone();
        let send_gate = Arc::new(Mutex::new(SendGate::default()));
        let mut request = http_stream(0, true);
        request.gate = Some(recv_gate);
        request.send_gate = Some(send_gate.clone());
        transport.input.push_front(request);

        let mut conn = ready(server_builder(16).send_grease(false).build(transport)).unwrap();
        let resolver = ready(conn.accept()).unwrap().unwrap();
        let (req, stream) = ready(resolver.resolve_request()).unwrap();
        let upgrade = ConnectRequest::from_request(&req).unwrap();
        let session = Arc::new(ready(WebTransportSession::accept(upgrade, stream, conn)).unwrap());

        let barrier = std::sync::Barrier::new(3);
        let (drain1_res, drain2_res, close_res) = std::thread::scope(|s| {
            let s1 = session.clone();
            let b1 = &barrier;
            let t1 = s.spawn(move || {
                b1.wait();
                block_on_thread(s1.drain_session())
            });

            let s2 = session.clone();
            let b2 = &barrier;
            let t2 = s.spawn(move || {
                b2.wait();
                if iter % 2 == 0 {
                    std::thread::yield_now();
                }
                block_on_thread(s2.drain_session())
            });

            let s3 = session.clone();
            let b3 = &barrier;
            let t3 = s.spawn(move || {
                b3.wait();
                for _ in 0..(iter % 4) {
                    std::thread::yield_now();
                }
                block_on_thread(s3.close_session(2026 + iter, "bye"))
            });

            (t1.join().unwrap(), t2.join().unwrap(), t3.join().unwrap())
        });

        assert!(
            close_res.is_ok(),
            "iteration {iter}: close_session failed concurrently with drain_session: {close_res:?}"
        );
        for (idx, res) in [(1, drain1_res), (2, drain2_res)] {
            match res {
                Ok(()) => {}
                Err(StreamError::StreamError {
                    code: Code::H3_REQUEST_CANCELLED,
                    ..
                }) => {}
                other => panic!(
                    "iteration {iter}: drain_session #{idx} returned unexpected error: {other:?}"
                ),
            }
        }
        assert_eq!(ready(session.closed()), SessionClose::Local);

        // Verify the wire output recorded on the CONNECT send stream ended with
        // the CLOSE_WEBTRANSPORT_SESSION capsule and stream FIN.
        let gate = send_gate.lock().unwrap();
        assert!(
            gate.finished,
            "iteration {iter}: CONNECT send stream was not finished"
        );
        assert!(
            gate.reset_code.is_none(),
            "iteration {iter}: CONNECT send stream was unexpectedly reset: {:?}",
            gate.reset_code
        );
        let mut wire = gate.sent.clone().freeze();
        let mut capsule_payload = BytesMut::new();
        while wire.has_remaining() {
            let frame_type = VarInt::decode(&mut wire).unwrap().into_inner();
            let frame_len = VarInt::decode(&mut wire).unwrap().into_inner() as usize;
            let payload = wire.copy_to_bytes(frame_len);
            if frame_type == 0 {
                capsule_payload.extend_from_slice(&payload);
            }
        }
        let mut parser = CapsuleParser::default();
        let mut saw_drain = false;
        parser
            .feed(&mut capsule_payload.freeze(), &mut saw_drain)
            .expect("valid outbound capsule stream");
        assert_eq!(
            parser.finish().expect("complete outbound capsule stream"),
            Some((2026 + iter, "bye".to_string()))
        );
    }
}

#[test]
fn cancelled_close_session_after_send_data_is_terminal_and_blocks_trailing_capsules_or_opens() {
    for block_on_finish in [true, false] {
        let mut transport = configured_transport();
        let recv_gate = transport.control.clone();
        let send_gate = Arc::new(Mutex::new(SendGate::default()));
        let stop_sending_log: StopSendingLog = Arc::default();
        let mut request = http_stream(0, true);
        request.gate = Some(recv_gate);
        request.send_gate = Some(send_gate.clone());
        request.stop_sending_codes = Some(stop_sending_log.clone());
        transport.input.push_front(request);

        let mut conn = ready(server_builder(16).send_grease(false).build(transport)).unwrap();
        let resolver = ready(conn.accept()).unwrap().unwrap();
        let (req, stream) = ready(resolver.resolve_request()).unwrap();
        let upgrade = ConnectRequest::from_request(&req).unwrap();
        let session = ready(WebTransportSession::accept(upgrade, stream, conn)).unwrap();

        // Start a pending `open_uni()` waiting on QUIC stream credit before `close_session()`.
        let open_sig = Arc::new(Signal::default());
        let open_waker = Waker::from(open_sig.clone());
        let mut cx_open = Context::from_waker(&open_waker);
        let mut opening = Box::pin(session.open_uni());
        assert!(opening.as_mut().poll(&mut cx_open).is_pending());

        // Block either inside `finish()` (after `send_data()` has already transmitted the CLOSE
        // capsule) or inside `send_data()`.
        {
            let mut gate = send_gate.lock().unwrap();
            if block_on_finish {
                gate.finish_blocked = true;
            } else {
                gate.blocked = true;
            }
        }

        let close_sig = Arc::new(Signal::default());
        let close_waker = Waker::from(close_sig);
        let mut cx_close = Context::from_waker(&close_waker);
        let sent_len_before_cancel = {
            let mut close_fut = std::pin::pin!(session.close_session(4000, "closing now"));
            assert!(close_fut.as_mut().poll(&mut cx_close).is_pending());

            if block_on_finish {
                assert!(
                    !send_gate.lock().unwrap().sent.is_empty(),
                    "CLOSE capsule bytes must already be written before finish() pends"
                );
            }

            // Even before `close_fut` completes or is dropped, pending stream opens must wake
            // and reject because the session is now closing.
            assert!(
                open_sig.fired(),
                "initiating close_session must wake pending open_uni()"
            );
            assert!(matches!(
                opening.as_mut().poll(&mut cx_open),
                Poll::Ready(Err(StreamError::StreamError {
                    code: Code::H3_REQUEST_CANCELLED,
                    ..
                }))
            ));
            drop(opening);

            let len = send_gate.lock().unwrap().sent.len();
            // Cancel `close_fut` by dropping the scope while `finish()` / `send_data()` is pending.
            len
        };

        // Dropping the in-flight close operation must abort the CONNECT stream and transition
        // the session permanently to `SessionClose::Local`.
        assert_eq!(
            send_gate.lock().unwrap().reset_code,
            Some(Code::H3_REQUEST_CANCELLED.value()),
            "cancelled close_session must reset the CONNECT send stream (block_on_finish={block_on_finish})"
        );
        assert_eq!(
            stop_sending_log.lock().unwrap().as_slice(),
            &[(0, Code::H3_REQUEST_CANCELLED.value())],
            "cancelled close_session must send STOP_SENDING on CONNECT recv stream"
        );
        assert_eq!(ready(session.closed()), SessionClose::Local);

        // Unblock transport credit and verify subsequent `drain_session()`, `close_session()`,
        // `open_bi()`, and `open_uni()` all fail immediately without appending any bytes.
        {
            let mut gate = send_gate.lock().unwrap();
            gate.blocked = false;
            gate.finish_blocked = false;
        }
        assert!(matches!(
            ready(session.drain_session()),
            Err(StreamError::StreamError {
                code: Code::H3_REQUEST_CANCELLED,
                ..
            })
        ));
        assert!(matches!(
            ready(session.close_session(4001, "retry")),
            Err(StreamError::StreamError {
                code: Code::H3_REQUEST_CANCELLED,
                ..
            })
        ));
        assert_eq!(
            send_gate.lock().unwrap().sent.len(),
            sent_len_before_cancel,
            "no trailing DRAIN or duplicate CLOSE bytes may be written after cancelled close_session"
        );
        assert!(ready(session.open_bi()).is_err());
        assert!(ready(session.open_uni()).is_err());

        // `split()` must still succeed cleanly without panicking on an empty `control_send` slot.
        let (_conn, _stream) = session.split();
    }
}

async fn handshake_with_timeout(
    mut transport: MockConnection,
    timeout: Option<Duration>,
) -> Result<WebTransportSession<MockConnection, Bytes>, StreamError> {
    let mut request = http_stream(0, true);
    request.gate = Some(transport.control.clone());
    transport.input.push_front(request);
    let mut conn = server_builder(16)
        .send_grease(false)
        .build(transport)
        .await
        .unwrap();
    let resolver = conn.accept().await.unwrap().unwrap();
    let (req, stream) = resolver.resolve_request().await?;
    let upgrade = ConnectRequest::from_request(&req)?;
    WebTransportSession::accept_with_timeout(upgrade, stream, conn, timeout).await
}

async fn handshake_until(
    mut transport: MockConnection,
    deadline: impl Future<Output = ()>,
) -> Result<WebTransportSession<MockConnection, Bytes>, StreamError> {
    let mut request = http_stream(0, true);
    request.gate = Some(transport.control.clone());
    transport.input.push_front(request);
    let mut conn = server_builder(16)
        .send_grease(false)
        .build(transport)
        .await
        .unwrap();
    let resolver = conn.accept().await.unwrap().unwrap();
    let (req, stream) = resolver.resolve_request().await?;
    let upgrade = ConnectRequest::from_request(&req)?;
    WebTransportSession::accept_until(upgrade, stream, conn, deadline).await
}

#[test]
fn accept_until_and_accept_with_timeout_fail_with_h3_settings_error_when_settings_missing() {
    // 1. Deterministic manual deadline via `accept_until`.
    {
        let transport = MockConnection::default();
        let closed_with = transport.closed_with.clone();
        let deadline_gate = Arc::new(Mutex::new(Gate::default()));
        let deadline_gate_fut = deadline_gate.clone();
        let deadline = poll_fn(move |cx| {
            let mut gate = deadline_gate_fut.lock().unwrap();
            if gate.open {
                Poll::Ready(())
            } else {
                gate.waiter = Some(cx.waker().clone());
                Poll::Pending
            }
        });

        let signal = Arc::new(Signal::default());
        let waker = Waker::from(signal.clone());
        let mut cx = Context::from_waker(&waker);
        let mut accept = std::pin::pin!(handshake_until(transport, deadline));
        assert!(accept.as_mut().poll(&mut cx).is_pending());
        assert!(closed_with.lock().unwrap().is_empty());

        deadline_gate.lock().unwrap().release();
        assert!(signal.fired());
        assert!(matches!(
            accept.as_mut().poll(&mut cx),
            Poll::Ready(Err(StreamError::ConnectionError(ConnectionError::Local {
                error: LocalError::Application {
                    code: Code::H3_SETTINGS_ERROR,
                    ..
                },
            })))
        ));
        assert_eq!(
            closed_with.lock().unwrap().first(),
            Some(&(
                Code::H3_SETTINGS_ERROR,
                Bytes::from_static(b"timed out waiting for client SETTINGS"),
            ))
        );
    }

    // 2. Zero-duration timeout via `accept_with_timeout(..., Some(Duration::ZERO))`.
    {
        let transport = MockConnection::default();
        let closed_with = transport.closed_with.clone();
        let result = ready(handshake_with_timeout(transport, Some(Duration::ZERO)));
        assert!(matches!(
            result,
            Err(StreamError::ConnectionError(ConnectionError::Local {
                error: LocalError::Application {
                    code: Code::H3_SETTINGS_ERROR,
                    ..
                },
            }))
        ));
        assert_eq!(
            closed_with.lock().unwrap().first(),
            Some(&(
                Code::H3_SETTINGS_ERROR,
                Bytes::from_static(b"timed out waiting for client SETTINGS"),
            ))
        );
    }

    // 3. Wall-clock timer via `accept_with_timeout(..., Some(Duration::from_millis(40)))`.
    {
        let transport = MockConnection::default();
        let closed_with = transport.closed_with.clone();
        let result = block_on_thread(handshake_with_timeout(
            transport,
            Some(Duration::from_millis(40)),
        ));
        assert!(matches!(
            result,
            Err(StreamError::ConnectionError(ConnectionError::Local {
                error: LocalError::Application {
                    code: Code::H3_SETTINGS_ERROR,
                    ..
                },
            }))
        ));
        assert_eq!(
            closed_with.lock().unwrap().first(),
            Some(&(
                Code::H3_SETTINGS_ERROR,
                Bytes::from_static(b"timed out waiting for client SETTINGS"),
            ))
        );
    }
}

#[test]
fn delayed_settings_before_deadline_establish_session_and_post_accept_streams_outlive_deadline() {
    let transport = MockConnection::default();
    let incoming = transport.incoming.clone();
    let closed_with = transport.closed_with.clone();

    let signal = Arc::new(Signal::default());
    let waker = Waker::from(signal.clone());
    let mut cx = Context::from_waker(&waker);
    let session = {
        let mut accept = std::pin::pin!(handshake_with_timeout(
            transport,
            Some(Duration::from_millis(50)),
        ));
        assert!(accept.as_mut().poll(&mut cx).is_pending());

        // Deliver valid SETTINGS before the 50ms establishment timeout fires.
        incoming
            .lock()
            .unwrap()
            .deliver(settings_stream(true, true));
        assert!(signal.fired());
        let Poll::Ready(Ok(session)) = accept.as_mut().poll(&mut cx) else {
            panic!("expected WebTransportSession::accept_with_timeout to succeed");
        };
        session
    };

    // Wait well past the original 50ms establishment deadline and confirm the
    // established session remains open and handles streams and capsules normally.
    std::thread::sleep(Duration::from_millis(80));
    assert!(closed_with.lock().unwrap().is_empty());

    let mut uni_fut = std::pin::pin!(session.incoming().accept_uni());
    assert!(uni_fut.as_mut().poll(&mut cx).is_pending());
    let mut uni_header: WriteBuf<&'static [u8]> =
        UniStreamHeader::WebTransportUni(session.session_id()).into();
    incoming.lock().unwrap().deliver(MockStream::new(
        6,
        Some(Bytes::from(
            [
                uni_header.copy_to_bytes(uni_header.remaining()).as_ref(),
                b"after-deadline",
            ]
            .concat(),
        )),
    ));
    let Poll::Ready(Ok(Some((sid, mut uni_recv)))) = uni_fut.as_mut().poll(&mut cx) else {
        panic!("expected unidirectional WebTransport stream after establishment deadline");
    };
    assert_eq!(sid, session.session_id());
    let chunk = ready(poll_fn(|cx| quic::RecvStream::poll_data(&mut uni_recv, cx)))
        .unwrap()
        .unwrap();
    assert_eq!(&chunk[..], b"after-deadline");

    let mut bi_header: WriteBuf<&'static [u8]> =
        BidiStreamHeader::WebTransportBidi(session.session_id()).into();
    session
        .incoming()
        .conn
        .lock()
        .unwrap()
        .inner
        .conn
        .inner
        .input
        .push_back(MockStream::new(
            4,
            Some(bi_header.copy_to_bytes(bi_header.remaining())),
        ));
    let Some(AcceptedBi::BidiStream(bi_sid, _)) = ready(session.incoming().accept_bi()).unwrap()
    else {
        panic!("expected bidirectional WebTransport stream after establishment deadline");
    };
    assert_eq!(bi_sid, session.session_id());
    assert!(ready(session.drain_session()).is_ok());
}

#[test]
fn accept_deadline_aborts_connect_stream_when_sending_acceptance_response_stalls() {
    let mut transport = configured_transport();
    let closed_with = transport.closed_with.clone();
    let send_gate = Arc::new(Mutex::new(SendGate {
        blocked: true,
        ..Default::default()
    }));
    let stop_sending_log: StopSendingLog = Arc::default();
    let mut request = http_stream(0, true);
    request.gate = Some(transport.control.clone());
    request.send_gate = Some(send_gate.clone());
    request.stop_sending_codes = Some(stop_sending_log.clone());
    transport.input.push_front(request);

    let deadline_gate = Arc::new(Mutex::new(Gate::default()));
    let deadline_gate_fut = deadline_gate.clone();
    let deadline = poll_fn(move |cx| {
        let mut gate = deadline_gate_fut.lock().unwrap();
        if gate.open {
            Poll::Ready(())
        } else {
            gate.waiter = Some(cx.waker().clone());
            Poll::Pending
        }
    });

    let mut conn = ready(server_builder(16).send_grease(false).build(transport)).unwrap();
    let resolver = ready(conn.accept()).unwrap().unwrap();
    let (req, stream) = ready(resolver.resolve_request()).unwrap();
    let upgrade = ConnectRequest::from_request(&req).unwrap();

    let signal = Arc::new(Signal::default());
    let waker = Waker::from(signal.clone());
    let mut cx = Context::from_waker(&waker);
    let mut accept = std::pin::pin!(WebTransportSession::accept_until(
        upgrade, stream, conn, deadline,
    ));
    assert!(
        accept.as_mut().poll(&mut cx).is_pending(),
        "accept_until should pend when 200 OK send_response is blocked on flow control"
    );
    assert!(send_gate.lock().unwrap().waiter.is_some());
    assert!(closed_with.lock().unwrap().is_empty());

    deadline_gate.lock().unwrap().release();
    assert!(signal.fired());
    assert!(matches!(
        accept.as_mut().poll(&mut cx),
        Poll::Ready(Err(StreamError::StreamError {
            code: Code::H3_REQUEST_CANCELLED,
            ..
        }))
    ));
    assert_eq!(
        send_gate.lock().unwrap().reset_code,
        Some(Code::H3_REQUEST_CANCELLED.value()),
        "stalled acceptance timeout must reset the CONNECT send stream"
    );
    assert_eq!(
        stop_sending_log.lock().unwrap().as_slice(),
        &[(0, Code::H3_REQUEST_CANCELLED.value())],
        "stalled acceptance timeout must stop the CONNECT receive stream"
    );
    assert!(
        !closed_with
            .lock()
            .unwrap()
            .iter()
            .any(|(code, _)| *code == Code::H3_SETTINGS_ERROR),
        "valid peer SETTINGS must not trigger H3_SETTINGS_ERROR when only the CONNECT stream stalled"
    );
}

#[test]
fn dropping_accept_while_awaiting_settings_releases_resources_and_wakers_cleanly() {
    let signal = Arc::new(Signal::default());
    {
        let transport = MockConnection::default();
        let waker = Waker::from(signal.clone());
        let mut cx = Context::from_waker(&waker);
        let mut accept = std::pin::pin!(handshake_with_timeout(
            transport,
            Some(Duration::from_millis(40)),
        ));
        assert!(accept.as_mut().poll(&mut cx).is_pending());
        assert!(Arc::strong_count(&signal) >= 2);
    }

    // Wait past the cancelled timer's 40ms expiration so any background timer
    // entry finishes clearing and verify no waker reference remains leaked.
    std::thread::sleep(Duration::from_millis(60));
    assert_eq!(
        Arc::strong_count(&signal),
        1,
        "cancelled accept_with_timeout must release all cloned task wakers"
    );
    assert!(
        !signal.fired(),
        "cancelled accept_with_timeout timer must not wake a dropped task"
    );
}

#[test]
fn ordinary_http3_requests_do_not_wait_for_peer_settings() {
    let mut post_headers = Vec::new();
    let header = h3::proto::headers::Header::request(
        Method::POST,
        "https://example.org/upload".parse().unwrap(),
        http::HeaderMap::new(),
        http::Extensions::new(),
    )
    .unwrap();
    h3::qpack::encode_stateless(&mut post_headers, header).unwrap();
    let mut post_wire = BytesMut::new();
    let mut hdr_frame: WriteBuf<&'static [u8]> = Frame::Headers(post_headers.into()).into();
    post_wire.extend_from_slice(&hdr_frame.copy_to_bytes(hdr_frame.remaining()));
    let mut data_frame: WriteBuf<Bytes> = Frame::Data(Bytes::from_static(b"payload")).into();
    post_wire.extend_from_slice(&data_frame.copy_to_bytes(data_frame.remaining()));

    let mut transport = MockConnection::default();
    let get_send = Arc::new(Mutex::new(SendGate::default()));
    let post_send = Arc::new(Mutex::new(SendGate::default()));
    let mut get_stream = http_stream(0, false);
    get_stream.send_gate = Some(get_send.clone());
    let mut post_stream = MockStream::new(4, Some(post_wire.freeze()));
    post_stream.send_gate = Some(post_send.clone());
    transport.input.extend([get_stream, post_stream]);

    // Peer never sends an HTTP/3 control stream or SETTINGS frame.
    let mut conn = ready(server_builder(16).send_grease(false).build(transport)).unwrap();
    assert!(matches!(conn.settings(), Cow::Owned(_)));

    // GET resolves and responds immediately without waiting for SETTINGS.
    let get_resolver = ready(conn.accept()).unwrap().unwrap();
    let (get_req, mut get_resp) = ready(get_resolver.resolve_request()).unwrap();
    assert_eq!(get_req.method(), Method::GET);
    ready(get_resp.send_response(Response::builder().status(StatusCode::OK).body(()).unwrap()))
        .unwrap();
    ready(get_resp.finish()).unwrap();
    assert!(get_send.lock().unwrap().finished);

    // POST resolves, reads body, and responds immediately without waiting for SETTINGS.
    let post_resolver = ready(conn.accept()).unwrap().unwrap();
    let (post_req, mut post_resp) = ready(post_resolver.resolve_request()).unwrap();
    assert_eq!(post_req.method(), Method::POST);
    let mut body = ready(post_resp.recv_data()).unwrap().unwrap();
    assert_eq!(body.copy_to_bytes(body.remaining()), &b"payload"[..]);
    assert!(ready(post_resp.recv_data()).unwrap().is_none());
    ready(
        post_resp.send_response(
            Response::builder()
                .status(StatusCode::CREATED)
                .body(())
                .unwrap(),
        ),
    )
    .unwrap();
    ready(post_resp.send_data(Bytes::from_static(b"ack"))).unwrap();
    ready(post_resp.finish()).unwrap();
    assert!(post_send.lock().unwrap().finished);
}
