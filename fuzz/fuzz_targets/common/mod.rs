#![allow(dead_code)]

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::task::{Context, Poll, Wake, Waker};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use h3::error::Code;
use h3::ext::Protocol;
use h3::proto::frame::{Frame, SettingId, Settings};
use h3::proto::headers::Header;
use h3::quic::{
    self, ConnectionErrorIncoming, OpenStreams, SendStreamUnframed, StreamErrorIncoming, StreamId,
    WriteBuf,
};
use h3_datagram::datagram::EncodedDatagram;
use h3_datagram::quic_traits::{
    DatagramConnectionExt, RecvDatagram, SendDatagram, SendDatagramErrorIncoming,
};
use http::{Extensions, HeaderMap, Method};
use salvo_http3::webtransport::server::{ConnectRequest, WebTransportSession, server_builder};

/// HTTP/3 `WT_SESSION_GONE` stream error code (`0x170d7b68`).
pub const WT_SESSION_GONE: u64 = 0x170d_7b68;

/// Maximum RFC 9000 variable-length integer value (`2^62 - 1`).
pub const MAX_VARINT: u64 = (1 << 62) - 1;

#[derive(Default)]
struct FlagWake(AtomicBool);

impl Wake for FlagWake {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// Polls `future` synchronously until it either resolves (`Some(output)`) or stalls
/// without self-waking (`None`), capped at `max_polls` iterations.
pub fn drive_until_stalled<F: Future>(future: F, max_polls: usize) -> Option<F::Output> {
    let flag = Arc::new(FlagWake::default());
    let waker = Waker::from(flag.clone());
    let mut cx = Context::from_waker(&waker);
    let mut future = std::pin::pin!(future);
    for _ in 0..max_polls {
        flag.0.store(false, Ordering::Relaxed);
        match future.as_mut().poll(&mut cx) {
            Poll::Ready(output) => return Some(output),
            Poll::Pending => {
                if !flag.0.load(Ordering::Relaxed) {
                    return None;
                }
            }
        }
    }
    None
}

/// Polls a pinned future by reference until it resolves or stalls without self-waking.
pub fn drive_pinned_until_stalled<F: Future>(
    mut future: std::pin::Pin<&mut F>,
    max_polls: usize,
) -> Option<F::Output> {
    let flag = Arc::new(FlagWake::default());
    let waker = Waker::from(flag.clone());
    let mut cx = Context::from_waker(&waker);
    for _ in 0..max_polls {
        flag.0.store(false, Ordering::Relaxed);
        match future.as_mut().poll(&mut cx) {
            Poll::Ready(output) => return Some(output),
            Poll::Pending => {
                if !flag.0.load(Ordering::Relaxed) {
                    return None;
                }
            }
        }
    }
    None
}

/// Encodes `value` (`<= 2^62 - 1`) as an RFC 9000 varint using a requested width
/// (`1`, `2`, `4`, or `8` bytes), upgrading automatically to the minimum legal width
/// if `value` does not fit in the requested width.
pub fn encode_varint_with_width(value: u64, requested_width: u8, out: &mut BytesMut) {
    let clamped = value.min(MAX_VARINT);
    let min_width = if clamped <= 0x3f {
        1
    } else if clamped <= 0x3fff {
        2
    } else if clamped <= 0x3fff_ffff {
        4
    } else {
        8
    };
    let width = match requested_width {
        1 => 1,
        2 => 2,
        4 => 4,
        _ => 8,
    }
    .max(min_width);

    match width {
        1 => out.put_u8(clamped as u8),
        2 => out.put_u16((clamped as u16) | 0x4000),
        4 => out.put_u32((clamped as u32) | 0x8000_0000),
        _ => out.put_u64(clamped | 0xc000_0000_0000_0000),
    }
}

/// Splits `bytes` into `StreamEvent` chunks driven by `plan`, optionally inserting
/// single-poll `PendingOnce` boundaries before chunks to exercise async resumption.
pub fn chunk_bytes_with_plan(
    mut bytes: Bytes,
    plan: &[u8],
    terminal: StreamEvent,
) -> VecDeque<StreamEvent> {
    let mut events = VecDeque::new();
    let mut idx = 0usize;
    while !bytes.is_empty() && events.len() < 128 {
        let ctrl = plan.get(idx % plan.len().max(1)).copied().unwrap_or(8);
        idx = idx.wrapping_add(1);
        if (ctrl & 0x80) != 0 {
            events.push_back(StreamEvent::PendingOnce);
        }
        let step = usize::from((ctrl & 0x3f).max(1)).min(bytes.len());
        events.push_back(StreamEvent::Data(bytes.split_to(step)));
    }
    if !bytes.is_empty() {
        events.push_back(StreamEvent::Data(bytes));
    }
    events.push_back(terminal);
    events
}

/// Events scripted on an incoming mock QUIC stream.
#[derive(Clone, Debug)]
pub enum StreamEvent {
    /// Deliver a chunk of stream payload bytes.
    Data(Bytes),
    /// Yield `Poll::Pending` once while waking the caller waker immediately.
    PendingOnce,
    /// Clean end-of-stream (`FIN`).
    Fin,
    /// Keep the stream open indefinitely without delivering `FIN`.
    Stalled,
    /// Simulate peer `RESET_STREAM` with the given QUIC application error code.
    Reset(u64),
    /// Simulate a connection-level incoming close error on this stream.
    ConnError(u64),
}

/// Events scripted on the incoming QUIC datagram queue.
#[derive(Clone, Debug)]
pub enum DatagramEvent {
    /// Deliver a raw QUIC datagram payload (including HTTP/3 quarter-stream-ID prefix).
    Packet(Bytes),
    /// Yield `Poll::Pending` once while waking the caller waker immediately.
    PendingOnce,
    /// Terminate datagram reception with an application close code.
    ConnClose(u64),
}

/// Captured outbound data and lifecycle state for a mock send stream.
#[derive(Clone, Debug, Default)]
pub struct SentStreamRecord {
    pub bytes: BytesMut,
    pub finished: bool,
    pub reset_code: Option<u64>,
}

#[derive(Default)]
struct TransportState {
    incoming_uni: VecDeque<MockStream>,
    uni_waiter: Option<Waker>,
    incoming_bidi: VecDeque<MockStream>,
    bidi_waiter: Option<Waker>,
    bidi_close_code: Option<u64>,
    uni_close_code: Option<u64>,
    next_server_bidi_id: u64,
    next_server_uni_id: u64,
    uni_stop_sending: Vec<(u64, u64)>,
    bidi_stop_sending: Vec<(u64, u64)>,
    sent_streams: BTreeMap<u64, SentStreamRecord>,
    incoming_datagrams: VecDeque<DatagramEvent>,
    datagram_waiter: Option<Waker>,
    sent_datagrams: VecDeque<Bytes>,
    fail_send_datagram: Option<SendDatagramErrorIncoming>,
    conn_closed: Option<(u64, Vec<u8>)>,
}

/// External controller handle for inspecting and feeding a [`MockConnection`].
#[derive(Clone, Default)]
pub struct MockHandle {
    state: Arc<Mutex<TransportState>>,
}

impl MockHandle {
    /// Creates a new transport pair `(MockConnection, MockHandle)`.
    pub fn pair() -> (MockConnection, Self) {
        let handle = Self::default();
        let conn = MockConnection {
            state: handle.state.clone(),
        };
        (conn, handle)
    }

    /// Enqueues an incoming client-initiated unidirectional stream (`id % 4 == 2`).
    pub fn push_uni(&self, id: u64, events: VecDeque<StreamEvent>) {
        let stream = MockStream::new_uni(id, events, Arc::downgrade(&self.state));
        let mut guard = self.state.lock().expect("mock transport lock");
        guard.incoming_uni.push_back(stream);
        if let Some(waker) = guard.uni_waiter.take() {
            drop(guard);
            waker.wake();
        }
    }

    /// Enqueues an incoming client-initiated bidirectional stream (`id % 4 == 0`).
    pub fn push_bidi(&self, id: u64, events: VecDeque<StreamEvent>) {
        let stream = MockStream::new_bidi(id, events, Arc::downgrade(&self.state));
        let mut guard = self.state.lock().expect("mock transport lock");
        guard.incoming_bidi.push_back(stream);
        if let Some(waker) = guard.bidi_waiter.take() {
            drop(guard);
            waker.wake();
        }
    }

    /// Configures `poll_accept_bidi` (and optionally `poll_accept_recv`) to return
    /// `ApplicationClose` once queued streams are drained.
    pub fn set_close_codes(&self, bidi_code: Option<u64>, uni_code: Option<u64>) {
        let mut guard = self.state.lock().expect("mock transport lock");
        guard.bidi_close_code = bidi_code;
        guard.uni_close_code = uni_code;
        let w1 = guard.bidi_waiter.take();
        let w2 = guard.uni_waiter.take();
        drop(guard);
        if let Some(w) = w1 {
            w.wake();
        }
        if let Some(w) = w2 {
            w.wake();
        }
    }

    /// Enqueues an incoming datagram event.
    pub fn push_datagram(&self, event: DatagramEvent) {
        let mut guard = self.state.lock().expect("mock transport lock");
        guard.incoming_datagrams.push_back(event);
        if let Some(waker) = guard.datagram_waiter.take() {
            drop(guard);
            waker.wake();
        }
    }

    /// Configures whether outbound `send_datagram` should fail with a simulated error.
    pub fn set_fail_send_datagram(&self, err: Option<SendDatagramErrorIncoming>) {
        self.state
            .lock()
            .expect("mock transport lock")
            .fail_send_datagram = err;
    }

    /// Drains all outbound datagrams sent over this connection.
    pub fn take_sent_datagrams(&self) -> Vec<Bytes> {
        self.state
            .lock()
            .expect("mock transport lock")
            .sent_datagrams
            .drain(..)
            .collect()
    }

    /// Returns `(stream_id, error_code)` pairs recorded by `STOP_SENDING` on uni streams.
    pub fn uni_stop_sending(&self) -> Vec<(u64, u64)> {
        self.state
            .lock()
            .expect("mock transport lock")
            .uni_stop_sending
            .clone()
    }

    /// Returns `(stream_id, error_code)` pairs recorded by `STOP_SENDING` on bidi streams.
    pub fn bidi_stop_sending(&self) -> Vec<(u64, u64)> {
        self.state
            .lock()
            .expect("mock transport lock")
            .bidi_stop_sending
            .clone()
    }

    /// Returns captured outbound bytes and status for `stream_id`, if any were sent/reset.
    pub fn sent_stream(&self, stream_id: u64) -> Option<SentStreamRecord> {
        self.state
            .lock()
            .expect("mock transport lock")
            .sent_streams
            .get(&stream_id)
            .cloned()
    }

    /// Returns connection-level close `(code, reason)` if `OpenStreams::close` was called.
    pub fn conn_closed(&self) -> Option<(u64, Vec<u8>)> {
        self.state
            .lock()
            .expect("mock transport lock")
            .conn_closed
            .clone()
    }

    /// Returns a non-owning observer for verifying that [`TransportState`] is freed on drop.
    pub fn state_observer(&self) -> TransportStateObserver {
        TransportStateObserver(Arc::downgrade(&self.state))
    }
}

/// Non-owning observer for testing [`MockConnection`] / [`MockHandle`] state reclamation.
pub struct TransportStateObserver(Weak<Mutex<TransportState>>);

impl TransportStateObserver {
    /// Returns `true` while at least one strong owner of the transport state remains alive.
    pub fn is_alive(&self) -> bool {
        self.0.strong_count() > 0
    }
}

/// Synchronous in-memory QUIC + HTTP/3 Datagram mock connection.
#[derive(Clone)]
pub struct MockConnection {
    state: Arc<Mutex<TransportState>>,
}

impl quic::Connection<Bytes> for MockConnection {
    type RecvStream = MockStream;
    type OpenStreams = MockOpener;

    fn poll_accept_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::RecvStream, ConnectionErrorIncoming>> {
        let mut guard = self.state.lock().expect("mock transport lock");
        if let Some(stream) = guard.incoming_uni.pop_front() {
            return Poll::Ready(Ok(stream));
        }
        if let Some(error_code) = guard.uni_close_code {
            return Poll::Ready(Err(ConnectionErrorIncoming::ApplicationClose {
                error_code,
            }));
        }
        guard.uni_waiter = Some(cx.waker().clone());
        Poll::Pending
    }

    fn poll_accept_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, ConnectionErrorIncoming>> {
        let mut guard = self.state.lock().expect("mock transport lock");
        if let Some(stream) = guard.incoming_bidi.pop_front() {
            return Poll::Ready(Ok(stream));
        }
        if let Some(error_code) = guard.bidi_close_code {
            return Poll::Ready(Err(ConnectionErrorIncoming::ApplicationClose {
                error_code,
            }));
        }
        guard.bidi_waiter = Some(cx.waker().clone());
        Poll::Pending
    }

    fn opener(&self) -> Self::OpenStreams {
        MockOpener {
            state: self.state.clone(),
        }
    }
}

impl OpenStreams<Bytes> for MockConnection {
    type BidiStream = MockStream;
    type SendStream = MockStream;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        MockOpener {
            state: self.state.clone(),
        }
        .poll_open_bidi(cx)
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        MockOpener {
            state: self.state.clone(),
        }
        .poll_open_send(cx)
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.state.lock().expect("mock transport lock").conn_closed =
            Some((code.value(), reason.to_vec()));
    }
}

/// Stream opener sharing state with [`MockConnection`].
#[derive(Clone)]
pub struct MockOpener {
    state: Arc<Mutex<TransportState>>,
}

impl OpenStreams<Bytes> for MockOpener {
    type BidiStream = MockStream;
    type SendStream = MockStream;

    fn poll_open_bidi(
        &mut self,
        _: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        let mut guard = self.state.lock().expect("mock transport lock");
        let id = 1 + guard.next_server_bidi_id * 4;
        guard.next_server_bidi_id += 1;
        drop(guard);
        Poll::Ready(Ok(MockStream::new_bidi(
            id,
            VecDeque::from([StreamEvent::Fin]),
            Arc::downgrade(&self.state),
        )))
    }

    fn poll_open_send(
        &mut self,
        _: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        let mut guard = self.state.lock().expect("mock transport lock");
        let id = 3 + guard.next_server_uni_id * 4;
        guard.next_server_uni_id += 1;
        drop(guard);
        Poll::Ready(Ok(MockStream::new_uni(
            id,
            VecDeque::new(),
            Arc::downgrade(&self.state),
        )))
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.state.lock().expect("mock transport lock").conn_closed =
            Some((code.value(), reason.to_vec()));
    }
}

/// Handler implementing [`SendDatagram<Bytes>`] for [`MockConnection`].
#[derive(Clone)]
pub struct MockDatagramSender {
    state: Arc<Mutex<TransportState>>,
}

impl SendDatagram<Bytes> for MockDatagramSender {
    fn send_datagram<T: Into<EncodedDatagram<Bytes>>>(
        &mut self,
        data: T,
    ) -> Result<(), SendDatagramErrorIncoming> {
        let mut guard = self.state.lock().expect("mock transport lock");
        if let Some(err) = guard.fail_send_datagram.take() {
            return Err(err);
        }
        let mut encoded = data.into();
        let bytes = encoded.copy_to_bytes(encoded.remaining());
        guard.sent_datagrams.push_back(bytes);
        Ok(())
    }
}

/// Handler implementing [`RecvDatagram`] for [`MockConnection`].
#[derive(Clone)]
pub struct MockDatagramReceiver {
    state: Arc<Mutex<TransportState>>,
}

impl RecvDatagram for MockDatagramReceiver {
    type Buffer = Bytes;

    fn poll_incoming_datagram(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::Buffer, ConnectionErrorIncoming>> {
        let mut guard = self.state.lock().expect("mock transport lock");
        match guard.incoming_datagrams.pop_front() {
            Some(DatagramEvent::Packet(bytes)) => Poll::Ready(Ok(bytes)),
            Some(DatagramEvent::PendingOnce) => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Some(DatagramEvent::ConnClose(error_code)) => {
                Poll::Ready(Err(ConnectionErrorIncoming::ApplicationClose {
                    error_code,
                }))
            }
            None => {
                guard.datagram_waiter = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

impl DatagramConnectionExt<Bytes> for MockConnection {
    type SendDatagramHandler = MockDatagramSender;
    type RecvDatagramHandler = MockDatagramReceiver;

    fn send_datagram_handler(&self) -> Self::SendDatagramHandler {
        MockDatagramSender {
            state: self.state.clone(),
        }
    }

    fn recv_datagram_handler(&self) -> Self::RecvDatagramHandler {
        MockDatagramReceiver {
            state: self.state.clone(),
        }
    }
}

/// In-memory QUIC stream supporting scripted incoming chunks and outbound capture.
pub struct MockStream {
    id: u64,
    is_uni: bool,
    is_0rtt: bool,
    events: Arc<Mutex<VecDeque<StreamEvent>>>,
    waiter: Arc<Mutex<Option<Waker>>>,
    state: Weak<Mutex<TransportState>>,
}

impl MockStream {
    fn new_uni(id: u64, events: VecDeque<StreamEvent>, state: Weak<Mutex<TransportState>>) -> Self {
        Self {
            id,
            is_uni: true,
            is_0rtt: false,
            events: Arc::new(Mutex::new(events)),
            waiter: Arc::default(),
            state,
        }
    }

    fn new_bidi(
        id: u64,
        events: VecDeque<StreamEvent>,
        state: Weak<Mutex<TransportState>>,
    ) -> Self {
        Self {
            id,
            is_uni: false,
            is_0rtt: false,
            events: Arc::new(Mutex::new(events)),
            waiter: Arc::default(),
            state,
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

    fn split(self) -> (Self::SendStream, Self::RecvStream) {
        let send = MockStream {
            id: self.id,
            is_uni: self.is_uni,
            is_0rtt: self.is_0rtt,
            events: Arc::default(),
            waiter: Arc::default(),
            state: self.state.clone(),
        };
        (send, self)
    }
}

impl quic::RecvStream for MockStream {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
        let mut events = self.events.lock().expect("mock stream events lock");
        loop {
            match events.pop_front() {
                Some(StreamEvent::Data(bytes)) => {
                    if bytes.is_empty() {
                        continue;
                    }
                    return Poll::Ready(Ok(Some(bytes)));
                }
                Some(StreamEvent::PendingOnce) => {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                Some(StreamEvent::Fin) | None => return Poll::Ready(Ok(None)),
                Some(StreamEvent::Stalled) => {
                    events.push_front(StreamEvent::Stalled);
                    *self.waiter.lock().expect("mock stream waiter lock") =
                        Some(cx.waker().clone());
                    return Poll::Pending;
                }
                Some(StreamEvent::Reset(error_code)) => {
                    return Poll::Ready(Err(StreamErrorIncoming::StreamTerminated { error_code }));
                }
                Some(StreamEvent::ConnError(error_code)) => {
                    return Poll::Ready(Err(StreamErrorIncoming::ConnectionErrorIncoming {
                        connection_error: ConnectionErrorIncoming::ApplicationClose { error_code },
                    }));
                }
            }
        }
    }

    fn stop_sending(&mut self, error_code: u64) {
        if let Some(state) = self.state.upgrade() {
            let mut guard = state.lock().expect("mock transport lock");
            if self.is_uni {
                guard.uni_stop_sending.push((self.id, error_code));
            } else {
                guard.bidi_stop_sending.push((self.id, error_code));
            }
        }
    }

    fn recv_id(&self) -> StreamId {
        StreamId::try_from(self.id).expect("valid mock QUIC stream ID")
    }
}

impl quic::SendStream<Bytes> for MockStream {
    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        Poll::Ready(Ok(()))
    }

    fn send_data<T: Into<WriteBuf<Bytes>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
        let mut buf = data.into();
        let bytes = buf.copy_to_bytes(buf.remaining());
        if let Some(state) = self.state.upgrade() {
            let mut guard = state.lock().expect("mock transport lock");
            guard
                .sent_streams
                .entry(self.id)
                .or_default()
                .bytes
                .extend_from_slice(&bytes);
        }
        Ok(())
    }

    fn poll_finish(&mut self, _: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        if let Some(state) = self.state.upgrade() {
            let mut guard = state.lock().expect("mock transport lock");
            guard.sent_streams.entry(self.id).or_default().finished = true;
        }
        Poll::Ready(Ok(()))
    }

    fn reset(&mut self, reset_code: u64) {
        if let Some(state) = self.state.upgrade() {
            let mut guard = state.lock().expect("mock transport lock");
            guard.sent_streams.entry(self.id).or_default().reset_code = Some(reset_code);
        }
    }

    fn send_id(&self) -> StreamId {
        StreamId::try_from(self.id).expect("valid mock QUIC stream ID")
    }
}

impl SendStreamUnframed<Bytes> for MockStream {
    fn poll_send<D: Buf>(
        &mut self,
        _: &mut Context<'_>,
        data: &mut D,
    ) -> Poll<Result<usize, StreamErrorIncoming>> {
        let n = data.remaining();
        let bytes = data.copy_to_bytes(n);
        if let Some(state) = self.state.upgrade() {
            let mut guard = state.lock().expect("mock transport lock");
            guard
                .sent_streams
                .entry(self.id)
                .or_default()
                .bytes
                .extend_from_slice(&bytes);
        }
        Poll::Ready(Ok(n))
    }
}

/// Encodes a client HTTP/3 control stream (`stream_type = 0x00` with requested varint width
/// `1`, `2`, `4`, or `8`) carrying `SETTINGS` (`ENABLE_WEBTRANSPORT`, `H3_DATAGRAM`).
pub fn encode_settings_control_stream(type_width: u8, webtransport: bool, datagram: bool) -> Bytes {
    let mut settings = Settings::default();
    settings
        .insert(SettingId::ENABLE_WEBTRANSPORT, u64::from(webtransport))
        .expect("valid ENABLE_WEBTRANSPORT setting");
    settings
        .insert(SettingId::H3_DATAGRAM, u64::from(datagram))
        .expect("valid H3_DATAGRAM setting");
    let mut frame: WriteBuf<&'static [u8]> = Frame::Settings(settings).into();

    let mut out = BytesMut::new();
    encode_varint_with_width(0x00, type_width, &mut out);
    out.extend_from_slice(&frame.copy_to_bytes(frame.remaining()));
    out.freeze()
}

/// Returns cached QPACK-encoded HTTP/3 `Frame::Headers` bytes for a valid WebTransport
/// extended `CONNECT` request (`https://example.org/session`).
pub fn webtransport_connect_headers_frame() -> Bytes {
    static HEADERS_FRAME: OnceLock<Bytes> = OnceLock::new();
    HEADERS_FRAME
        .get_or_init(|| {
            let mut ext = Extensions::new();
            ext.insert(Protocol::WEB_TRANSPORT);
            let header = Header::request(
                Method::CONNECT,
                "https://example.org/session"
                    .parse()
                    .expect("valid static HTTPS URI"),
                HeaderMap::new(),
                ext,
            )
            .expect("valid WebTransport CONNECT header");
            let mut encoded = Vec::new();
            h3::qpack::encode_stateless(&mut encoded, header)
                .expect("stateless QPACK encoding must succeed");
            let mut frame: WriteBuf<&'static [u8]> = Frame::Headers(encoded.into()).into();
            frame.copy_to_bytes(frame.remaining())
        })
        .clone()
}

/// Returns cached QPACK-encoded HTTP/3 `Frame::Headers` bytes for an ordinary `GET` request.
pub fn ordinary_get_headers_frame() -> Bytes {
    static GET_FRAME: OnceLock<Bytes> = OnceLock::new();
    GET_FRAME
        .get_or_init(|| {
            let header = Header::request(
                Method::GET,
                "https://example.org/health"
                    .parse()
                    .expect("valid static HTTPS URI"),
                HeaderMap::new(),
                Extensions::new(),
            )
            .expect("valid HTTP/3 GET header");
            let mut encoded = Vec::new();
            h3::qpack::encode_stateless(&mut encoded, header)
                .expect("stateless QPACK encoding must succeed");
            let mut frame: WriteBuf<&'static [u8]> = Frame::Headers(encoded.into()).into();
            frame.copy_to_bytes(frame.remaining())
        })
        .clone()
}

/// Encodes `payload` inside an HTTP/3 `Frame::Data` wire frame.
pub fn encode_h3_data_frame(payload: Bytes) -> Bytes {
    let mut frame: WriteBuf<Bytes> = Frame::Data(payload).into();
    frame.copy_to_bytes(frame.remaining())
}

/// Establishes an accepted [`WebTransportSession`] on client-initiated bidirectional stream
/// `connect_id` (`connect_id % 4 == 0`), appending `post_header_events` onto the CONNECT stream.
pub fn establish_webtransport_session(
    connect_id: u64,
    max_buffered_uni: usize,
    concatenate_first_chunk_with_headers: bool,
    mut post_header_events: VecDeque<StreamEvent>,
) -> Option<(WebTransportSession<MockConnection, Bytes>, MockHandle)> {
    debug_assert_eq!(connect_id % 4, 0);
    let (transport, handle) = MockHandle::pair();

    let ctrl_bytes = encode_settings_control_stream(1, true, true);
    handle.push_uni(
        2,
        VecDeque::from([StreamEvent::Data(ctrl_bytes), StreamEvent::Stalled]),
    );

    let headers = webtransport_connect_headers_frame();
    let mut bidi_events = VecDeque::with_capacity(post_header_events.len() + 1);
    if concatenate_first_chunk_with_headers
        && let Some(StreamEvent::Data(first_body)) = post_header_events.front()
    {
        let mut combined = BytesMut::with_capacity(headers.len() + first_body.len());
        combined.extend_from_slice(&headers);
        combined.extend_from_slice(first_body);
        let _ = post_header_events.pop_front();
        bidi_events.push_back(StreamEvent::Data(combined.freeze()));
    } else {
        bidi_events.push_back(StreamEvent::Data(headers));
    }
    bidi_events.extend(post_header_events);
    handle.push_bidi(connect_id, bidi_events);

    let session = drive_until_stalled(
        async {
            let mut builder = server_builder(max_buffered_uni);
            builder.send_grease(false);
            let mut conn = builder.build(transport).await.ok()?;
            let resolver = conn.accept().await.ok()??;
            let (req, stream) = resolver.resolve_request().await.ok()?;
            let upgrade = ConnectRequest::from_request(&req).ok()?;
            WebTransportSession::accept(upgrade, stream, conn)
                .await
                .ok()
        },
        256,
    )??;

    Some((session, handle))
}

/// Deterministic xorshift64 pseudo-random generator for reproducible seed-corpus mutations.
pub struct XorShift64(u64);

impl XorShift64 {
    pub const fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9e37_79b9_7f4a_7c15
        } else {
            seed
        })
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    pub fn next_bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            out.push((self.next_u64() & 0xff) as u8);
        }
        out
    }
}
