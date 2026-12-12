use std::task::Waker;

use bytes::Bytes;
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

// All transport operations in this harness complete synchronously. The h3
// server and its frame reader and request resolver are the production ones.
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
    let transport = MockConnection {
        input: [
            MockStream { id: 72, data: None },
            MockStream {
                id: 76,
                data: Some(header.copy_to_bytes(header.remaining())),
            },
        ]
        .into_iter(),
        next_uni_id: 3,
        close_code: Code::H3_NO_ERROR,
    };
    let conn = ready(
        h3::server::builder()
            .enable_webtransport(true)
            .send_grease(false)
            .build(transport),
    )
    .unwrap();
    let incoming = IncomingStreams {
        conn: Mutex::new(conn),
    };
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
        StreamId::try_from(76).unwrap()
    );
    assert!(ready(incoming.accept_bi()).unwrap().is_none());
}

#[test]
fn abnormal_connection_close_is_an_error() {
    let transport = MockConnection {
        input: [].into_iter(),
        next_uni_id: 3,
        close_code: Code::H3_INTERNAL_ERROR,
    };
    let conn = ready(h3::server::builder().send_grease(false).build(transport)).unwrap();
    let incoming = IncomingStreams {
        conn: Mutex::new(conn),
    };
    assert!(matches!(
        ready(incoming.accept_bi()),
        Err(StreamError::ConnectionError(_))
    ));
}

struct MockConnection<const N: usize> {
    input: std::array::IntoIter<MockStream, N>,
    next_uni_id: u64,
    close_code: Code,
}

impl<const N: usize> quic::Connection<Bytes> for MockConnection<N> {
    type RecvStream = MockStream;
    type OpenStreams = Self;

    fn poll_accept_recv(
        &mut self,
        _: &mut Context<'_>,
    ) -> Poll<Result<MockStream, ConnectionErrorIncoming>> {
        Poll::Pending
    }

    fn poll_accept_bidi(
        &mut self,
        _: &mut Context<'_>,
    ) -> Poll<Result<MockStream, ConnectionErrorIncoming>> {
        Poll::Ready(
            self.input
                .next()
                .ok_or(ConnectionErrorIncoming::ApplicationClose {
                    error_code: self.close_code.value(),
                }),
        )
    }

    fn opener(&self) -> Self {
        unreachable!()
    }
}

impl<const N: usize> OpenStreams<Bytes> for MockConnection<N> {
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
        let id = self.next_uni_id;
        self.next_uni_id += 4;
        Poll::Ready(Ok(MockStream { id, data: None }))
    }

    fn close(&mut self, _: Code, _: &[u8]) {}
}

struct MockStream {
    id: u64,
    data: Option<Bytes>,
}

impl quic::RecvStream for MockStream {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        _: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        Poll::Ready(Ok(self.data.take()))
    }

    fn stop_sending(&mut self, _: u64) {}

    fn recv_id(&self) -> StreamId {
        StreamId::try_from(self.id).unwrap()
    }
}

impl quic::SendStream<Bytes> for MockStream {
    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        Poll::Ready(Ok(()))
    }

    fn send_data<T: Into<WriteBuf<Bytes>>>(&mut self, _: T) -> Result<(), StreamErrorIncoming> {
        Ok(())
    }

    fn poll_finish(&mut self, _: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        Poll::Ready(Ok(()))
    }

    fn reset(&mut self, code: u64) {
        assert_eq!(code, Code::H3_REQUEST_INCOMPLETE.value());
    }

    fn send_id(&self) -> StreamId {
        StreamId::try_from(self.id).unwrap()
    }
}
