//! Exercise the public session API over loopback QUIC, including h3's default GREASE.
#![cfg(feature = "quinn")]

use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use http::{Method, StatusCode};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::rustls;
use salvo_http3::error::{Code, StreamError};
use salvo_http3::ext::Protocol;
use salvo_http3::proto::frame::{Frame, SettingId, Settings};
use salvo_http3::proto::headers::Header;
use salvo_http3::proto::varint::VarInt;
use salvo_http3::quic::{RecvStream, WriteBuf};
use salvo_http3::webtransport::SessionId;
use salvo_http3::webtransport::server::{
    AcceptedBi, CLOSE_WEBTRANSPORT_SESSION_TYPE, ConnectRequest, DRAIN_WEBTRANSPORT_SESSION_TYPE,
    ReadDatagramError, SessionClose, WebTransportSession, server_builder,
};
use salvo_http3::{qpack, quinn as h3_quinn};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

type Session = WebTransportSession<h3_quinn::Connection, Bytes>;

fn endpoints() -> (quinn::Endpoint, quinn::Endpoint) {
    let key = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = key.cert.der().clone();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut server_tls = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert],
            key.signing_key.serialize_der().try_into().unwrap(),
        )
        .unwrap();
    let mut client_tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    server_tls.alpn_protocols = vec![b"h3".to_vec()];
    client_tls.alpn_protocols = server_tls.alpn_protocols.clone();

    let bind = "127.0.0.1:0".parse().unwrap();
    let server_config = QuicServerConfig::try_from(server_tls).unwrap();
    let client_config = QuicClientConfig::try_from(client_tls).unwrap();
    let server = quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(server_config)),
        bind,
    )
    .unwrap();
    let mut client = quinn::Endpoint::client(bind).unwrap();
    client.set_default_client_config(quinn::ClientConfig::new(Arc::new(client_config)));
    (server, client)
}

async fn varint(stream: &mut quinn::RecvStream) -> u64 {
    let mut buf = [0; 8];
    buf[0] = stream.read_u8().await.unwrap();
    let size = VarInt::encoded_size(buf[0]);
    stream.read_exact(&mut buf[1..size]).await.unwrap();
    VarInt::decode(&mut &buf[..size]).unwrap().into_inner()
}

async fn open_session(
    consume_first_bi: bool,
) -> (
    quinn::Endpoint,
    quinn::Endpoint,
    Session,
    quinn::Connection,
    quinn::SendStream,
    quinn::RecvStream,
    quinn::SendStream,
) {
    let (server, client) = endpoints();
    let connecting = client
        .connect(server.local_addr().unwrap(), "localhost")
        .unwrap();
    let (connected, accepted) =
        tokio::join!(connecting, async { server.accept().await.unwrap().await });
    let peer = connected.unwrap();
    let mut conn = server_builder(8)
        .build(h3_quinn::Connection::new(accepted.unwrap()))
        .await
        .unwrap();

    // h3's client builder cannot advertise WebTransport. Use its frame and
    // QPACK codecs directly, keeping the control and CONNECT streams open.
    let mut settings = Settings::default();
    for id in [
        SettingId::ENABLE_CONNECT_PROTOCOL,
        SettingId::H3_DATAGRAM,
        SettingId::ENABLE_WEBTRANSPORT,
        SettingId::WEBTRANSPORT_MAX_SESSIONS,
    ] {
        settings.insert(id, 1).unwrap();
    }
    let mut wire = vec![0]; // HTTP/3 control stream
    wire.put(WriteBuf::<Bytes>::from(Frame::Settings(settings)));
    let mut control = peer.open_uni().await.unwrap();
    control.write_all(&wire).await.unwrap();

    if consume_first_bi {
        // Consume stream zero so that the CONNECT stream ID (4) and its
        // datagram quarter stream ID (1) cannot be confused.
        let (mut empty, _response) = peer.open_bi().await.unwrap();
        empty.finish().unwrap();
        let first = conn.accept().await.unwrap().unwrap();
        assert!(matches!(
            first.resolve_request().await,
            Err(StreamError::StreamError {
                code: Code::H3_REQUEST_INCOMPLETE,
                ..
            })
        ));
    }

    let mut extensions = http::Extensions::new();
    extensions.insert(Protocol::WEB_TRANSPORT);
    let headers = Header::request(
        Method::CONNECT,
        "https://localhost/session".parse().unwrap(),
        http::HeaderMap::new(),
        extensions,
    )
    .unwrap();
    let mut block = Vec::new();
    qpack::encode_stateless(&mut block, headers).unwrap();
    wire.clear();
    wire.put(WriteBuf::<Bytes>::from(Frame::Headers(block.into())));
    let (mut request, mut response) = peer.open_bi().await.unwrap();
    request.write_all(&wire).await.unwrap();
    let resolver = conn.accept().await.unwrap().unwrap();
    let (head, stream) = resolver.resolve_request().await.unwrap();
    let upgrade = ConnectRequest::from_request(&head).unwrap();
    let session = WebTransportSession::accept(upgrade, stream, conn)
        .await
        .unwrap();
    let expected_id = if consume_first_bi { 4 } else { 0 };
    assert_eq!(
        session.session_id(),
        SessionId::try_from(expected_id).unwrap()
    );
    assert_eq!(varint(&mut response).await, 1); // HEADERS
    let size = varint(&mut response).await;
    assert!(size <= 4096);
    let mut block = vec![0; size as usize];
    response.read_exact(&mut block).await.unwrap();
    let decoded = qpack::decode_stateless(&mut block.as_slice(), 4096).unwrap();
    let head = Header::try_from(decoded.fields).unwrap();
    assert_eq!(head.into_response_parts().unwrap().0, StatusCode::OK);

    (server, client, session, peer, request, response, control)
}

async fn with_session(check: impl AsyncFnOnce(&Session, &quinn::Connection)) {
    timeout(Duration::from_secs(10), async {
        let (_server, _client, session, peer, mut request, _response, _control) =
            open_session(true).await;

        check(&session, &peer).await;
        request.finish().unwrap();
        assert_eq!(session.closed().await, SessionClose::EndOfStream);
    })
    .await
    .expect("WebTransport session stalled");
}

#[tokio::test]
async fn datagrams_preserve_request_ownership_in_both_directions() {
    with_session(async |session, peer| {
        let mut reader = session.datagram_reader();
        peer.send_datagram(Bytes::from_static(b"\0other")).unwrap();
        let Err(ReadDatagramError::Other(other)) = reader.read_datagram().await else {
            panic!("foreign datagram was not returned for dispatch");
        };
        assert_eq!(other.stream_id().into_inner(), 0);
        assert_eq!(other.into_payload(), &b"other"[..]);

        peer.send_datagram(Bytes::from_static(b"\x01ping")).unwrap();
        let packet = reader.read_datagram().await.unwrap();
        assert_eq!(packet.stream_id().into_inner(), 4);
        assert_eq!(packet.into_payload(), &b"ping"[..]);
        session
            .datagram_sender()
            .send_datagram(Bytes::from_static(b"pong"))
            .unwrap();
        assert_eq!(peer.read_datagram().await.unwrap(), &b"\x01pong"[..]);
    })
    .await;
}

#[tokio::test]
async fn empty_bidirectional_stream_does_not_end_dispatch() {
    with_session(async |session, peer| {
        let (mut empty, _recv) = peer.open_bi().await.unwrap();
        empty.finish().unwrap();
        assert!(matches!(
            session.incoming().accept_bi().await,
            Err(StreamError::StreamError {
                code: Code::H3_REQUEST_INCOMPLETE,
                ..
            })
        ));
        let (mut send, mut recv) = peer.open_bi().await.unwrap();
        send.write_all(b"\x40\x41\x04ping").await.unwrap();
        send.finish().unwrap();
        let Some(AcceptedBi::BidiStream(id, mut stream)) =
            session.incoming().accept_bi().await.unwrap()
        else {
            panic!("missing WebTransport stream after an empty stream");
        };
        assert_eq!(id, session.session_id());
        let mut data = Vec::new();
        stream.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"ping");
        stream.write_all(b"pong").await.unwrap();
        stream.shutdown().await.unwrap();
        assert_eq!(recv.read_to_end(16).await.unwrap(), b"pong");
    })
    .await;
}

#[tokio::test]
async fn empty_unidirectional_streams_with_default_grease() {
    with_session(async |session, peer| {
        let mut send = peer.open_uni().await.unwrap();
        send.write_all(b"\x40\x54\x40\x04").await.unwrap();
        send.finish().unwrap();
        let (id, mut incoming) = session.incoming().accept_uni().await.unwrap().unwrap();
        assert_eq!(id, session.session_id());
        assert_eq!(incoming.read(&mut [0]).await.unwrap(), 0);

        let mut outgoing = session.open_uni().await.unwrap();
        outgoing.shutdown().await.unwrap();
        let mut protocol_streams = Vec::new();
        let mut saw_grease = false;
        loop {
            let mut stream = peer.accept_uni().await.unwrap();
            match varint(&mut stream).await {
                0 | 2 | 3 => protocol_streams.push(stream), // control and QPACK
                0x54 => {
                    assert_eq!(stream.read_to_end(8).await.unwrap(), [4]);
                    break;
                }
                ty => {
                    assert!(ty >= 0x21 && (ty - 0x21) % 0x1f == 0);
                    saw_grease = true;
                }
            }
        }
        assert!(saw_grease);
    })
    .await;
}

#[tokio::test]
async fn short_id_empty_uni_streams_are_delivered_for_zero_and_nonzero_sessions() {
    // Session ID 0 (first client bidi stream, 1-byte varint 0x00) + empty payload.
    timeout(Duration::from_secs(10), async {
        let (_server, _client, session, peer, mut request, _response, _control) =
            open_session(false).await;
        assert_eq!(session.session_id(), SessionId::try_from(0).unwrap());

        let mut empty = peer.open_uni().await.unwrap();
        empty.write_all(b"\x40\x54\x00").await.unwrap();
        empty.finish().unwrap();
        let mut next = peer.open_uni().await.unwrap();
        next.write_all(b"\x40\x54\x00x").await.unwrap();
        next.finish().unwrap();

        let incoming = session.incoming();
        let (first_id, mut first_stream) = incoming.accept_uni().await.unwrap().unwrap();
        assert_eq!(first_id, session.session_id());
        let (second_id, mut second_stream) = incoming.accept_uni().await.unwrap().unwrap();
        assert_eq!(second_id, session.session_id());

        // QUIC unidirectional streams may arrive in either order; both MUST be delivered.
        let mut outcomes = [
            (first_stream.recv_id().into_inner(), {
                let mut buf = Vec::new();
                first_stream.read_to_end(&mut buf).await.unwrap();
                buf
            }),
            (second_stream.recv_id().into_inner(), {
                let mut buf = Vec::new();
                second_stream.read_to_end(&mut buf).await.unwrap();
                buf
            }),
        ];
        outcomes.sort_by_key(|(id, _)| *id);
        assert_eq!(outcomes[0], (u64::from(empty.id()), Vec::new()));
        assert_eq!(outcomes[1], (u64::from(next.id()), b"x".to_vec()));

        request.finish().unwrap();
        assert_eq!(session.closed().await, SessionClose::EndOfStream);
    })
    .await
    .expect("session 0 empty uni stream test stalled");

    // Session ID 4 (1-byte varint 0x04) + empty payload.
    with_session(async |session, peer| {
        let mut empty = peer.open_uni().await.unwrap();
        empty.write_all(b"\x40\x54\x04").await.unwrap();
        empty.finish().unwrap();
        let mut next = peer.open_uni().await.unwrap();
        next.write_all(b"\x40\x54\x04x").await.unwrap();
        next.finish().unwrap();

        let incoming = session.incoming();
        let (first_id, mut first_stream) = incoming.accept_uni().await.unwrap().unwrap();
        assert_eq!(first_id, session.session_id());
        let (second_id, mut second_stream) = incoming.accept_uni().await.unwrap().unwrap();
        assert_eq!(second_id, session.session_id());

        let mut outcomes = [
            (first_stream.recv_id().into_inner(), {
                let mut buf = Vec::new();
                first_stream.read_to_end(&mut buf).await.unwrap();
                buf
            }),
            (second_stream.recv_id().into_inner(), {
                let mut buf = Vec::new();
                second_stream.read_to_end(&mut buf).await.unwrap();
                buf
            }),
        ];
        outcomes.sort_by_key(|(id, _)| *id);
        assert_eq!(outcomes[0], (u64::from(empty.id()), Vec::new()));
        assert_eq!(outcomes[1], (u64::from(next.id()), b"x".to_vec()));
    })
    .await;
}

#[tokio::test]
async fn capsules_drain_and_close_in_both_directions_over_quinn() {
    // 1. Client -> Server: fragmented HTTP/3 DATA frames carrying unknown, DRAIN, and CLOSE
    //    capsules.
    timeout(Duration::from_secs(10), async {
        let (_server, _client, session, _peer, mut request, _response, _control) =
            open_session(false).await;

        let mut capsules = BytesMut::new();
        // Unknown capsule (0x3333, 4 bytes) to be skipped.
        VarInt::from_u32(0x3333).encode(&mut capsules);
        VarInt::from_u32(4).encode(&mut capsules);
        capsules.put_slice(b"skip");
        // DRAIN_WEBTRANSPORT_SESSION (0x78ae, length 0).
        VarInt::try_from(DRAIN_WEBTRANSPORT_SESSION_TYPE)
            .unwrap()
            .encode(&mut capsules);
        VarInt::from_u32(0).encode(&mut capsules);
        // CLOSE_WEBTRANSPORT_SESSION (0x2843, code 1001, reason "client closing").
        let reason = b"client closing";
        VarInt::try_from(CLOSE_WEBTRANSPORT_SESSION_TYPE)
            .unwrap()
            .encode(&mut capsules);
        VarInt::try_from(4 + reason.len())
            .unwrap()
            .encode(&mut capsules);
        capsules.put_u32(1001);
        capsules.put_slice(reason);

        let capsules = capsules.freeze();
        // Split the capsule stream across two separate HTTP/3 DATA frames.
        let split_at = 7;
        let mut frame1 = Vec::new();
        frame1.put(WriteBuf::<Bytes>::from(Frame::Data(
            capsules.slice(..split_at),
        )));
        request.write_all(&frame1).await.unwrap();

        let mut frame2 = Vec::new();
        frame2.put(WriteBuf::<Bytes>::from(Frame::Data(
            capsules.slice(split_at..),
        )));
        request.write_all(&frame2).await.unwrap();
        request.finish().unwrap();

        assert!(session.draining().await);
        assert!(session.is_draining());
        assert_eq!(session.closed().await, SessionClose::EndOfStream);
        assert_eq!(
            session.last_close_capsule(),
            Some((1001, "client closing".to_string()))
        );
    })
    .await
    .expect("client->server capsule test stalled");

    // 2. Server -> Client: server sends DRAIN_WEBTRANSPORT_SESSION then CLOSE_WEBTRANSPORT_SESSION.
    timeout(Duration::from_secs(10), async {
        let (_server, _client, session, _peer, _request, mut response, _control) =
            open_session(false).await;

        session.drain_session().await.unwrap();
        session.close_session(2026, "maintenance").await.unwrap();
        assert_eq!(session.closed().await, SessionClose::Local);

        // Read all HTTP/3 DATA frames emitted on the CONNECT response body (ignoring GREASE
        // frames).
        let mut capsule_stream = BytesMut::new();
        loop {
            let mut first = [0u8; 1];
            match response.read(&mut first).await.unwrap() {
                None | Some(0) => break,
                Some(_) => {}
            }
            let size = VarInt::encoded_size(first[0]);
            let mut raw = [0u8; 8];
            raw[0] = first[0];
            response.read_exact(&mut raw[1..size]).await.unwrap();
            let frame_type = VarInt::decode(&mut &raw[..size]).unwrap().into_inner();
            let frame_len = varint(&mut response).await as usize;
            let mut payload = vec![0u8; frame_len];
            response.read_exact(&mut payload).await.unwrap();
            if frame_type == 0 {
                // HTTP/3 DATA frame
                capsule_stream.extend_from_slice(&payload);
            }
        }

        let mut buf = capsule_stream.freeze();
        assert_eq!(
            VarInt::decode(&mut buf).unwrap().into_inner(),
            DRAIN_WEBTRANSPORT_SESSION_TYPE
        );
        assert_eq!(VarInt::decode(&mut buf).unwrap().into_inner(), 0);
        assert_eq!(
            VarInt::decode(&mut buf).unwrap().into_inner(),
            CLOSE_WEBTRANSPORT_SESSION_TYPE
        );
        let close_len = VarInt::decode(&mut buf).unwrap().into_inner() as usize;
        assert_eq!(close_len, 4 + "maintenance".len());
        assert_eq!(buf.get_u32(), 2026);
        assert_eq!(&buf[..], b"maintenance");
    })
    .await
    .expect("server->client capsule test stalled");
}

#[tokio::test]
async fn salvo_server_builder_and_session_split_preserve_connection_types() {
    use std::borrow::Cow;
    use std::future::{Future, poll_fn};
    use std::sync::Mutex;
    use std::task::{Context, Poll};

    use salvo_http3::ConnectionState;

    // Mirror Salvo's `H3RequestStream` and `ResponseStream` trait bounds to lock in
    // compile-time compatibility with `salvo-core`.
    trait SalvoH3RequestStream {
        type Error;

        fn poll_recv_data(
            &mut self,
            cx: &mut Context<'_>,
        ) -> Poll<Result<Option<impl Buf + use<Self>>, Self::Error>>;

        fn poll_recv_trailers(
            &mut self,
            cx: &mut Context<'_>,
        ) -> Poll<Result<Option<http::HeaderMap>, Self::Error>>;

        fn stop_sending(&mut self, error_code: Code);
    }

    impl<S, B> SalvoH3RequestStream for salvo_http3::server::RequestStream<S, B>
    where
        S: salvo_http3::quic::RecvStream,
        B: Buf,
    {
        type Error = StreamError;

        fn poll_recv_data(
            &mut self,
            cx: &mut Context<'_>,
        ) -> Poll<Result<Option<impl Buf + use<S, B>>, Self::Error>> {
            Self::poll_recv_data(self, cx)
        }

        fn poll_recv_trailers(
            &mut self,
            cx: &mut Context<'_>,
        ) -> Poll<Result<Option<http::HeaderMap>, Self::Error>> {
            Self::poll_recv_trailers(self, cx)
        }

        fn stop_sending(&mut self, error_code: Code) {
            Self::stop_sending(self, error_code);
        }
    }

    trait SalvoResponseStream {
        type Error;

        fn send_response(
            &mut self,
            response: http::Response<()>,
        ) -> impl Future<Output = Result<(), Self::Error>> + Send;
        fn send_data(
            &mut self,
            data: Bytes,
        ) -> impl Future<Output = Result<(), Self::Error>> + Send;
        fn send_trailers(
            &mut self,
            trailers: http::HeaderMap,
        ) -> impl Future<Output = Result<(), Self::Error>> + Send;
        fn finish(&mut self) -> impl Future<Output = Result<(), Self::Error>> + Send;
    }

    impl<S> SalvoResponseStream for salvo_http3::server::RequestStream<S, Bytes>
    where
        S: salvo_http3::quic::SendStream<Bytes> + Send,
    {
        type Error = StreamError;

        async fn send_response(&mut self, response: http::Response<()>) -> Result<(), Self::Error> {
            Self::send_response(self, response).await
        }

        async fn send_data(&mut self, data: Bytes) -> Result<(), Self::Error> {
            Self::send_data(self, data).await
        }

        async fn send_trailers(&mut self, trailers: http::HeaderMap) -> Result<(), Self::Error> {
            Self::send_trailers(self, trailers).await
        }

        async fn finish(&mut self) -> Result<(), Self::Error> {
            Self::finish(self).await
        }
    }

    fn assert_salvo_response_stream<S: SalvoResponseStream>(_: &S) {}

    fn assert_extensions_compatible<T: Send + Sync + Unpin + 'static>(val: T) -> T {
        let mut ext = http::Extensions::new();
        ext.insert(Arc::new(val));
        Arc::into_inner(ext.remove::<Arc<T>>().unwrap()).unwrap()
    }

    timeout(Duration::from_secs(10), async {
        let (server, client) = endpoints();
        let connecting = client
            .connect(server.local_addr().unwrap(), "localhost")
            .unwrap();
        let (connected, accepted) =
            tokio::join!(connecting, async { server.accept().await.unwrap().await });
        let peer = connected.unwrap();

        let mut builder: salvo_http3::server::Builder = salvo_http3::server::builder();
        builder
            .enable_webtransport(true)
            .enable_extended_connect(true)
            .enable_datagram(true)
            .max_webtransport_sessions(1)
            .send_grease(false);

        let mut conn: salvo_http3::server::Connection<h3_quinn::Connection, Bytes> = builder
            .build::<h3_quinn::Connection, Bytes>(h3_quinn::Connection::new(accepted.unwrap()))
            .await
            .unwrap();

        let mut settings = Settings::default();
        for id in [
            SettingId::ENABLE_CONNECT_PROTOCOL,
            SettingId::H3_DATAGRAM,
            SettingId::ENABLE_WEBTRANSPORT,
            SettingId::WEBTRANSPORT_MAX_SESSIONS,
        ] {
            settings.insert(id, 1).unwrap();
        }
        let mut wire = vec![0];
        wire.put(WriteBuf::<Bytes>::from(Frame::Settings(settings)));
        let mut control = peer.open_uni().await.unwrap();
        control.write_all(&wire).await.unwrap();

        poll_fn(|cx| match conn.settings() {
            Cow::Borrowed(_) => Poll::Ready(()),
            Cow::Owned(_) => conn.inner.poll_control(cx).map(|res| {
                res.unwrap();
            }),
        })
        .await;

        let mut extensions = http::Extensions::new();
        extensions.insert(Protocol::WEB_TRANSPORT);
        let headers = Header::request(
            Method::CONNECT,
            "https://localhost/session".parse().unwrap(),
            http::HeaderMap::new(),
            extensions,
        )
        .unwrap();
        let mut block = Vec::new();
        qpack::encode_stateless(&mut block, headers).unwrap();
        wire.clear();
        wire.put(WriteBuf::<Bytes>::from(Frame::Headers(block.into())));
        wire.put(WriteBuf::<Bytes>::from(Frame::Data(Bytes::from_static(
            b"after-split-req",
        ))));
        let (mut request, mut response) = peer.open_bi().await.unwrap();
        request.write_all(&wire).await.unwrap();
        request.finish().unwrap();

        let resolver = conn.accept().await.unwrap().unwrap();
        let (head, stream): (
            http::Request<()>,
            salvo_http3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
        ) = resolver.resolve_request().await.unwrap();
        let stream = assert_extensions_compatible(stream);
        let upgrade = ConnectRequest::from_request(&head).unwrap();
        let session: WebTransportSession<h3_quinn::Connection, Bytes> =
            WebTransportSession::accept(upgrade, stream, conn)
                .await
                .unwrap();

        // Consume the 200 OK CONNECT response header frame on the client side.
        assert_eq!(varint(&mut response).await, 1);
        let hdr_len = varint(&mut response).await as usize;
        let mut hdr_buf = vec![0; hdr_len];
        response.read_exact(&mut hdr_buf).await.unwrap();

        let (restored_conn, connect_stream) = session.split();
        let restored_conn: Mutex<salvo_http3::server::Connection<h3_quinn::Connection, Bytes>> =
            restored_conn;
        let connect_stream: salvo_http3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes> =
            assert_extensions_compatible(connect_stream);
        assert_eq!(connect_stream.id(), connect_stream.send_id());
        assert!(!connect_stream.is_0rtt());

        // Exercise splitting and driving the rejoined RequestStream in both directions
        // through Salvo's `H3RequestStream` and `ResponseStream` trait adapters.
        let (mut connect_tx, connect_rx) = connect_stream.split();
        assert!(!connect_rx.is_0rtt());
        assert_salvo_response_stream(&connect_tx);
        let mut connect_rx = assert_extensions_compatible(connect_rx);
        let mut received = BytesMut::new();
        while let Some(mut chunk) =
            poll_fn(|cx| SalvoH3RequestStream::poll_recv_data(&mut connect_rx, cx))
                .await
                .unwrap()
        {
            received.put(chunk.copy_to_bytes(chunk.remaining()));
        }
        assert_eq!(&received[..], b"after-split-req");
        assert!(
            poll_fn(|cx| SalvoH3RequestStream::poll_recv_trailers(&mut connect_rx, cx))
                .await
                .unwrap()
                .is_none()
        );
        SalvoH3RequestStream::stop_sending(&mut connect_rx, Code::H3_NO_ERROR);

        SalvoResponseStream::send_data(&mut connect_tx, Bytes::from_static(b"after-split-resp"))
            .await
            .unwrap();
        let mut trailers = http::HeaderMap::new();
        trailers.insert("x-wt-split", "ok".parse().unwrap());
        SalvoResponseStream::send_trailers(&mut connect_tx, trailers)
            .await
            .unwrap();
        SalvoResponseStream::finish(&mut connect_tx).await.unwrap();

        assert_eq!(varint(&mut response).await, 0); // DATA frame
        let data_len = varint(&mut response).await as usize;
        let mut data_buf = vec![0; data_len];
        response.read_exact(&mut data_buf).await.unwrap();
        assert_eq!(data_buf, b"after-split-resp");
        assert_eq!(varint(&mut response).await, 1); // trailing HEADERS frame
        let trailer_len = varint(&mut response).await as usize;
        let mut trailer_buf = vec![0; trailer_len];
        response.read_exact(&mut trailer_buf).await.unwrap();
        assert!(response.read(&mut [0u8; 1]).await.unwrap().is_none());

        // Also exercise an ordinary HTTP/3 request on the restored connection.
        let mut restored_conn = restored_conn.into_inner().unwrap();
        let get_headers = Header::request(
            Method::GET,
            "https://localhost/health".parse().unwrap(),
            http::HeaderMap::new(),
            http::Extensions::new(),
        )
        .unwrap();
        let mut block = Vec::new();
        qpack::encode_stateless(&mut block, get_headers).unwrap();
        wire.clear();
        wire.put(WriteBuf::<Bytes>::from(Frame::Headers(block.into())));
        let (mut get_req, mut get_resp) = peer.open_bi().await.unwrap();
        get_req.write_all(&wire).await.unwrap();
        get_req.finish().unwrap();

        let get_resolver = restored_conn.accept().await.unwrap().unwrap();
        let (_get_head, get_stream) = get_resolver.resolve_request().await.unwrap();
        let (mut get_tx, mut get_rx) = get_stream.split();
        assert!(
            poll_fn(|cx| SalvoH3RequestStream::poll_recv_data(&mut get_rx, cx))
                .await
                .unwrap()
                .is_none()
        );
        SalvoResponseStream::send_response(
            &mut get_tx,
            http::Response::builder()
                .status(StatusCode::NO_CONTENT)
                .body(())
                .unwrap(),
        )
        .await
        .unwrap();
        SalvoResponseStream::finish(&mut get_tx).await.unwrap();
        assert_eq!(varint(&mut get_resp).await, 1); // HEADERS frame
        let get_hdr_len = varint(&mut get_resp).await as usize;
        let mut get_hdr_buf = vec![0; get_hdr_len];
        get_resp.read_exact(&mut get_hdr_buf).await.unwrap();
        let decoded_get = qpack::decode_stateless(&mut get_hdr_buf.as_slice(), 4096).unwrap();
        assert_eq!(
            Header::try_from(decoded_get.fields)
                .unwrap()
                .into_response_parts()
                .unwrap()
                .0,
            StatusCode::NO_CONTENT
        );

        restored_conn.shutdown(0).await.unwrap();
    })
    .await
    .expect("salvo API contract check stalled");
}

#[tokio::test]
async fn stalled_zero_byte_uni_streams_expire_without_blocking_settings_over_quinn() {
    timeout(Duration::from_secs(10), async {
        let (server, client) = endpoints();
        let connecting = client
            .connect(server.local_addr().unwrap(), "localhost")
            .unwrap();
        let (connected, accepted) =
            tokio::join!(connecting, async { server.accept().await.unwrap().await });
        let peer = connected.unwrap();

        let mut builder = server_builder(2);
        builder.uni_header_timeout(Duration::from_millis(60));
        let mut conn = builder
            .build::<_, Bytes>(h3_quinn::Connection::new(accepted.unwrap()))
            .await
            .unwrap();

        // Peer opens `pending_limit()` (2 + 4 = 6) unidirectional streams and
        // sends 1 byte? Wait: in QUIC (RFC 9000), a peer-opened stream is not
        // transmitted on the wire until either >= 1 byte or FIN or MAX_STREAM_DATA/
        // STREAM frame is sent! Let's test BOTH:
        // - 6 streams sending a 1-byte incomplete varint prefix `0x40` (stalled mid-type) followed
        //   by SETTINGS and CONNECT + WebTransport uni!
        let mut stalled_streams = Vec::new();
        for _ in 0..8 {
            let mut s = peer.open_uni().await.unwrap();
            s.write_all(b"\x40").await.unwrap();
            stalled_streams.push(s);
        }

        // Now open the HTTP/3 control stream (SETTINGS) and WebTransport CONNECT!
        let mut settings = Settings::default();
        for id in [
            SettingId::ENABLE_CONNECT_PROTOCOL,
            SettingId::H3_DATAGRAM,
            SettingId::ENABLE_WEBTRANSPORT,
            SettingId::WEBTRANSPORT_MAX_SESSIONS,
        ] {
            settings.insert(id, 1).unwrap();
        }
        let mut wire = vec![0];
        wire.put(WriteBuf::<Bytes>::from(Frame::Settings(settings)));
        let mut control = peer.open_uni().await.unwrap();
        control.write_all(&wire).await.unwrap();

        let mut extensions = http::Extensions::new();
        extensions.insert(Protocol::WEB_TRANSPORT);
        let headers = Header::request(
            Method::CONNECT,
            "https://localhost/session".parse().unwrap(),
            http::HeaderMap::new(),
            extensions,
        )
        .unwrap();
        let mut block = Vec::new();
        qpack::encode_stateless(&mut block, headers).unwrap();
        wire.clear();
        wire.put(WriteBuf::<Bytes>::from(Frame::Headers(block.into())));
        let (mut request, _response) = peer.open_bi().await.unwrap();
        request.write_all(&wire).await.unwrap();

        let resolver = conn.accept().await.unwrap().unwrap();
        let (head, stream) = resolver.resolve_request().await.unwrap();
        let upgrade = ConnectRequest::from_request(&head).unwrap();
        let session = WebTransportSession::accept(upgrade, stream, conn)
            .await
            .unwrap();

        // Let `uni_header_timeout` (60ms) elapse for the 2 retained `0x40`
        // streams, then send a valid WebTransport uni stream; `accept_uni`
        // sweeps the expired pending slots (`STOP_SENDING`) and delivers `wt_uni`.
        tokio::time::sleep(Duration::from_millis(80)).await;

        let mut wt_uni = peer.open_uni().await.unwrap();
        wt_uni.write_all(b"\x40\x54\x00ok").await.unwrap();
        wt_uni.finish().unwrap();

        let (sid, mut recv_uni) = session.incoming().accept_uni().await.unwrap().unwrap();
        assert_eq!(sid, SessionId::try_from(0).unwrap());
        let mut payload = Vec::new();
        recv_uni.read_to_end(&mut payload).await.unwrap();
        assert_eq!(payload, b"ok");

        // Keep driving server-side unidirectional stream acceptance while waiting
        // for `STOP_SENDING` on every stalled client stream: on slower/coalesced
        // UDP stacks (e.g. macOS runners), some of the 8 stalled streams may be
        // accepted from Quinn during the `accept_uni()` call above, starting their
        // 60ms header deadline then and requiring the server to keep polling.
        let drive_server = async {
            let mut close_fut = std::pin::pin!(session.closed());
            tokio::select! {
                biased;
                close = &mut close_fut => close,
                res = session.incoming().accept_uni() => {
                    assert!(res.unwrap().is_none());
                    close_fut.await
                }
            }
        };
        let verify_client = async {
            for s in &mut stalled_streams {
                assert!(s.stopped().await.unwrap().is_some());
            }
            request.finish().unwrap();
        };
        let (close_reason, ()) = tokio::join!(drive_server, verify_client);
        assert_eq!(close_reason, SessionClose::EndOfStream);
    })
    .await
    .expect("stalled uni header timeout test over quinn hung");
}

#[tokio::test]
async fn accept_with_timeout_closes_connection_with_h3_settings_error_when_peer_omits_settings() {
    use salvo_http3::error::{ConnectionError, LocalError};

    timeout(Duration::from_secs(10), async {
        let (server, client) = endpoints();
        let connecting = client
            .connect(server.local_addr().unwrap(), "localhost")
            .unwrap();
        let (connected, accepted) =
            tokio::join!(connecting, async { server.accept().await.unwrap().await });
        let peer = connected.unwrap();
        let mut conn = server_builder(8)
            .build::<_, Bytes>(h3_quinn::Connection::new(accepted.unwrap()))
            .await
            .unwrap();

        // Client sends WebTransport extended CONNECT without ever opening the
        // HTTP/3 control stream or sending SETTINGS.
        let mut extensions = http::Extensions::new();
        extensions.insert(Protocol::WEB_TRANSPORT);
        let headers = Header::request(
            Method::CONNECT,
            "https://localhost/session".parse().unwrap(),
            http::HeaderMap::new(),
            extensions,
        )
        .unwrap();
        let mut block = Vec::new();
        qpack::encode_stateless(&mut block, headers).unwrap();
        let mut wire = Vec::new();
        wire.put(WriteBuf::<Bytes>::from(Frame::Headers(block.into())));
        let (mut request, _response) = peer.open_bi().await.unwrap();
        request.write_all(&wire).await.unwrap();

        let resolver = conn.accept().await.unwrap().unwrap();
        let (head, stream) = resolver.resolve_request().await.unwrap();
        let upgrade = ConnectRequest::from_request(&head).unwrap();

        let err = match WebTransportSession::accept_with_timeout(
            upgrade,
            stream,
            conn,
            Some(Duration::from_millis(80)),
        )
        .await
        {
            Ok(_) => panic!("expected accept_with_timeout to fail when peer omits SETTINGS"),
            Err(err) => err,
        };
        assert!(
            matches!(
                err,
                StreamError::ConnectionError(ConnectionError::Local {
                    error: LocalError::Application {
                        code: Code::H3_SETTINGS_ERROR,
                        ..
                    },
                })
            ),
            "unexpected accept_with_timeout error: {err:?}"
        );

        // Peer must observe a clean QUIC APPLICATION_CLOSE carrying H3_SETTINGS_ERROR.
        let peer_close = peer.closed().await;
        match peer_close {
            quinn::ConnectionError::ApplicationClosed(close) => {
                assert_eq!(u64::from(close.error_code), Code::H3_SETTINGS_ERROR.value());
                assert_eq!(
                    close.reason,
                    Bytes::from_static(b"timed out waiting for client SETTINGS")
                );
            }
            other => panic!("expected ApplicationClosed(H3_SETTINGS_ERROR), got {other:?}"),
        }
    })
    .await
    .expect("missing SETTINGS timeout test over quinn hung");
}

#[tokio::test]
async fn accept_with_timeout_establishes_after_delayed_settings_and_traffic_continues_past_deadline()
 {
    timeout(Duration::from_secs(10), async {
        let (server, client) = endpoints();
        let connecting = client
            .connect(server.local_addr().unwrap(), "localhost")
            .unwrap();
        let (connected, accepted) =
            tokio::join!(connecting, async { server.accept().await.unwrap().await });
        let peer = connected.unwrap();
        let mut conn = server_builder(8)
            .build::<_, Bytes>(h3_quinn::Connection::new(accepted.unwrap()))
            .await
            .unwrap();

        // Client sends CONNECT first, before opening its control stream.
        let mut extensions = http::Extensions::new();
        extensions.insert(Protocol::WEB_TRANSPORT);
        let headers = Header::request(
            Method::CONNECT,
            "https://localhost/session".parse().unwrap(),
            http::HeaderMap::new(),
            extensions,
        )
        .unwrap();
        let mut block = Vec::new();
        qpack::encode_stateless(&mut block, headers).unwrap();
        let mut wire = Vec::new();
        wire.put(WriteBuf::<Bytes>::from(Frame::Headers(block.into())));
        let (mut request, mut response) = peer.open_bi().await.unwrap();
        request.write_all(&wire).await.unwrap();

        let resolver = conn.accept().await.unwrap().unwrap();
        let (head, stream) = resolver.resolve_request().await.unwrap();
        let upgrade = ConnectRequest::from_request(&head).unwrap();

        let delayed_settings = async {
            tokio::time::sleep(Duration::from_millis(30)).await;
            let mut settings = Settings::default();
            for id in [
                SettingId::ENABLE_CONNECT_PROTOCOL,
                SettingId::H3_DATAGRAM,
                SettingId::ENABLE_WEBTRANSPORT,
                SettingId::WEBTRANSPORT_MAX_SESSIONS,
            ] {
                settings.insert(id, 1).unwrap();
            }
            let mut ctrl_wire = vec![0];
            ctrl_wire.put(WriteBuf::<Bytes>::from(Frame::Settings(settings)));
            let mut control = peer.open_uni().await.unwrap();
            control.write_all(&ctrl_wire).await.unwrap();
            control
        };

        let (session_res, _control) = tokio::join!(
            WebTransportSession::accept_with_timeout(
                upgrade,
                stream,
                conn,
                Some(Duration::from_millis(400)),
            ),
            delayed_settings,
        );
        let session = session_res.expect("delayed SETTINGS within deadline should succeed");

        // Read the 200 OK response on the CONNECT stream.
        assert_eq!(varint(&mut response).await, 1);
        let hdr_len = varint(&mut response).await as usize;
        let mut hdr_buf = vec![0; hdr_len];
        response.read_exact(&mut hdr_buf).await.unwrap();
        let decoded = qpack::decode_stateless(&mut hdr_buf.as_slice(), 4096).unwrap();
        assert_eq!(
            Header::try_from(decoded.fields)
                .unwrap()
                .into_response_parts()
                .unwrap()
                .0,
            StatusCode::OK
        );

        // Sleep past the original 400ms establishment deadline, then exercise
        // bidirectional streams, unidirectional streams, and datagrams.
        tokio::time::sleep(Duration::from_millis(450)).await;

        let (mut bi_send, mut bi_recv) = peer.open_bi().await.unwrap();
        bi_send.write_all(b"\x40\x41\x00ping").await.unwrap();
        bi_send.finish().unwrap();
        let Some(AcceptedBi::BidiStream(id, mut srv_bi)) =
            session.incoming().accept_bi().await.unwrap()
        else {
            panic!("expected WebTransport bidi stream after establishment deadline");
        };
        assert_eq!(id, session.session_id());
        let mut data = Vec::new();
        srv_bi.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"ping");
        srv_bi.write_all(b"pong").await.unwrap();
        srv_bi.shutdown().await.unwrap();
        assert_eq!(bi_recv.read_to_end(16).await.unwrap(), b"pong");

        let mut uni_send = peer.open_uni().await.unwrap();
        uni_send.write_all(b"\x40\x54\x00uni-ok").await.unwrap();
        uni_send.finish().unwrap();
        let (uni_sid, mut srv_uni) = session.incoming().accept_uni().await.unwrap().unwrap();
        assert_eq!(uni_sid, session.session_id());
        let mut uni_data = Vec::new();
        srv_uni.read_to_end(&mut uni_data).await.unwrap();
        assert_eq!(uni_data, b"uni-ok");

        let mut dgram_reader = session.datagram_reader();
        peer.send_datagram(Bytes::from_static(b"\x00dgram-in"))
            .unwrap();
        let dgram = dgram_reader.read_datagram().await.unwrap();
        assert_eq!(dgram.into_payload(), &b"dgram-in"[..]);
        session
            .datagram_sender()
            .send_datagram(Bytes::from_static(b"dgram-out"))
            .unwrap();
        assert_eq!(peer.read_datagram().await.unwrap(), &b"\x00dgram-out"[..]);

        request.finish().unwrap();
        assert_eq!(session.closed().await, SessionClose::EndOfStream);
    })
    .await
    .expect("delayed SETTINGS session longevity test over quinn hung");
}

#[tokio::test]
async fn ordinary_http3_requests_succeed_without_peer_settings_over_quinn() {
    timeout(Duration::from_secs(10), async {
        let (server, client) = endpoints();
        let connecting = client
            .connect(server.local_addr().unwrap(), "localhost")
            .unwrap();
        let (connected, accepted) =
            tokio::join!(connecting, async { server.accept().await.unwrap().await });
        let peer = connected.unwrap();
        let mut conn = server_builder(8)
            .send_grease(false)
            .build::<_, Bytes>(h3_quinn::Connection::new(accepted.unwrap()))
            .await
            .unwrap();

        // Client sends GET and POST without opening a control stream or sending SETTINGS.
        for (method, path, req_body, resp_body) in [
            (
                Method::GET,
                "https://localhost/ping",
                &b""[..],
                &b"pong"[..],
            ),
            (
                Method::POST,
                "https://localhost/echo",
                &b"hello-h3"[..],
                &b"hello-h3"[..],
            ),
        ] {
            let headers = Header::request(
                method,
                path.parse().unwrap(),
                http::HeaderMap::new(),
                http::Extensions::new(),
            )
            .unwrap();
            let mut block = Vec::new();
            qpack::encode_stateless(&mut block, headers).unwrap();
            let mut wire = Vec::new();
            wire.put(WriteBuf::<Bytes>::from(Frame::Headers(block.into())));
            if !req_body.is_empty() {
                wire.put(WriteBuf::<Bytes>::from(Frame::Data(
                    Bytes::copy_from_slice(req_body),
                )));
            }
            let (mut req_tx, mut resp_rx) = peer.open_bi().await.unwrap();
            req_tx.write_all(&wire).await.unwrap();
            req_tx.finish().unwrap();

            let resolver = conn.accept().await.unwrap().unwrap();
            let (_req_head, mut stream) = resolver.resolve_request().await.unwrap();
            let mut received = Vec::new();
            while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                received.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
            }
            assert_eq!(received, req_body);

            stream
                .send_response(
                    http::Response::builder()
                        .status(StatusCode::OK)
                        .body(())
                        .unwrap(),
                )
                .await
                .unwrap();
            stream
                .send_data(Bytes::copy_from_slice(resp_body))
                .await
                .unwrap();
            stream.finish().await.unwrap();

            assert_eq!(varint(&mut resp_rx).await, 1); // HEADERS
            let hdr_len = varint(&mut resp_rx).await as usize;
            let mut hdr_buf = vec![0; hdr_len];
            resp_rx.read_exact(&mut hdr_buf).await.unwrap();
            let decoded = qpack::decode_stateless(&mut hdr_buf.as_slice(), 4096).unwrap();
            assert_eq!(
                Header::try_from(decoded.fields)
                    .unwrap()
                    .into_response_parts()
                    .unwrap()
                    .0,
                StatusCode::OK
            );
            assert_eq!(varint(&mut resp_rx).await, 0); // DATA
            let data_len = varint(&mut resp_rx).await as usize;
            let mut data_buf = vec![0; data_len];
            resp_rx.read_exact(&mut data_buf).await.unwrap();
            assert_eq!(data_buf, resp_body);
        }
    })
    .await
    .expect("ordinary HTTP/3 without SETTINGS test over quinn hung");
}

#[tokio::test]
async fn default_server_builder_bounds_qpack_decoded_field_section_size() {
    timeout(Duration::from_secs(10), async {
        // Construct a QPACK-compressed header block whose wire representation stays well
        // under h3's 1 MiB encoded frame cap while expanding past the 256 KiB decoded bound.
        let mut oversized_map = http::HeaderMap::new();
        let repeated_val = http::HeaderValue::from_static("gzip, deflate, br");
        for _ in 0..5_000 {
            oversized_map.append("accept-encoding", repeated_val.clone());
        }
        let headers = Header::request(
            Method::GET,
            "https://localhost/oversized".parse().unwrap(),
            oversized_map,
            http::Extensions::new(),
        )
        .unwrap();
        let mut block = Vec::new();
        qpack::encode_stateless(&mut block, headers).unwrap();
        assert!(
            block.len() < 128 * 1024,
            "encoded QPACK block should be compact: {} bytes",
            block.len()
        );
        let mut wire = Vec::new();
        wire.put(WriteBuf::<Bytes>::from(Frame::Headers(block.into())));

        // 1. Default `server::builder()` rejects decoded sections > 256 KiB.
        {
            let (server, client) = endpoints();
            let connecting = client
                .connect(server.local_addr().unwrap(), "localhost")
                .unwrap();
            let (connected, accepted) =
                tokio::join!(connecting, async { server.accept().await.unwrap().await });
            let peer = connected.unwrap();
            let mut conn = salvo_http3::server::builder()
                .send_grease(false)
                .build::<_, Bytes>(h3_quinn::Connection::new(accepted.unwrap()))
                .await
                .unwrap();

            let (mut req_tx, _resp_rx) = peer.open_bi().await.unwrap();
            req_tx.write_all(&wire).await.unwrap();
            req_tx.finish().unwrap();

            let resolver = conn.accept().await.unwrap().unwrap();
            let Err(err) = resolver.resolve_request().await else {
                panic!("oversized decoded QPACK field section must be rejected");
            };
            assert!(
                matches!(err, StreamError::HeaderTooBig { .. }),
                "expected HeaderTooBig on default 256 KiB limit, got {err:?}"
            );
        }

        // 2. Explicit `.max_field_section_size(...)` override allows larger header sections.
        {
            let (server, client) = endpoints();
            let connecting = client
                .connect(server.local_addr().unwrap(), "localhost")
                .unwrap();
            let (connected, accepted) =
                tokio::join!(connecting, async { server.accept().await.unwrap().await });
            let peer = connected.unwrap();
            let mut conn = salvo_http3::server::builder()
                .max_field_section_size(512 * 1024)
                .send_grease(false)
                .build::<_, Bytes>(h3_quinn::Connection::new(accepted.unwrap()))
                .await
                .unwrap();

            let (mut req_tx, _resp_rx) = peer.open_bi().await.unwrap();
            req_tx.write_all(&wire).await.unwrap();
            req_tx.finish().unwrap();

            let resolver = conn.accept().await.unwrap().unwrap();
            let (req, mut stream) = resolver.resolve_request().await.unwrap();
            assert_eq!(req.uri().path(), "/oversized");
            assert_eq!(
                req.headers().get_all("accept-encoding").iter().count(),
                5_000
            );
            stream
                .send_response(
                    http::Response::builder()
                        .status(StatusCode::OK)
                        .body(())
                        .unwrap(),
                )
                .await
                .unwrap();
            stream.finish().await.unwrap();
        }
    })
    .await
    .expect("default max_field_section_size test over quinn hung");
}
