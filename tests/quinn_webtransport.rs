//! Exercise the public session API over loopback QUIC, including h3's default GREASE.
#![cfg(feature = "quinn")]

use std::sync::Arc;
use std::time::Duration;

use bytes::{BufMut, Bytes};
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
    AcceptedBi, ConnectRequest, ReadDatagramError, SessionClose, WebTransportSession,
    server_builder,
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

async fn with_session(check: impl AsyncFnOnce(&Session, &quinn::Connection)) {
    timeout(Duration::from_secs(10), async {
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
        assert_eq!(session.session_id(), SessionId::try_from(4).unwrap());
        assert_eq!(varint(&mut response).await, 1); // HEADERS
        let size = varint(&mut response).await;
        assert!(size <= 4096);
        let mut block = vec![0; size as usize];
        response.read_exact(&mut block).await.unwrap();
        let decoded = qpack::decode_stateless(&mut block.as_slice(), 4096).unwrap();
        let head = Header::try_from(decoded.fields).unwrap();
        assert_eq!(head.into_response_parts().unwrap().0, StatusCode::OK);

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
        // h3 0.0.9 retains the two-byte stream type's width for the next
        // varint. Use a legal two-byte encoding of session ID 4 for empty input.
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
async fn short_id_empty_uni_does_not_block_the_next_stream() {
    with_session(async |session, peer| {
        let mut empty = peer.open_uni().await.unwrap();
        empty.write_all(b"\x40\x54\x04").await.unwrap();
        empty.finish().unwrap();
        let mut next = peer.open_uni().await.unwrap();
        next.write_all(b"\x40\x54\x04x").await.unwrap();
        next.finish().unwrap();

        // h3 0.0.9 can discard the header-only stream with a one-byte ID.
        // Allow its delivery after an upstream fix, but always require the
        // next stream, with its own ID and original payload, to make progress.
        let incoming = session.incoming();
        let (mut id, mut stream) = incoming.accept_uni().await.unwrap().unwrap();
        if stream.recv_id().into_inner() == u64::from(empty.id()) {
            assert_eq!(id, session.session_id());
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
            (id, stream) = incoming.accept_uni().await.unwrap().unwrap();
        }
        assert_eq!(id, session.session_id());
        assert_eq!(stream.recv_id().into_inner(), u64::from(next.id()));
        let mut data = Vec::new();
        stream.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"x");
    })
    .await;
}
