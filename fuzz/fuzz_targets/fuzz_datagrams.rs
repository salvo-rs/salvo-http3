#![forbid(unsafe_code)]
#![cfg_attr(not(test), no_main)]

mod common;

use std::collections::VecDeque;

use bytes::{Buf, Bytes, BytesMut};
use common::{
    DatagramEvent, StreamEvent, drive_until_stalled, encode_varint_with_width,
    establish_webtransport_session,
};
use h3::error::Code;
use h3::quic::StreamId;
use h3::webtransport::SessionId;
use h3_datagram::quic_traits::SendDatagramErrorIncoming;
use salvo_http3::webtransport::server::{Datagram, ReadDatagramError};

const MAX_FUZZ_INPUT_LEN: usize = 16_384;
const CANARY_PREFIX: &str = "FOREIGN_SECRET_PAYLOAD_CANARY_";

const CONNECT_STREAM_IDS: [u64; 8] = [0, 4, 60, 64, 68, 16_380, 16_384, 1_073_741_824];

libfuzzer_sys::fuzz_target!(|data: &[u8]| fuzz_datagrams(data));

fn assert_other_never_leaks_payload(
    err: ReadDatagramError<Bytes>,
    target_session: SessionId,
    canary: Option<&str>,
) -> Datagram<Bytes> {
    let debug_str = format!("{err:?}");
    let display_str = format!("{err}");
    let ReadDatagramError::Other(datagram) = err else {
        panic!("expected ReadDatagramError::Other, got {debug_str}");
    };
    let sid = datagram.stream_id();
    assert_ne!(SessionId::from(sid), target_session);

    // Exact diagnostic format check guarantees zero bytes of `datagram.payload()` can
    // ever appear in `Debug` or `Display`.
    assert_eq!(debug_str, format!("Other({sid:?})"));
    assert_eq!(
        display_str,
        format!("datagram for another request ({sid:?})")
    );

    if let Some(secret) = canary {
        assert!(!debug_str.contains(secret));
        assert!(!display_str.contains(secret));
    }
    datagram
}

fn check_raw_decode_and_reader(connect_id: u64, raw_packet: Bytes) {
    let direct_decode = Datagram::decode(raw_packet.clone());

    let (session, handle) = establish_webtransport_session(
        connect_id,
        4,
        false,
        VecDeque::from([StreamEvent::Stalled]),
    )
    .expect("valid WebTransport session handshake");
    let target_session = session.session_id();
    let mut reader = session.datagram_reader();

    handle.push_datagram(DatagramEvent::PendingOnce);
    handle.push_datagram(DatagramEvent::Packet(raw_packet));

    let read_result = drive_until_stalled(reader.read_datagram(), 32)
        .expect("queued datagram packet must resolve read_datagram()");

    match (direct_decode, read_result) {
        (Ok(expected), Ok(got)) => {
            assert_eq!(SessionId::from(expected.stream_id()), target_session);
            assert_eq!(got.stream_id(), expected.stream_id());
            assert_eq!(got.into_payload(), expected.into_payload());
        }
        (Ok(expected), Err(err @ ReadDatagramError::Other(_))) => {
            let expected_sid = expected.stream_id();
            let expected_payload = expected.into_payload();
            let got = assert_other_never_leaks_payload(err, target_session, None);
            assert_eq!(got.stream_id(), expected_sid);
            assert_eq!(got.into_payload(), expected_payload);
        }
        (Err(_), Err(ReadDatagramError::Stream(_))) => {}
        (direct, via_reader) => {
            panic!(
                "mismatch between Datagram::decode ({:?}) and SessionDatagramReader ({:?})",
                direct.is_ok(),
                via_reader
            );
        }
    }
}

fn check_structured_routing_and_sender(data: &[u8]) {
    if data.is_empty() {
        return;
    }
    let flags = data[0];
    let body = &data[1..];

    let connect_id = CONNECT_STREAM_IDS[usize::from(flags & 0x07) % CONNECT_STREAM_IDS.len()];
    let foreign_id =
        CONNECT_STREAM_IDS[usize::from((flags >> 3) & 0x07) % CONNECT_STREAM_IDS.len()];
    let foreign_id = if foreign_id == connect_id {
        connect_id ^ 4
    } else {
        foreign_id
    };

    let (session, handle) = establish_webtransport_session(
        connect_id,
        4,
        false,
        VecDeque::from([StreamEvent::Stalled]),
    )
    .expect("valid WebTransport session handshake");
    let target_session = session.session_id();
    assert_eq!(
        target_session,
        SessionId::try_from(connect_id).expect("valid SessionId")
    );

    // 1. Outbound `DatagramSender::send_datagram` round-trip and error propagation.
    let mut sender = session.datagram_sender();
    let outbound_payload = Bytes::copy_from_slice(&body[..body.len().min(1_200)]);

    if (flags & 0x40) != 0 {
        handle.set_fail_send_datagram(Some(SendDatagramErrorIncoming::TooLarge));
        assert!(sender.send_datagram(outbound_payload.clone()).is_err());
        handle.set_fail_send_datagram(None);
    }

    sender
        .send_datagram(outbound_payload.clone())
        .expect("outbound send_datagram must succeed");
    let sent = handle.take_sent_datagrams();
    assert_eq!(sent.len(), 1);

    let wire_datagram = sent[0].clone();
    let decoded_outbound =
        Datagram::decode(wire_datagram.clone()).expect("outbound datagram must decode");
    assert_eq!(
        decoded_outbound.stream_id(),
        StreamId::try_from(connect_id).expect("valid connect StreamId")
    );
    assert_eq!(decoded_outbound.into_payload(), outbound_payload);

    // 2. Interleaved matching, foreign (with secret canary + arbitrary bytes), non-minimal
    //    quarter-stream-id varint encodings, and malformed datagrams on `SessionDatagramReader`.
    let mut reader = session.datagram_reader();

    // 2a. Loop back the outbound wire datagram (matching session).
    handle.push_datagram(DatagramEvent::Packet(wire_datagram));
    let looped = drive_until_stalled(reader.read_datagram(), 16)
        .expect("loopback datagram ready")
        .expect("matching datagram must succeed");
    assert_eq!(SessionId::from(looped.stream_id()), target_session);
    assert_eq!(looped.into_payload(), outbound_payload);

    // 2b. Foreign datagram built via `Datagram::new(foreign_stream_id, secret_payload).encode()`
    //     AND via manual 1/2/4/8-byte non-minimal quarter-stream-ID varint encoding.
    let secret_canary = format!("{CANARY_PREFIX}{flags:02x}_{}", body.len());
    let mut foreign_payload = BytesMut::from(secret_canary.as_bytes());
    foreign_payload.extend_from_slice(&body[..body.len().min(256)]);
    let foreign_payload = foreign_payload.freeze();

    let foreign_stream_id = StreamId::try_from(foreign_id).expect("valid foreign StreamId");
    let mut encoded_foreign = Datagram::new(foreign_stream_id, foreign_payload.clone()).encode();
    let foreign_wire = encoded_foreign.copy_to_bytes(encoded_foreign.remaining());
    handle.push_datagram(DatagramEvent::Packet(foreign_wire));

    let err = drive_until_stalled(reader.read_datagram(), 16)
        .expect("foreign datagram ready")
        .expect_err("foreign datagram must return ReadDatagramError::Other");
    let recovered = assert_other_never_leaks_payload(err, target_session, Some(&secret_canary));
    assert_eq!(recovered.stream_id(), foreign_stream_id);
    assert_eq!(recovered.into_payload(), foreign_payload);

    // 2c. Non-minimal RFC 9000 quarter-stream-ID varint (`qsid = connect_id / 4` and `foreign_id /
    // 4`)     encoded in 1, 2, 4, or 8 bytes.
    let width = match (flags >> 6) & 0x03 {
        0 => 1,
        1 => 2,
        2 => 4,
        _ => 8,
    };
    let mut non_min_matching = BytesMut::new();
    encode_varint_with_width(connect_id / 4, width, &mut non_min_matching);
    non_min_matching.extend_from_slice(&outbound_payload);
    handle.push_datagram(DatagramEvent::Packet(non_min_matching.freeze()));
    let got_non_min = drive_until_stalled(reader.read_datagram(), 16)
        .expect("non-minimal matching datagram ready")
        .expect("non-minimal matching datagram must decode");
    assert_eq!(got_non_min.into_payload(), outbound_payload);

    let mut non_min_foreign = BytesMut::new();
    encode_varint_with_width(foreign_id / 4, width, &mut non_min_foreign);
    non_min_foreign.extend_from_slice(&foreign_payload);
    handle.push_datagram(DatagramEvent::Packet(non_min_foreign.freeze()));
    let err_non_min = drive_until_stalled(reader.read_datagram(), 16)
        .expect("non-minimal foreign datagram ready")
        .expect_err("non-minimal foreign datagram must return Other");
    let recovered_non_min =
        assert_other_never_leaks_payload(err_non_min, target_session, Some(&secret_canary));
    assert_eq!(recovered_non_min.into_payload(), foreign_payload);

    // 2d. Reader remains usable after `ReadDatagramError::Other`, and cleanly surfaces
    //     connection close errors as `ReadDatagramError::Stream`.
    handle.push_datagram(DatagramEvent::ConnClose(Code::H3_NO_ERROR.value()));
    assert!(matches!(
        drive_until_stalled(reader.read_datagram(), 16),
        Some(Err(ReadDatagramError::Stream(_)))
    ));
}

pub fn fuzz_datagrams(data: &[u8]) {
    if data.len() > MAX_FUZZ_INPUT_LEN {
        return;
    }

    let selector = data.first().copied().unwrap_or(0);
    let connect_id = CONNECT_STREAM_IDS[usize::from(selector & 0x07) % CONNECT_STREAM_IDS.len()];

    // 1. Raw arbitrary datagram bytes (including empty `b""` when `data` is empty!).
    check_raw_decode_and_reader(connect_id, Bytes::copy_from_slice(data));
    if !data.is_empty() {
        check_raw_decode_and_reader(connect_id, Bytes::copy_from_slice(&data[1..]));
    }

    // 2. Structured matching/foreign routing, non-leak diagnostics, and sender round-trip.
    check_structured_routing_and_sender(data);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::{MAX_VARINT, XorShift64};

    #[test]
    fn replay_seed_corpus() {
        let mut seeds: Vec<Vec<u8>> = vec![
            // Empty 0-byte datagram.
            Vec::new(),
            // 1-byte quarter-stream-ID 0 with empty payload.
            vec![0x00],
            // Truncated 2-, 4-, and 8-byte RFC 9000 varints.
            vec![0x40],
            vec![0x80],
            vec![0x80, 0x00, 0x00],
            vec![0xc0],
            vec![0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        ];

        // Overflowing quarter-stream IDs (`qsid >= 2^60` so `qsid * 4 >= 2^62`, exceeding
        // `StreamId` max!).
        for bad_qsid in [1u64 << 60, (1u64 << 60) + 1, MAX_VARINT] {
            let mut raw = BytesMut::new();
            encode_varint_with_width(bad_qsid, 8, &mut raw);
            raw.extend_from_slice(b"overflow-qsid-secret");
            seeds.push(raw.to_vec());
        }

        // Valid max quarter-stream ID (`(2^60) - 1`, corresponding to client-bidi stream `4 *
        // ((2^60) - 1)`).
        {
            let mut max_valid = BytesMut::new();
            encode_varint_with_width((1u64 << 60) - 1, 8, &mut max_valid);
            max_valid.extend_from_slice(b"max-valid-qsid-secret");
            seeds.push(max_valid.to_vec());
        }

        // Non-minimal 1/2/4/8-byte quarter-stream IDs across all 8 candidate session IDs,
        // including payloads containing tricky format characters (`Other(`, `StreamId`, `%s`,
        // `\0`).
        for (idx, &cid) in CONNECT_STREAM_IDS.iter().enumerate() {
            for width in [1u8, 2, 4, 8] {
                let mut pkt = BytesMut::new();
                pkt.extend_from_slice(&[(idx as u8) | ((width & 0x03) << 6)]);
                encode_varint_with_width(cid / 4, width, &mut pkt);
                pkt.extend_from_slice(b"sensitive-token:Bearer_xyz987\0Other(0)");
                seeds.push(pkt.to_vec());
            }
        }

        // Max-MTU-sized datagram seed (~1400 bytes).
        let mut rng = XorShift64::new(0xda7a_9297_2026_0003);
        seeds.push(rng.next_bytes(1_400));

        // Deterministic pseudo-random byte sequences.
        for len in (1..=384).step_by(5) {
            seeds.push(rng.next_bytes(len));
        }

        for seed in &seeds {
            fuzz_datagrams(seed);
        }
    }
}
