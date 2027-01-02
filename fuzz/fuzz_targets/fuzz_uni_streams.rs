#![forbid(unsafe_code)]
#![cfg_attr(not(test), no_main)]

mod common;

use std::collections::VecDeque;

use bytes::{Buf, Bytes, BytesMut};
use common::{
    MAX_VARINT, MockHandle, StreamEvent, WT_SESSION_GONE, chunk_bytes_with_plan,
    drive_pinned_until_stalled, drive_until_stalled, encode_settings_control_stream,
    encode_varint_with_width, ordinary_get_headers_frame, webtransport_connect_headers_frame,
};
use h3::error::Code;
use h3::proto::varint::VarInt;
use h3::quic::{self, StreamId};
use h3::webtransport::SessionId;
use salvo_http3::webtransport::server::{ConnectRequest, WebTransportSession, server_builder};

const MAX_FUZZ_INPUT_LEN: usize = 16_384;
const WEBTRANSPORT_UNI_TYPE: u64 = 0x54;

const SESSION_ID_CANDIDATES: [u64; 8] = [
    0,             // 1-byte min
    4,             // 1-byte
    60,            // 1-byte max valid client-bidi (< 64)
    64,            // 2-byte boundary
    68,            // 2-byte
    16_380,        // 2-byte max valid client-bidi (< 16384)
    16_384,        // 4-byte boundary
    1_073_741_824, // 8-byte boundary (2^30)
];

libfuzzer_sys::fuzz_target!(|data: &[u8]| fuzz_uni_streams(data));

fn width_from_bits(bits: u8) -> u8 {
    match bits & 0x03 {
        0 => 1,
        1 => 2,
        2 => 4,
        _ => 8,
    }
}

#[derive(Debug)]
struct ExpectedWtUni {
    stream_id: u64,
    payload: Bytes,
}

fn read_all_stream_bytes<S: quic::RecvStream>(mut stream: S) -> Option<Bytes> {
    let mut out = BytesMut::new();
    loop {
        let next = drive_until_stalled(
            std::future::poll_fn(|cx| quic::RecvStream::poll_data(&mut stream, cx)),
            64,
        )?;
        match next {
            Ok(Some(mut chunk)) => {
                while chunk.has_remaining() {
                    let bytes = chunk.copy_to_bytes(chunk.remaining());
                    out.extend_from_slice(&bytes);
                }
            }
            Ok(None) => return Some(out.freeze()),
            Err(_) => return None,
        }
    }
}

fn check_webtransport_session_uni_streams(data: &[u8]) {
    if data.len() < 3 {
        return;
    }
    let cfg = data[0];
    let ctrl_cfg = data[1];
    let body = &data[2..];

    let target_session_raw =
        SESSION_ID_CANDIDATES[usize::from(cfg & 0x07) % SESSION_ID_CANDIDATES.len()];
    let target_session_id =
        SessionId::try_from(target_session_raw).expect("valid client bidi SessionId");
    let max_buffered = match (cfg >> 3) & 0x07 {
        0 => 1,
        1 => 2,
        2 => 3,
        3 => 4,
        4 => 8,
        5 => 16,
        6 => 64,
        _ => 80,
    };

    let (transport, handle) = MockHandle::pair();
    let mut critical_ids: Vec<u64> = vec![2];

    // Push optional stalled streams BEFORE the control stream (bounded to <= 3 so
    // `CRITICAL_UNI_HEADROOM` (4) still admits the fragmented control stream without sleeping).
    let mut next_uni_id = 6u64;
    let pre_stalled = usize::from((ctrl_cfg >> 6) & 0x03);
    for idx in 0..pre_stalled {
        let stream_id = next_uni_id;
        next_uni_id += 4;
        let events = match idx % 3 {
            0 => {
                // 0-byte stalled unclassified stream (protected by critical headroom).
                critical_ids.push(stream_id);
                VecDeque::from([StreamEvent::Stalled])
            }
            1 => {
                // Incomplete all-zero-upper-bit multi-byte varint `0x40` (could still be
                // 0x00/0x02/0x03).
                critical_ids.push(stream_id);
                VecDeque::from([
                    StreamEvent::Data(Bytes::from_static(b"\x40")),
                    StreamEvent::Stalled,
                ])
            }
            _ => {
                // Incomplete `0x40 0x54` WebTransport header (known non-critical).
                VecDeque::from([
                    StreamEvent::Data(Bytes::from_static(b"\x40\x54")),
                    StreamEvent::Stalled,
                ])
            }
        };
        handle.push_uni(stream_id, events);
    }

    // HTTP/3 Control stream (`0x00`) encoded with 1-, 2-, 4-, or 8-byte RFC 9000 varint
    // and fragmented across chunks.
    let ctrl_width = width_from_bits(ctrl_cfg);
    let ctrl_bytes = encode_settings_control_stream(ctrl_width, true, true);
    let ctrl_plan = [0x81 | (ctrl_cfg & 0x07), 0x01, 0x82];
    handle.push_uni(
        2,
        chunk_bytes_with_plan(ctrl_bytes, &ctrl_plan, StreamEvent::Stalled),
    );

    // WebTransport CONNECT request on `target_session_raw`.
    handle.push_bidi(
        target_session_raw,
        VecDeque::from([
            StreamEvent::Data(webtransport_connect_headers_frame()),
            StreamEvent::Stalled,
        ]),
    );

    let session = drive_until_stalled(
        async {
            let mut builder = server_builder(max_buffered);
            builder.send_grease(false);
            let mut conn = builder.build(transport).await.expect("server build");
            let resolver = conn
                .accept()
                .await
                .expect("accept connect")
                .expect("connect stream");
            let (req, stream) = resolver
                .resolve_request()
                .await
                .expect("resolve connect headers");
            let upgrade = ConnectRequest::from_request(&req).expect("valid connect");
            WebTransportSession::accept(upgrade, stream, conn)
                .await
                .expect("accept WebTransportSession")
        },
        256,
    )
    .expect("handshake must complete despite pre-control stalled streams");
    assert_eq!(session.session_id(), target_session_id);

    // Now feed a fuzzer-driven mix of incoming unidirectional streams.
    let mut expected_matching: VecDeque<ExpectedWtUni> = VecDeque::new();
    let mut foreign_ids: Vec<u64> = Vec::new();
    let mut sent_qpack_enc = false;
    let mut sent_qpack_dec = false;
    let mut cursor = 0usize;
    let mut stream_count = 0usize;

    while cursor < body.len() && stream_count < 24 {
        let descriptor = body[cursor];
        cursor += 1;
        stream_count += 1;
        let stream_id = next_uni_id;
        next_uni_id += 4;

        let ty_width = width_from_bits(descriptor);
        let sid_width = width_from_bits(descriptor >> 2);
        let plan_byte = body.get(cursor).copied().unwrap_or(0x81);
        cursor = cursor.saturating_add(1).min(body.len());
        let plan = [plan_byte, (plan_byte.rotate_left(3)) | 0x01];

        match (descriptor >> 4) & 0x0f {
            0 => {
                // 0-byte immediately FIN'd stream.
                handle.push_uni(stream_id, VecDeque::from([StreamEvent::Fin]));
            }
            1 => {
                // QPACK Encoder (0x02) or Decoder (0x03) with 1/2/4/8-byte non-minimal varint
                // (at most one of each per HTTP/3 connection per RFC 9204 §4.2).
                let want_enc = (descriptor & 0x01) == 0;
                let qpack_ty = if want_enc && !sent_qpack_enc {
                    sent_qpack_enc = true;
                    Some(0x02)
                } else if !sent_qpack_dec {
                    sent_qpack_dec = true;
                    Some(0x03)
                } else if !sent_qpack_enc {
                    sent_qpack_enc = true;
                    Some(0x02)
                } else {
                    None
                };
                if let Some(qpack_ty) = qpack_ty {
                    let mut raw = BytesMut::new();
                    encode_varint_with_width(qpack_ty, ty_width, &mut raw);
                    critical_ids.push(stream_id);
                    handle.push_uni(
                        stream_id,
                        chunk_bytes_with_plan(raw.freeze(), &plan, StreamEvent::Stalled),
                    );
                } else {
                    handle.push_uni(stream_id, VecDeque::from([StreamEvent::Fin]));
                }
            }
            2 => {
                // Non-critical unknown / GREASE unidirectional stream type (>= 0x21, != 0x54).
                let raw_ty = u64::from(plan_byte).saturating_add(0x21);
                let non_crit_ty = if raw_ty == WEBTRANSPORT_UNI_TYPE {
                    0x55
                } else {
                    raw_ty
                };
                let mut raw = BytesMut::new();
                encode_varint_with_width(non_crit_ty, ty_width, &mut raw);
                let tail_len = usize::from(descriptor & 0x07).min(body.len() - cursor);
                raw.extend_from_slice(&body[cursor..cursor + tail_len]);
                cursor += tail_len;
                let term = if (plan_byte & 0x10) != 0 {
                    StreamEvent::Stalled
                } else {
                    StreamEvent::Fin
                };
                handle.push_uni(stream_id, chunk_bytes_with_plan(raw.freeze(), &plan, term));
            }
            3 => {
                // Stalled incomplete non-zero multi-byte prefix (e.g. `0x41` or `0x80 0x01`),
                // which `is_known_non_critical()` classifies as non-critical immediately.
                let prefix = if (descriptor & 1) == 0 {
                    Bytes::from_static(b"\x41")
                } else {
                    Bytes::from_static(b"\x80\x01")
                };
                handle.push_uni(
                    stream_id,
                    VecDeque::from([StreamEvent::Data(prefix), StreamEvent::Stalled]),
                );
            }
            4 => {
                // WebTransport `0x54` stream with truncated/missing session ID at EOF or Reset.
                let mut raw = BytesMut::new();
                encode_varint_with_width(WEBTRANSPORT_UNI_TYPE, ty_width, &mut raw);
                if (descriptor & 1) != 0 {
                    raw.extend_from_slice(&[0x80]); // truncated 4-byte session ID
                }
                let term = if (descriptor & 2) == 0 {
                    StreamEvent::Fin
                } else {
                    StreamEvent::Reset(Code::H3_REQUEST_CANCELLED.value())
                };
                handle.push_uni(stream_id, chunk_bytes_with_plan(raw.freeze(), &plan, term));
            }
            5 => {
                // WebTransport `0x54` stream with INVALID session ID (`raw_id % 4 != 0`:
                // server-bidi `1`, client-uni `2`, or server-uni `3`).
                let invalid_raw_id =
                    (u64::from(plan_byte) * 4 + 1 + u64::from(descriptor & 0x02)).min(MAX_VARINT);
                assert_ne!(invalid_raw_id % 4, 0);
                let mut raw = BytesMut::new();
                encode_varint_with_width(WEBTRANSPORT_UNI_TYPE, ty_width, &mut raw);
                encode_varint_with_width(invalid_raw_id, sid_width, &mut raw);
                raw.extend_from_slice(b"invalid-session-id");
                handle.push_uni(
                    stream_id,
                    chunk_bytes_with_plan(raw.freeze(), &plan, StreamEvent::Fin),
                );
            }
            6 | 7 => {
                // WebTransport `0x54` stream for a FOREIGN valid session ID (`id % 4 == 0`, `!=
                // target`).
                let foreign_raw = if target_session_raw == 0 {
                    68
                } else {
                    target_session_raw ^ 4
                };
                let mut raw = BytesMut::new();
                encode_varint_with_width(WEBTRANSPORT_UNI_TYPE, ty_width, &mut raw);
                encode_varint_with_width(foreign_raw, sid_width, &mut raw);
                let payload_len = usize::from(plan_byte & 0x0f).min(body.len() - cursor);
                raw.extend_from_slice(&body[cursor..cursor + payload_len]);
                cursor += payload_len;
                foreign_ids.push(stream_id);
                handle.push_uni(
                    stream_id,
                    chunk_bytes_with_plan(raw.freeze(), &plan, StreamEvent::Fin),
                );
            }
            8..=13 => {
                // Valid WebTransport `0x54` stream for the MATCHING session ID, including
                // 0-byte empty payload after 1-byte session ID!
                let payload_len = if (descriptor >> 4) == 8 {
                    0
                } else {
                    usize::from(plan_byte & 0x1f).min(body.len() - cursor)
                };
                let payload = Bytes::copy_from_slice(&body[cursor..cursor + payload_len]);
                cursor += payload_len;

                let mut raw = BytesMut::new();
                encode_varint_with_width(WEBTRANSPORT_UNI_TYPE, ty_width, &mut raw);
                encode_varint_with_width(target_session_raw, sid_width, &mut raw);
                raw.extend_from_slice(&payload);

                expected_matching.push_back(ExpectedWtUni { stream_id, payload });
                handle.push_uni(
                    stream_id,
                    chunk_bytes_with_plan(raw.freeze(), &plan, StreamEvent::Fin),
                );
            }
            _ => {
                // Completely arbitrary raw unidirectional stream bytes from fuzz input.
                let take = usize::from((plan_byte & 0x1f).max(1)).min(body.len() - cursor);
                let raw = Bytes::copy_from_slice(&body[cursor..cursor + take]);
                cursor += take;
                // Avoid accidentally colliding with duplicate HTTP/3 control/QPACK critical stream
                // types (`0x00`, `0x02`, `0x03`), which HTTP/3 mandates are fatal connection errors
                // (`H3_STREAM_CREATION_ERROR`) if opened twice. That path is tested in raw mode
                // below.
                let mut slice = raw.as_ref();
                if let Ok(decoded_ty) = VarInt::decode(&mut slice) {
                    let ty = decoded_ty.into_inner();
                    if matches!(ty, 0x00..=0x03 | WEBTRANSPORT_UNI_TYPE) {
                        continue;
                    }
                } else {
                    continue;
                }
                handle.push_uni(
                    stream_id,
                    chunk_bytes_with_plan(raw, &plan, StreamEvent::Fin),
                );
            }
        }
    }

    // Drain `accept_uni()` and verify FIFO delivery + exact payload preservation for every
    // non-rejected matching WebTransport stream!
    let mut accepted: Vec<(StreamId, Bytes)> = Vec::new();
    loop {
        let mut fut = std::pin::pin!(session.incoming().accept_uni());
        match drive_pinned_until_stalled(fut.as_mut(), 256) {
            Some(Ok(Some((sid, recv_stream)))) => {
                assert_eq!(sid, target_session_id);
                let recv_id = quic::RecvStream::recv_id(&recv_stream);
                let payload =
                    read_all_stream_bytes(recv_stream).expect("FIN'd matching stream must read");
                accepted.push((recv_id, payload));
            }
            Some(Ok(None)) | Some(Err(_)) | None => break,
        }
    }

    let stop_log = handle.uni_stop_sending();

    // Critical HTTP/3 streams (Control, QPACK, and unclassified critical-headroom slots)
    // must NEVER be rejected by `UniStreamAdapter`!
    for crit_id in &critical_ids {
        assert!(
            !stop_log.iter().any(|(id, _)| id == crit_id),
            "critical or unclassified-headroom stream {crit_id} received unexpected STOP_SENDING: {stop_log:?}"
        );
    }

    // Foreign WebTransport uni streams that reached the buffer (weren't evicted for buffer-full)
    // must have been rejected with `WT_SESSION_GONE` and never delivered to `session`.
    for foreign_id in &foreign_ids {
        let expected_sid = StreamId::try_from(*foreign_id).expect("valid foreign StreamId");
        assert!(
            !accepted.iter().any(|(id, _)| *id == expected_sid),
            "foreign WebTransport uni stream {foreign_id} must never be delivered to session"
        );
        assert!(
            stop_log.iter().any(|&(id, code)| {
                id == *foreign_id
                    && (code == WT_SESSION_GONE
                        || code == Code::H3_WEBTRANSPORT_BUFFERED_STREAM_REJECTED.value())
            }),
            "foreign WebTransport uni stream {foreign_id} must receive WT_SESSION_GONE or BUFFERED_STREAM_REJECTED, got {stop_log:?}"
        );
    }

    // Every matching WebTransport uni stream was either delivered with its exact payload intact
    // (including 0-byte empty payloads!) or explicitly rejected with
    // `H3_WEBTRANSPORT_BUFFERED_STREAM_REJECTED` when `max_buffered` overflowed.
    let mut delivered_count = 0usize;
    for expected in &expected_matching {
        let expected_sid = StreamId::try_from(expected.stream_id).expect("valid matching StreamId");
        let was_rejected = stop_log.iter().any(|&(id, code)| {
            id == expected.stream_id
                && code == Code::H3_WEBTRANSPORT_BUFFERED_STREAM_REJECTED.value()
        });
        let found = accepted
            .iter()
            .filter(|(id, _)| *id == expected_sid)
            .collect::<Vec<_>>();
        if was_rejected {
            assert!(
                found.is_empty(),
                "rejected WebTransport uni stream {} must not also be delivered",
                expected.stream_id
            );
        } else {
            assert_eq!(
                found.len(),
                1,
                "non-rejected matching WebTransport uni stream {} must be delivered once",
                expected.stream_id
            );
            assert_eq!(found[0].1, expected.payload);
            delivered_count += 1;
        }
    }
    assert_eq!(
        accepted.len(),
        delivered_count,
        "no extra unexpected uni streams may be delivered"
    );
}

fn check_raw_server_builder_uni_streams(data: &[u8]) {
    if data.is_empty() {
        return;
    }
    let flags = data[0];
    let rest = &data[1..];
    let enable_wt = (flags & 0x01) != 0;
    let max_buffered = usize::from((flags >> 1) & 0x07);

    let (transport, handle) = MockHandle::pair();

    // Push arbitrary raw fuzzer unidirectional streams plus an ordinary GET request.
    let mut next_uni_id = 2u64;
    let mut cursor = 0usize;
    let mut pushed_wt_when_disabled = Vec::new();

    if (flags & 0x10) != 0 {
        // Explicit `0x54` stream to verify `enable_webtransport == false` rejects with
        // `H3_STREAM_CREATION_ERROR`.
        let id = next_uni_id;
        next_uni_id += 4;
        let mut wt_raw = BytesMut::new();
        encode_varint_with_width(
            WEBTRANSPORT_UNI_TYPE,
            width_from_bits(flags >> 5),
            &mut wt_raw,
        );
        encode_varint_with_width(0, 1, &mut wt_raw);
        wt_raw.extend_from_slice(b"payload");
        if !enable_wt {
            pushed_wt_when_disabled.push(id);
        }
        handle.push_uni(
            id,
            chunk_bytes_with_plan(wt_raw.freeze(), &[0x81, 0x02], StreamEvent::Fin),
        );
    }

    while cursor < rest.len() && next_uni_id <= 66 {
        let ctrl = rest[cursor];
        cursor += 1;
        let len = usize::from(ctrl & 0x1f).min(rest.len() - cursor);
        let chunk = Bytes::copy_from_slice(&rest[cursor..cursor + len]);
        cursor += len;
        let term = match (ctrl >> 5) & 0x03 {
            0 | 1 => StreamEvent::Fin,
            2 => StreamEvent::Stalled,
            _ => StreamEvent::Reset(Code::H3_REQUEST_CANCELLED.value()),
        };
        let plan = [0x80 | ((ctrl & 0x07).max(1)), 0x03];
        handle.push_uni(next_uni_id, chunk_bytes_with_plan(chunk, &plan, term));
        next_uni_id += 4;
    }

    handle.push_bidi(
        0,
        VecDeque::from([
            StreamEvent::Data(ordinary_get_headers_frame()),
            StreamEvent::Fin,
        ]),
    );

    let outcome = drive_until_stalled(
        async {
            let mut builder = salvo_http3::server::builder();
            builder
                .send_grease(false)
                .enable_webtransport(enable_wt)
                .enable_extended_connect(enable_wt)
                .enable_datagram(enable_wt)
                .max_buffered_extension_streams(max_buffered);
            let mut conn = builder.build(transport).await.expect("server build");
            while let Some(resolver) = conn.accept().await? {
                let _ = resolver.resolve_request().await;
            }
            Ok::<_, h3::error::ConnectionError>(())
        },
        256,
    );

    // A malformed critical stream can terminate the connection before the
    // fragmented probe is classified. Only require STOP_SENDING if acceptance
    // did not end with a connection error.
    if !enable_wt && !matches!(outcome, Some(Err(_))) {
        let stops = handle.uni_stop_sending();
        for id in pushed_wt_when_disabled {
            assert!(
                stops
                    .iter()
                    .any(|&(sid, code)| sid == id && code == Code::H3_STREAM_CREATION_ERROR.value()),
                "0x54 WebTransport uni stream {id} when WebTransport is disabled must receive H3_STREAM_CREATION_ERROR, got {stops:?}"
            );
        }
    }
}

pub fn fuzz_uni_streams(data: &[u8]) {
    if data.is_empty() || data.len() > MAX_FUZZ_INPUT_LEN {
        return;
    }
    check_webtransport_session_uni_streams(data);
    check_raw_server_builder_uni_streams(data);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::XorShift64;

    #[test]
    fn replay_seed_corpus() {
        let mut seeds: Vec<Vec<u8>> = vec![vec![0x00], vec![0x10], vec![0x11, 0x00]];

        // A truncated control frame closes the connection while the 8-byte
        // WebTransport stream type is still being read.
        seeds.push(vec![0x7a, 2, 0, 0]);

        // Curated seeds covering every session ID width (0, 4, 60, 64, 68, 16380, 16384, 2^30),
        // every control stream varint width (1/2/4/8-byte `0x00`), pre-control stalled streams,
        // 0-byte empty payload after 1-byte session ID (`0x40 0x54 0x00` + FIN), non-minimal
        // 4/8-byte `0x54` stream types, QPACK `0x02`/`0x03`, foreign sessions, invalid session IDs,
        // and buffer saturation (`max_buffered = 1, 2, 64, 80`).
        for session_idx in 0..8u8 {
            for ctrl_width_bits in 0..4u8 {
                let cfg = session_idx | ((session_idx & 0x07) << 3);
                let ctrl_cfg = ctrl_width_bits | ((session_idx & 0x03) << 6);
                let mut seed = vec![
                    cfg, ctrl_cfg, // 0-byte stream
                    0x00, 0x81, // QPACK encoder 2-byte varint `0x40 0x02`
                    0x11, 0x81, // QPACK decoder 4-byte varint `0x80 0x00 0x00 0x03`
                    0x13, 0x81, // Non-critical unknown uni stream
                    0x25, 0x02, b'g', b'r', b'e', b'a', b's',
                    // Stalled non-zero multi-byte prefix `0x41`
                    0x30, 0x01, // Truncated `0x54` missing session ID
                    0x41, 0x81, // Invalid session ID (`raw_id % 4 != 0`)
                    0x56, 0x81, // Foreign session ID
                    0x6a, 0x81, b'f',
                    // Matching session ID with EMPTY 0-byte payload (split 1 byte at a time!)
                    0x80, 0x81,
                    // Matching session ID with non-minimal 8-byte `0x54` & 8-byte session ID +
                    // payload
                    0x9f, 0x83, b'h', b'e', b'l', b'l', b'o',
                ];
                seeds.push(seed.clone());
                // Also flip bit 0 & bit 4 to exercise `enable_webtransport = false` rejection.
                seed[0] ^= 0x10;
                seeds.push(seed);
            }
        }

        // Raw adversarial HTTP/3 uni streams: duplicate control stream (`0x00`), truncated varints,
        // push streams (`0x01`), 8-byte max varints (`0xff...`), and early-rejected connects that
        // leave unaccepted streams queued on teardown.
        seeds.push(vec![0x10, 0x02, 0x00, 0x00, 0x03, 0x40, 0x54, 0x00]);
        seeds.push(vec![
            0x11, 0x02, 0x01, 0x00, 0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        ]);
        seeds.push(vec![0x01, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40]);

        let mut rng = XorShift64::new(0x0054_9000_2026_0002);
        for len in (3..=384).step_by(5) {
            seeds.push(rng.next_bytes(len));
        }

        for seed in &seeds {
            fuzz_uni_streams(seed);
        }
    }

    #[test]
    fn unaccepted_queued_streams_do_not_leak_transport_state() {
        let observer = {
            let (conn, handle) = MockHandle::pair();
            let observer = handle.state_observer();
            handle.push_uni(
                2,
                VecDeque::from([StreamEvent::Data(Bytes::from_static(b"unaccepted-uni"))]),
            );
            handle.push_bidi(
                0,
                VecDeque::from([StreamEvent::Data(Bytes::from_static(b"unaccepted-bidi"))]),
            );
            assert!(observer.is_alive());
            drop(conn);
            drop(handle);
            observer
        };
        assert!(
            !observer.is_alive(),
            "queued unaccepted MockStreams must not retain TransportState in an Arc cycle"
        );
    }
}
