#![forbid(unsafe_code)]
#![cfg_attr(not(test), no_main)]

mod common;

use std::collections::VecDeque;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use common::{
    StreamEvent, chunk_bytes_with_plan, drive_until_stalled, encode_h3_data_frame,
    encode_varint_with_width, establish_webtransport_session,
};
use h3::error::{Code, StreamError};
use h3::proto::varint::VarInt;
use salvo_http3::webtransport::server::{
    CLOSE_WEBTRANSPORT_SESSION_TYPE, DRAIN_WEBTRANSPORT_SESSION_TYPE, MAX_CLOSE_REASON_BYTES,
    SessionClose,
};

const MAX_FUZZ_INPUT_LEN: usize = 16_384;

libfuzzer_sys::fuzz_target!(|data: &[u8]| fuzz_capsules(data));

fn terminal_from_flag(flags: u8) -> StreamEvent {
    match flags & 0x07 {
        0..=4 => StreamEvent::Fin,
        5 => StreamEvent::Stalled,
        6 => StreamEvent::Reset(Code::H3_REQUEST_CANCELLED.value()),
        _ => StreamEvent::ConnError(Code::H3_INTERNAL_ERROR.value()),
    }
}

fn split_into_data_frames(
    mut payload: Bytes,
    plan: &[u8],
    allow_empty_data_frames: bool,
    terminal: StreamEvent,
) -> VecDeque<StreamEvent> {
    let mut events = VecDeque::new();
    let mut idx = 0usize;

    if allow_empty_data_frames
        && payload.is_empty()
        && plan.first().is_some_and(|&b| (b & 0x40) != 0)
    {
        events.push_back(StreamEvent::Data(encode_h3_data_frame(Bytes::new())));
    }

    while !payload.is_empty() && events.len() < 96 {
        let ctrl = plan.get(idx % plan.len().max(1)).copied().unwrap_or(7);
        idx = idx.wrapping_add(1);
        if (ctrl & 0x80) != 0 {
            events.push_back(StreamEvent::PendingOnce);
        }
        let chunk_len = if allow_empty_data_frames && (ctrl & 0x3f) == 0 {
            0
        } else {
            usize::from((ctrl & 0x3f).max(1)).min(payload.len())
        };
        let frame_bytes = encode_h3_data_frame(payload.split_to(chunk_len));
        if (ctrl & 0x40) != 0 && frame_bytes.len() > 1 {
            let mid = 1 + (usize::from(ctrl) % (frame_bytes.len() - 1));
            events.push_back(StreamEvent::Data(frame_bytes.slice(..mid)));
            events.push_back(StreamEvent::PendingOnce);
            events.push_back(StreamEvent::Data(frame_bytes.slice(mid..)));
        } else {
            events.push_back(StreamEvent::Data(frame_bytes));
        }
    }
    if !payload.is_empty() {
        events.push_back(StreamEvent::Data(encode_h3_data_frame(payload)));
    }
    events.push_back(terminal);
    events
}

struct ExpectedCapsules {
    valid: bool,
    saw_drain: bool,
    close: Option<(u32, String)>,
}

fn build_structured_capsule_stream(spec: &[u8]) -> (Bytes, ExpectedCapsules) {
    let mut wire = BytesMut::new();
    let mut valid = true;
    let mut saw_drain = false;
    let mut close: Option<(u32, String)> = None;
    let mut after_close = false;

    let mut cursor = 0usize;
    let mut count = 0usize;
    while cursor < spec.len() && count < 12 {
        let tag = spec[cursor];
        cursor += 1;
        count += 1;
        let type_width = match (tag >> 4) & 0x03 {
            0 => 1,
            1 => 2,
            2 => 4,
            _ => 8,
        };
        let len_width = match (tag >> 6) & 0x03 {
            0 => 1,
            1 => 2,
            2 => 4,
            _ => 8,
        };

        if after_close {
            // Any byte after CLOSE_WEBTRANSPORT_SESSION invalidates the capsule stream.
            wire.put_u8(tag);
            valid = false;
            close = None;
            break;
        }

        match tag & 0x07 {
            0 | 1 => {
                // Valid DRAIN_WEBTRANSPORT_SESSION (0x78ae, length 0).
                encode_varint_with_width(DRAIN_WEBTRANSPORT_SESSION_TYPE, type_width, &mut wire);
                encode_varint_with_width(0, len_width, &mut wire);
                if valid {
                    saw_drain = true;
                }
            }
            2 => {
                // Malformed non-empty DRAIN_WEBTRANSPORT_SESSION.
                encode_varint_with_width(DRAIN_WEBTRANSPORT_SESSION_TYPE, type_width, &mut wire);
                encode_varint_with_width(1, len_width, &mut wire);
                wire.put_u8(0xaa);
                valid = false;
            }
            3 | 4 => {
                // Valid CLOSE_WEBTRANSPORT_SESSION (0x2843, 4-byte code + valid UTF-8 reason <=
                // 1024).
                let mut code_bytes = [0u8; 4];
                for dst in &mut code_bytes {
                    *dst = spec.get(cursor).copied().unwrap_or(0);
                    cursor = cursor.saturating_add(1).min(spec.len());
                }
                let code = u32::from_be_bytes(code_bytes);
                let requested_len = spec
                    .get(cursor)
                    .copied()
                    .map_or(0, usize::from)
                    .saturating_mul(5)
                    .min(MAX_CLOSE_REASON_BYTES);
                cursor = cursor.saturating_add(1).min(spec.len());
                let raw_slice = &spec[cursor..spec.len().min(cursor + requested_len)];
                cursor = (cursor + raw_slice.len()).min(spec.len());
                let mut reason = String::from_utf8_lossy(raw_slice).into_owned();
                while reason.len() > MAX_CLOSE_REASON_BYTES {
                    reason.pop();
                }

                encode_varint_with_width(CLOSE_WEBTRANSPORT_SESSION_TYPE, type_width, &mut wire);
                encode_varint_with_width(4 + reason.len() as u64, len_width, &mut wire);
                wire.put_u32(code);
                wire.put_slice(reason.as_bytes());
                if valid {
                    close = Some((code, reason));
                }
                after_close = true;
            }
            5 => {
                // Malformed CLOSE_WEBTRANSPORT_SESSION: too short (< 4), oversized (> 1028), or
                // invalid UTF-8.
                let variant = spec.get(cursor).copied().unwrap_or(0);
                encode_varint_with_width(CLOSE_WEBTRANSPORT_SESSION_TYPE, type_width, &mut wire);
                match variant % 3 {
                    0 => {
                        let short_len = u64::from(variant % 4);
                        encode_varint_with_width(short_len, len_width, &mut wire);
                        for i in 0..short_len {
                            wire.put_u8(i as u8);
                        }
                    }
                    1 => {
                        let over = 4 + MAX_CLOSE_REASON_BYTES as u64 + 1 + u64::from(variant);
                        encode_varint_with_width(over, len_width, &mut wire);
                    }
                    _ => {
                        encode_varint_with_width(6, len_width, &mut wire);
                        wire.put_u32(0x1234_5678);
                        wire.put_slice(&[0xff, 0xfe]);
                    }
                }
                valid = false;
                break;
            }
            6 => {
                // Unknown capsule type (must be skipped cleanly by RFC 9297 §3.2).
                let raw_ty = u64::from(spec.get(cursor).copied().unwrap_or(0x21)) | 0x100;
                cursor = cursor.saturating_add(1).min(spec.len());
                let ty = if raw_ty == DRAIN_WEBTRANSPORT_SESSION_TYPE
                    || raw_ty == CLOSE_WEBTRANSPORT_SESSION_TYPE
                {
                    0x5555
                } else {
                    raw_ty
                };
                let len = usize::from(spec.get(cursor).copied().unwrap_or(0) & 0x3f);
                cursor = cursor.saturating_add(1).min(spec.len());
                encode_varint_with_width(ty, type_width, &mut wire);
                encode_varint_with_width(len as u64, len_width, &mut wire);
                for idx in 0..len {
                    let b = spec.get(cursor + idx).copied().unwrap_or(idx as u8);
                    wire.put_u8(b);
                }
                cursor = (cursor + len).min(spec.len());
            }
            _ => {
                // Truncated mid-varint or mid-payload capsule at EOF.
                let sub = spec.get(cursor).copied().unwrap_or(0);
                if sub & 1 == 0 {
                    wire.put_u8(0x80);
                    wire.put_u8(0x00);
                } else {
                    encode_varint_with_width(0x3333, type_width, &mut wire);
                    encode_varint_with_width(32, len_width, &mut wire);
                    wire.put_slice(b"short");
                }
                valid = false;
                break;
            }
        }
    }

    (
        wire.freeze(),
        ExpectedCapsules {
            valid,
            saw_drain,
            close,
        },
    )
}

fn check_mode_a_raw_capsule_bytes(flags: u8, plan: &[u8], body: &[u8]) {
    let concat_first = (flags & 0x08) != 0;
    let terminal = terminal_from_flag(flags >> 1);
    let events = split_into_data_frames(Bytes::copy_from_slice(body), plan, true, terminal.clone());

    let Some((session, _handle)) = establish_webtransport_session(0, 8, concat_first, events)
    else {
        return;
    };

    if (flags & 0x20) != 0 {
        let _ = drive_until_stalled(session.draining(), 256);
    }

    let closed = drive_until_stalled(session.closed(), 256);
    if let Some((_, ref reason)) = session.last_close_capsule() {
        assert!(reason.len() <= MAX_CLOSE_REASON_BYTES);
        assert_eq!(closed, Some(SessionClose::EndOfStream));
    }
    if closed == Some(SessionClose::StreamError) {
        assert!(session.last_close_capsule().is_none());
    }
    if matches!(terminal, StreamEvent::Stalled) && closed.is_none() {
        // Exercise local abort when the peer leaves the CONNECT stream open.
        session.close();
        assert_eq!(
            drive_until_stalled(session.closed(), 32),
            Some(SessionClose::Local)
        );
    }
    let _ = session.split();
}

fn check_mode_a_structured_and_outbound(flags: u8, plan: &[u8], body: &[u8]) {
    let (wire, expected) = build_structured_capsule_stream(body);
    let concat_first = (flags & 0x10) != 0;
    let events = split_into_data_frames(wire, plan, false, StreamEvent::Fin);

    let (session, _handle) = establish_webtransport_session(4, 8, concat_first, events)
        .expect("valid CONNECT handshake must succeed");

    let draining_observed = drive_until_stalled(session.draining(), 256)
        .expect("FIN-terminated CONNECT stream must resolve draining()");
    let close_outcome = drive_until_stalled(session.closed(), 256)
        .expect("FIN-terminated CONNECT stream must resolve closed()");

    if expected.valid {
        assert_eq!(close_outcome, SessionClose::EndOfStream);
        assert_eq!(draining_observed, expected.saw_drain);
        assert_eq!(session.is_draining(), expected.saw_drain);
        assert_eq!(session.last_close_capsule(), expected.close);
    } else {
        assert_eq!(close_outcome, SessionClose::StreamError);
        assert_eq!(session.last_close_capsule(), None);
    }

    // Once closed, outbound capsule writes and stream opens must reject cleanly.
    assert!(
        drive_until_stalled(session.drain_session(), 16)
            .expect("closed session drain_session must finish")
            .is_err()
    );
    assert!(
        drive_until_stalled(session.close_session(0, ""), 16)
            .expect("closed session close_session must finish")
            .is_err()
    );

    // Exercise outbound `drain_session` + `close_session` round-trip on an open session.
    let (outbound_session, outbound_handle) =
        establish_webtransport_session(8, 4, false, VecDeque::from([StreamEvent::Stalled]))
            .expect("open CONNECT handshake must succeed");

    // Oversized outbound close reason (> 1024 bytes) must fail with H3_MESSAGE_ERROR
    // without terminating the open session.
    let oversized = "r".repeat(MAX_CLOSE_REASON_BYTES + 1 + usize::from(flags & 0x0f));
    assert!(matches!(
        drive_until_stalled(outbound_session.close_session(9, &oversized), 16),
        Some(Err(StreamError::StreamError {
            code: Code::H3_MESSAGE_ERROR,
            ..
        }))
    ));
    assert!(drive_until_stalled(outbound_session.closed(), 4).is_none());

    let send_drain = (flags & 0x40) != 0;
    if send_drain {
        drive_until_stalled(outbound_session.drain_session(), 32)
            .expect("outbound drain_session poll")
            .expect("outbound drain_session must succeed");
        assert!(outbound_session.is_draining());
        assert_eq!(
            drive_until_stalled(outbound_session.draining(), 8),
            Some(true)
        );
    }

    let mut code_bytes = [0u8; 4];
    for (i, dst) in code_bytes.iter_mut().enumerate() {
        *dst = body.get(i).copied().unwrap_or(flags);
    }
    let out_code = u32::from_be_bytes(code_bytes);
    let max_take = body.len().min(MAX_CLOSE_REASON_BYTES);
    let mut out_reason = String::from_utf8_lossy(&body[..max_take]).into_owned();
    while out_reason.len() > MAX_CLOSE_REASON_BYTES {
        out_reason.pop();
    }

    drive_until_stalled(outbound_session.close_session(out_code, &out_reason), 32)
        .expect("outbound close_session poll")
        .expect("outbound close_session must succeed");
    assert_eq!(
        drive_until_stalled(outbound_session.closed(), 16),
        Some(SessionClose::Local)
    );

    // Extract the HTTP/3 DATA frames sent by `outbound_session` ( after its 200 OK HEADERS )
    // and feed them back into a peer-receiving `WebTransportSession` to verify wire round-trip.
    let sent = outbound_handle
        .sent_stream(8)
        .expect("CONNECT response bytes recorded");
    assert!(sent.finished);
    assert!(sent.reset_code.is_none());

    let mut wire_out = sent.bytes.freeze();
    let mut extracted_capsules = BytesMut::new();
    while wire_out.has_remaining() {
        let frame_ty = VarInt::decode(&mut wire_out)
            .expect("valid outbound HTTP/3 frame type")
            .into_inner();
        let frame_len = VarInt::decode(&mut wire_out)
            .expect("valid outbound HTTP/3 frame length")
            .into_inner() as usize;
        let payload = wire_out.copy_to_bytes(frame_len);
        if frame_ty == 0x00 {
            extracted_capsules.extend_from_slice(&payload);
        }
    }

    let verify_events =
        split_into_data_frames(extracted_capsules.freeze(), plan, false, StreamEvent::Fin);
    let (verify_session, _) = establish_webtransport_session(12, 4, false, verify_events)
        .expect("verify session handshake");
    assert_eq!(
        drive_until_stalled(verify_session.closed(), 256),
        Some(SessionClose::EndOfStream)
    );
    assert_eq!(verify_session.is_draining(), send_drain);
    assert_eq!(
        verify_session.last_close_capsule(),
        Some((out_code, out_reason))
    );
}

fn check_mode_b_raw_post_headers_bytes(flags: u8, plan: &[u8], body: &[u8]) {
    let concat_first = (flags & 0x08) != 0;
    let terminal = terminal_from_flag(flags >> 4);
    let events = chunk_bytes_with_plan(Bytes::copy_from_slice(body), plan, terminal);

    let Some((session, _handle)) = establish_webtransport_session(0, 8, concat_first, events)
    else {
        return;
    };

    let _ = drive_until_stalled(session.draining(), 256);
    let closed = drive_until_stalled(session.closed(), 256);
    if let Some((_, ref reason)) = session.last_close_capsule() {
        assert!(reason.len() <= MAX_CLOSE_REASON_BYTES);
        assert_eq!(closed, Some(SessionClose::EndOfStream));
    }
    if closed.is_none() {
        session.close();
        assert_eq!(
            drive_until_stalled(session.closed(), 32),
            Some(SessionClose::Local)
        );
    }
    let _ = session.split();
}

pub fn fuzz_capsules(data: &[u8]) {
    if data.is_empty() || data.len() > MAX_FUZZ_INPUT_LEN {
        return;
    }

    let mode = data[0];
    let rest = &data[1..];
    let plan_len = rest.len().min(1 + usize::from(mode & 0x07));
    let (plan, body) = rest.split_at(plan_len);

    // Mode A: valid HTTP/3 DATA frames carrying arbitrary & structured capsules across chunk
    // splits.
    check_mode_a_raw_capsule_bytes(mode, plan, body);
    if (mode & 0x01) == 0 || body.len() <= 2_048 {
        check_mode_a_structured_and_outbound(mode, plan, body);
    }

    // Mode B: raw arbitrary post-HEADERS bytes on the WebTransport CONNECT stream.
    check_mode_b_raw_post_headers_bytes(mode, plan, body);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::XorShift64;

    fn encode_capsule(capsule_type: u64, payload: &[u8]) -> Vec<u8> {
        let mut buf = BytesMut::new();
        VarInt::try_from(capsule_type)
            .expect("valid capsule type")
            .encode(&mut buf);
        VarInt::try_from(payload.len())
            .expect("valid capsule len")
            .encode(&mut buf);
        buf.put_slice(payload);
        buf.to_vec()
    }

    #[test]
    fn replay_seed_corpus() {
        let mut seeds: Vec<Vec<u8>> = vec![
            vec![0x00],
            vec![0xff],
            // Empty CONNECT body + FIN in 1-byte chunks.
            vec![0x40, 0x01],
        ];

        let drain = encode_capsule(DRAIN_WEBTRANSPORT_SESSION_TYPE, &[]);
        let mut close_empty_reason = Vec::new();
        close_empty_reason.extend_from_slice(&0u32.to_be_bytes());
        let close_min = encode_capsule(CLOSE_WEBTRANSPORT_SESSION_TYPE, &close_empty_reason);

        // Max 1024-byte multi-byte UTF-8 reason split byte-by-byte (`plan = [0x81]`).
        let utf8_unit = "🦀"; // 4 bytes
        let max_utf8_reason = utf8_unit.repeat(MAX_CLOSE_REASON_BYTES / utf8_unit.len());
        assert_eq!(max_utf8_reason.len(), MAX_CLOSE_REASON_BYTES);
        let mut close_max_payload = Vec::with_capacity(4 + MAX_CLOSE_REASON_BYTES);
        close_max_payload.extend_from_slice(&0xdead_beef_u32.to_be_bytes());
        close_max_payload.extend_from_slice(max_utf8_reason.as_bytes());
        let close_max = encode_capsule(CLOSE_WEBTRANSPORT_SESSION_TYPE, &close_max_payload);

        // Oversized 1025-byte reason.
        let mut close_over_payload = close_max_payload.clone();
        close_over_payload.push(b'!');
        let close_over = encode_capsule(CLOSE_WEBTRANSPORT_SESSION_TYPE, &close_over_payload);

        // Too-short CLOSE (< 4 bytes), invalid UTF-8 CLOSE, non-empty DRAIN, trailing byte after
        // CLOSE.
        let close_short = encode_capsule(CLOSE_WEBTRANSPORT_SESSION_TYPE, &[1, 2, 3]);
        let close_bad_utf8 =
            encode_capsule(CLOSE_WEBTRANSPORT_SESSION_TYPE, &[0, 0, 0, 7, 0xff, 0xfe]);
        let drain_non_empty = encode_capsule(DRAIN_WEBTRANSPORT_SESSION_TYPE, &[0x00]);
        let mut close_trailing = close_min.clone();
        close_trailing.push(0x00);

        // Unknown capsules + DRAIN + CLOSE sequence.
        let mut full_valid = encode_capsule(0x1234, b"unknown-before-drain");
        full_valid.extend_from_slice(&drain);
        full_valid.extend_from_slice(&encode_capsule(0x21, &[]));
        full_valid.extend_from_slice(&close_max);

        // Non-minimal 8-byte varint encodings for DRAIN and CLOSE.
        let mut non_minimal = BytesMut::new();
        encode_varint_with_width(DRAIN_WEBTRANSPORT_SESSION_TYPE, 8, &mut non_minimal);
        encode_varint_with_width(0, 8, &mut non_minimal);
        encode_varint_with_width(CLOSE_WEBTRANSPORT_SESSION_TYPE, 8, &mut non_minimal);
        encode_varint_with_width(6, 8, &mut non_minimal);
        non_minimal.put_u32(42);
        non_minimal.put_slice(b"ok");

        // Truncated mid-varint and mid-payload capsules.
        let truncated_varint = vec![0x80, 0x00];
        let mut truncated_payload = Vec::new();
        let mut hdr = BytesMut::new();
        encode_varint_with_width(0x7777, 4, &mut hdr);
        encode_varint_with_width(500, 4, &mut hdr);
        truncated_payload.extend_from_slice(&hdr);
        truncated_payload.extend_from_slice(b"truncated-eof");

        // Mode B adversarial HTTP/3 post-HEADERS bytes: SETTINGS frame on request stream,
        // unexpected HTTP/3 frame types, truncated DATA frame header, duplicate HEADERS.
        let h3_settings_on_bidi = vec![0x04, 0x00];
        let h3_truncated_data = vec![0x00, 0x40, 0x20, 0xaa, 0xbb];
        let h3_unknown_grease_frame = vec![0x21, 0x03, 0x01, 0x02, 0x03];

        for raw in [
            drain,
            close_min,
            close_max,
            close_over,
            close_short,
            close_bad_utf8,
            drain_non_empty,
            close_trailing,
            full_valid,
            non_minimal.to_vec(),
            truncated_varint,
            truncated_payload,
            h3_settings_on_bidi,
            h3_truncated_data,
            h3_unknown_grease_frame,
        ] {
            for (mode, step) in [(0x00u8, 0x81u8), (0x49u8, 0xc3u8), (0x2au8, 0x07u8)] {
                let mut seed = Vec::with_capacity(2 + raw.len());
                seed.push(mode);
                seed.push(step);
                seed.extend_from_slice(&raw);
                seeds.push(seed);
            }
        }

        // Deterministic pseudo-random fuzz inputs covering all mode bits & chunk plans.
        let mut rng = XorShift64::new(0x2843_78ae_2026_0001);
        for len in (1..=384).step_by(7) {
            seeds.push(rng.next_bytes(len));
        }

        for seed in &seeds {
            fuzz_capsules(seed);
        }
    }
}
