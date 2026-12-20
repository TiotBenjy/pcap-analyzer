//! Tests of the WebSocket handshake reader and frame decoder.

use netsift_fixtures::mqtt_ws::ws;
use proptest::prelude::*;

use super::*;

/// What a decoder reports, owned.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Ev {
    Data(Opcode, bool, Vec<u8>),
    End(Opcode, bool),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close(Option<u16>, Vec<u8>),
    Error(FrameError),
}

/// Decodes `chunks` one after the other; consecutive data bytes of a message are merged.
fn decode(d: &mut Decoder, chunks: &[&[u8]]) -> Vec<Ev> {
    let mut out: Vec<Ev> = Vec::new();
    for c in chunks {
        d.feed(c, &mut |e| match e {
            Event::Data {
                kind,
                compressed,
                bytes,
            } => match out.last_mut() {
                Some(Ev::Data(k, c, v)) if *k == kind && *c == compressed => {
                    v.extend_from_slice(bytes);
                }
                _ => out.push(Ev::Data(kind, compressed, bytes.to_vec())),
            },
            Event::MessageEnd { kind, compressed } => out.push(Ev::End(kind, compressed)),
            Event::Ping(p) => out.push(Ev::Ping(p.to_vec())),
            Event::Pong(p) => out.push(Ev::Pong(p.to_vec())),
            Event::Close { code, reason } => out.push(Ev::Close(code, reason.to_vec())),
            Event::Error(e) => out.push(Ev::Error(e)),
        });
    }
    out
}

const KEY: Option<[u8; 4]> = Some([0x37, 0xfa, 0x21, 0x3d]);

#[test]
fn masked_and_unmasked_messages() {
    let mut stream = ws::binary(KEY, b"hello");
    stream.extend(ws::binary(None, b"world"));
    let mut d = Decoder::new(false);
    let ev = decode(&mut d, &[&stream]);
    assert_eq!(
        ev,
        [
            Ev::Data(Opcode::Binary, false, b"hello".to_vec()),
            Ev::End(Opcode::Binary, false),
            Ev::Data(Opcode::Binary, false, b"world".to_vec()),
            Ev::End(Opcode::Binary, false),
        ]
    );
    assert_eq!((d.frames(), d.masked()), (2, 1));
}

#[test]
fn rfc_examples() {
    // RFC 6455 section 5.7: unmasked and masked "Hello", fragmented text, ping.
    let mut d = Decoder::new(false);
    let ev = decode(
        &mut d,
        &[
            &[0x81, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f],
            &[
                0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58,
            ],
            &[0x01, 0x03, 0x48, 0x65, 0x6c],
            &[0x80, 0x02, 0x6c, 0x6f],
            &[0x89, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f],
        ],
    );
    assert_eq!(
        ev,
        [
            Ev::Data(Opcode::Text, false, b"Hello".to_vec()),
            Ev::End(Opcode::Text, false),
            Ev::Data(Opcode::Text, false, b"Hello".to_vec()),
            Ev::End(Opcode::Text, false),
            Ev::Data(Opcode::Text, false, b"Hello".to_vec()),
            Ev::End(Opcode::Text, false),
            Ev::Ping(b"Hello".to_vec()),
        ]
    );
}

#[test]
fn fragmented_with_control_inside() {
    let mut s = ws::frame(false, false, ws::BINARY, KEY, b"ab");
    s.extend(ws::frame(true, false, ws::PING, KEY, b"x"));
    s.extend(ws::frame(false, false, ws::CONTINUATION, KEY, b"cd"));
    s.extend(ws::frame(true, false, ws::PONG, None, b""));
    s.extend(ws::frame(true, false, ws::CONTINUATION, KEY, b"ef"));
    s.extend(ws::close(KEY, 1000, "bye"));
    let mut d = Decoder::new(false);
    let ev = decode(&mut d, &[&s]);
    assert_eq!(
        ev,
        [
            Ev::Data(Opcode::Binary, false, b"ab".to_vec()),
            Ev::Ping(b"x".to_vec()),
            Ev::Data(Opcode::Binary, false, b"cd".to_vec()),
            Ev::Pong(Vec::new()),
            Ev::Data(Opcode::Binary, false, b"ef".to_vec()),
            Ev::End(Opcode::Binary, false),
            Ev::Close(Some(1000), b"bye".to_vec()),
        ]
    );
}

#[test]
fn every_cut_point_gives_the_same_events() {
    let mut s = ws::frame(false, false, ws::BINARY, KEY, &[7u8; 300]);
    s.extend(ws::frame(true, false, ws::PING, KEY, b"hb"));
    s.extend(ws::frame(
        true,
        false,
        ws::CONTINUATION,
        KEY,
        &vec![9u8; 70_000],
    ));
    s.extend(ws::close(None, 1001, ""));
    let whole = decode(&mut Decoder::new(false), &[&s]);
    for cut in [
        1,
        2,
        3,
        4,
        5,
        6,
        7,
        8,
        9,
        13,
        14,
        299,
        306,
        320,
        321,
        70_000,
        s.len() - 1,
    ] {
        let (a, b) = s.split_at(cut);
        assert_eq!(
            decode(&mut Decoder::new(false), &[a, b]),
            whole,
            "cut {cut}"
        );
    }
    let bytes: Vec<&[u8]> = s.chunks(1).collect();
    assert_eq!(decode(&mut Decoder::new(false), &bytes), whole);
    assert_eq!(
        whole.first(),
        Some(&Ev::Data(Opcode::Binary, false, vec![7u8; 300]))
    );
}

#[test]
fn extended_lengths() {
    for n in [125usize, 126, 65_535, 65_536, 200_000] {
        let payload: Vec<u8> = (0..n).map(|i| u8::try_from(i % 251).unwrap()).collect();
        let ev = decode(&mut Decoder::new(false), &[&ws::binary(KEY, &payload)]);
        assert_eq!(
            ev,
            [
                Ev::Data(Opcode::Binary, false, payload),
                Ev::End(Opcode::Binary, false)
            ]
        );
    }
}

#[test]
fn compressed_messages_need_the_extension() {
    let s = ws::frame(true, true, ws::BINARY, KEY, b"zz");
    assert_eq!(
        decode(&mut Decoder::new(true), &[&s]),
        [
            Ev::Data(Opcode::Binary, true, b"zz".to_vec()),
            Ev::End(Opcode::Binary, true)
        ]
    );
    let mut d = Decoder::new(false);
    assert_eq!(decode(&mut d, &[&s]), [Ev::Error(FrameError::ReservedBits)]);
    assert!(d.is_dead());
}

#[test]
fn invalid_frames_stop_the_decoder() {
    let cases: Vec<(Vec<u8>, FrameError)> = vec![
        (vec![0x83, 0x00], FrameError::ReservedOpcode(3)),
        (vec![0x8B, 0x00], FrameError::ReservedOpcode(11)),
        (vec![0xA2, 0x00], FrameError::ReservedBits),
        (vec![0x92, 0x00], FrameError::ReservedBits),
        (vec![0x80, 0x00], FrameError::UnexpectedContinuation),
        (vec![0x09, 0x00], FrameError::FragmentedControl),
        (vec![0x89, 0x7E, 0x00, 0x7E], FrameError::ControlTooLong),
        (vec![0xC9, 0x00], FrameError::ReservedBits),
        (
            vec![0x82, 0x7F, 0x80, 0, 0, 0, 0, 0, 0, 0],
            FrameError::LengthTooLarge,
        ),
    ];
    for (bytes, err) in cases {
        let mut d = Decoder::new(true);
        let mut s = bytes.clone();
        s.extend(ws::binary(None, b"after"));
        assert_eq!(decode(&mut d, &[&s]), [Ev::Error(err)], "{bytes:02x?}");
        assert!(d.is_dead());
    }
    // A new message inside another.
    let mut s = ws::frame(false, false, ws::BINARY, None, b"a");
    s.extend(ws::frame(true, false, ws::TEXT, None, b"b"));
    let ev = decode(&mut Decoder::new(false), &[&s]);
    assert_eq!(ev.last(), Some(&Ev::Error(FrameError::InterleavedMessage)));
    // RSV1 on a continuation.
    let mut s = ws::frame(false, true, ws::BINARY, None, b"a");
    s.extend(ws::frame(true, true, ws::CONTINUATION, None, b"b"));
    let ev = decode(&mut Decoder::new(true), &[&s]);
    assert_eq!(ev.last(), Some(&Ev::Error(FrameError::ReservedBits)));
}

#[test]
fn close_without_or_with_short_payload() {
    let ev = decode(
        &mut Decoder::new(false),
        &[&[0x88, 0x00], &[0x88, 0x01, 0x03]],
    );
    assert_eq!(
        ev,
        [Ev::Close(None, Vec::new()), Ev::Close(None, Vec::new())]
    );
}

#[test]
fn a_huge_announced_length_allocates_nothing() {
    // 2^62 bytes announced, a few received: the scratch buffer stays bounded.
    let mut s = vec![0x82, 0xFF, 0x40, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4];
    s.extend([0u8; 10_000]);
    let mut d = Decoder::new(false);
    let ev = decode(&mut d, &[&s]);
    assert_eq!(ev.len(), 1);
    assert!(d.scratch.capacity() <= CHUNK);
    assert!(d.in_message());
}

#[test]
fn upgrade_request() {
    let raw = ws::request(
        "/mqtt?x=1",
        "broker.lan:9001",
        &["mqtt", "mqttv3.1"],
        Some("permessage-deflate; client_max_window_bits, x-webkit-deflate-frame"),
    );
    let mut with_frames = raw.clone();
    with_frames.extend([0x82, 0x00]);
    let Head::Complete(req, len) = request_head(&with_frames) else {
        panic!("complete head expected");
    };
    assert_eq!(len, raw.len());
    assert_eq!(req.path, "/mqtt?x=1");
    assert_eq!(req.host.as_deref(), Some("broker.lan:9001"));
    assert!(req.websocket);
    assert_eq!(req.protocols, ["mqtt", "mqttv3.1"]);
    assert_eq!(
        req.extensions,
        ["permessage-deflate", "x-webkit-deflate-frame"]
    );
    for cut in 0..raw.len() {
        assert!(
            matches!(request_head(&raw[..cut]), Head::Incomplete),
            "cut {cut}"
        );
    }
}

#[test]
fn upgrade_request_rejects() {
    assert_eq!(request_head(b"POST / HTTP/1.1\r\n\r\n"), Head::Invalid);
    assert_eq!(request_head(b"GET / HTTP/2\r\n\r\n"), Head::Invalid);
    assert_eq!(request_head(b"GET /\r\n\r\n"), Head::Invalid);
    assert_eq!(request_head(b"\x10\x0c"), Head::Invalid);
    assert_eq!(request_head(b"GE"), Head::Incomplete);
    let mut long = b"GET / HTTP/1.1\r\nX: ".to_vec();
    long.extend(vec![b'a'; MAX_HEAD]);
    assert_eq!(request_head(&long), Head::Invalid);
    // An ordinary request: complete, without Upgrade.
    let Head::Complete(req, _) = request_head(b"GET /index.html HTTP/1.1\nHost: a\n\n") else {
        panic!("complete head expected");
    };
    assert!(!req.websocket);
}

#[test]
fn bounded_values() {
    let path = format!("/{}", "é".repeat(MAX_PATH));
    let mut raw = format!("GET {path} HTTP/1.1\r\nUpgrade: WebSocket\r\nSec-WebSocket-Protocol: ")
        .into_bytes();
    let protos: Vec<String> = (0..40).map(|i| format!("p{i}")).collect();
    raw.extend(protos.join(",").as_bytes());
    raw.extend(b"\r\n\r\n");
    let Head::Complete(req, _) = request_head(&raw) else {
        panic!("complete head expected");
    };
    assert!(req.path.len() <= MAX_PATH);
    assert!(req.websocket);
    assert_eq!(req.protocols.len(), MAX_TOKENS);
}

#[test]
fn upgrade_response() {
    let raw = ws::response(
        Some("mqtt"),
        Some("permessage-deflate; server_no_context_takeover"),
    );
    let Head::Complete(resp, len) = response_head(&raw) else {
        panic!("complete head expected");
    };
    assert_eq!(len, raw.len());
    assert!(resp.accepted());
    assert!(resp.deflate());
    assert_eq!(resp.protocol.as_deref(), Some("mqtt"));
    let Head::Complete(resp, _) = response_head(b"HTTP/1.1 403 Forbidden\r\n\r\n") else {
        panic!("complete head expected");
    };
    assert!(!resp.accepted());
    assert_eq!(response_head(b"HTTP/1.1 10 X\r\n\r\n"), Head::Invalid);
    assert_eq!(response_head(b"HTTP/1"), Head::Incomplete);
    assert_eq!(response_head(b"\x20\x02\x00\x00"), Head::Invalid);
}

proptest! {
    #[test]
    fn never_panics(data in proptest::collection::vec(any::<u8>(), 0..512), rsv1 in any::<bool>(), cut in 0usize..512) {
        let cut = cut.min(data.len());
        let (a, b) = data.split_at(cut);
        let mut d = Decoder::new(rsv1);
        let _ = decode(&mut d, &[a, b]);
        let _ = request_head(&data);
        let _ = response_head(&data);
    }
}

#[test]
fn aligned_segments_are_whole_frames_starting_a_message() {
    let mut s = ws::binary(KEY, b"\x30\x05\x00\x01ab");
    s.extend(ws::frame(true, false, ws::PING, KEY, b"x"));
    s.extend(ws::frame(false, false, ws::BINARY, KEY, b"cd"));
    s.extend(ws::frame(true, false, ws::CONTINUATION, KEY, b"ef"));
    assert!(aligned(&s, true, false));
    // The other direction's masking, a cut frame, trailing bytes, nothing at all.
    assert!(!aligned(&s, false, false));
    assert!(!aligned(s.get(..s.len() - 1).unwrap(), true, false));
    let mut longer = s.clone();
    longer.push(0x82);
    assert!(!aligned(&longer, true, false));
    assert!(!aligned(&[], true, false));
    // Server frames are unmasked; a large one in its 16-bit and 64-bit lengths.
    let big = ws::binary(None, &vec![1u8; 70_000]);
    assert!(aligned(&big, false, false));
    let mid = ws::binary(None, &[1u8; 300]);
    assert!(aligned(&mid, false, false));
    // Starting inside a message (a continuation) is not a boundary.
    let cont = ws::frame(true, false, ws::CONTINUATION, None, b"ab");
    assert!(!aligned(&cont, false, false));
    // A compressed message needs the extension.
    let deflated = ws::frame(true, true, ws::BINARY, None, b"ab");
    assert!(!aligned(&deflated, false, false));
    assert!(aligned(&deflated, false, true));
    // A length not in its shortest form, a reserved opcode, a long control frame.
    assert!(!aligned(
        &[0x82, 0x7e, 0x00, 0x02, b'a', b'b'],
        false,
        false
    ));
    assert!(!aligned(&[0x83, 0x00], false, false));
    let ping = ws::frame(true, false, ws::PING, None, &[0u8; 126]);
    assert!(!aligned(&ping, false, false));
    // A hole in the middle of a frame: its tail does not align, the next frame does.
    assert!(!aligned(big.get(1000..).unwrap(), false, false));
    let mut tail = big.get(1000..).unwrap().to_vec();
    let next = tail.len();
    tail.extend(ws::binary(None, b"\x30\x03\x00\x01x"));
    assert_eq!(resync_offset(&tail, false, false), Some(next));
    assert_eq!(resync_offset(&s, true, false), Some(0));
    assert_eq!(resync_offset(big.get(1000..).unwrap(), false, false), None);
}

#[test]
fn resync_work_is_bounded() {
    // Tiny valid frames then a bad end: every offset walks to the end until the step budget.
    let mut data: Vec<u8> = std::iter::repeat_n([0x8a, 0x00], 100_000)
        .flatten()
        .collect();
    data.push(0x83);
    assert_eq!(resync_offset(&data, false, false), None);
}

proptest! {
    #[test]
    fn aligned_never_panics(data in proptest::collection::vec(any::<u8>(), 0..64), masked: bool) {
        let _ = aligned(&data, masked, masked);
        if let Some(at) = resync_offset(&data, masked, masked) {
            prop_assert!(aligned(data.get(at..).unwrap(), masked, masked));
        }
    }
}
