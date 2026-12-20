//! WebSocket (RFC 6455), pure and bounded: the heads of the opening handshake (section 4) and an
//! incremental frame decoder (section 5).
//!
//! - [`request_head`] / [`response_head`]: the HTTP/1.1 Upgrade request and its answer, read
//!   from the first bytes of each direction (at most [`MAX_HEAD`]); only what a WebSocket reader
//!   needs (path, host, `Upgrade`, `Sec-WebSocket-Protocol`, `Sec-WebSocket-Extensions`), every
//!   kept value bounded.
//! - [`Decoder`]: frames of one direction, fed with the bytes as they arrive (a frame may be cut
//!   at any byte, a segment may hold several frames). Payloads are unmasked by chunks of at most
//!   [`CHUNK`] bytes into a scratch buffer allocated once: nothing is ever allocated after the
//!   announced length. Control frames (close, ping, pong) are at most [`MAX_CONTROL`] bytes and
//!   are reported whole; the code and reason of a close are read. A reserved opcode, a reserved
//!   bit set without negotiated extension, a fragmented or oversized control frame, a
//!   continuation outside a message or a new message inside another stop the decoder for good
//!   ([`Event::Error`]).
//!
//! [`aligned`] tells whether bytes read after a loss start on a frame boundary, and
//! [`resync_offset`] finds the first such boundary in them, so that a reader can start a new
//! decoder there (resynchronization).
//!
//! `permessage-deflate` (RFC 7692) is not decompressed: a message whose first frame sets RSV1 is
//! reported with `compressed` set, its bytes as they are.

use std::fmt;

/// Longest handshake head read (request line or status line, headers, empty line), in bytes.
pub const MAX_HEAD: usize = 8192;
/// Header lines read in a head; the following ones are ignored.
pub const MAX_HEADERS: usize = 64;
/// Longest request target kept, in bytes.
pub const MAX_PATH: usize = 1024;
/// Longest `Host` kept, in bytes.
pub const MAX_HOST: usize = 256;
/// Longest subprotocol or extension name kept, in bytes.
pub const MAX_TOKEN: usize = 64;
/// Subprotocols or extensions kept per head.
pub const MAX_TOKENS: usize = 16;
/// Largest payload of a control frame (section 5.5).
pub const MAX_CONTROL: usize = 125;
/// Bytes unmasked at a time.
pub const CHUNK: usize = 4096;

/// Outcome of reading a head from the first bytes of a direction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Head<T> {
    /// The empty line ending the head is not there yet (and [`MAX_HEAD`] is not reached).
    Incomplete,
    /// Not a head of this kind, or longer than [`MAX_HEAD`].
    Invalid,
    /// The head, and its length in bytes (empty line included): what follows is frames.
    Complete(T, usize),
}

/// Opening handshake of the client (a `GET` request).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UpgradeRequest {
    /// Request target (cut to [`MAX_PATH`] bytes, lossy UTF-8).
    pub path: String,
    pub host: Option<String>,
    /// `Upgrade` names the `websocket` token.
    pub websocket: bool,
    /// Subprotocols offered (`Sec-WebSocket-Protocol`), in order.
    pub protocols: Vec<String>,
    /// Extensions offered (`Sec-WebSocket-Extensions`), names only, lowercase.
    pub extensions: Vec<String>,
}

/// Answer of the server.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UpgradeResponse {
    pub status: u16,
    /// `Upgrade` names the `websocket` token.
    pub websocket: bool,
    /// Subprotocol chosen (`Sec-WebSocket-Protocol`).
    pub protocol: Option<String>,
    /// Extensions accepted (`Sec-WebSocket-Extensions`), names only, lowercase.
    pub extensions: Vec<String>,
}

impl UpgradeResponse {
    /// The connection switched to WebSocket: status 101 with `Upgrade: websocket`.
    pub fn accepted(&self) -> bool {
        self.status == 101 && self.websocket
    }

    /// `permessage-deflate` was negotiated (RSV1 marks compressed messages).
    pub fn deflate(&self) -> bool {
        self.extensions.iter().any(|e| e == "permessage-deflate")
    }
}

/// Length of the head at the start of `buf` (through its empty line), `None` when the empty
/// line is not within the first [`MAX_HEAD`] bytes. Lines end with CRLF or a bare LF.
fn head_len(buf: &[u8]) -> Option<usize> {
    let window = buf.get(..buf.len().min(MAX_HEAD)).unwrap_or_default();
    let mut line_start = 0usize;
    for (i, &b) in window.iter().enumerate() {
        if b != b'\n' {
            continue;
        }
        let line = window.get(line_start..i).unwrap_or_default();
        if line.is_empty() || line == b"\r" {
            return Some(i.saturating_add(1));
        }
        line_start = i.saturating_add(1);
    }
    None
}

/// Lines of a complete head (without line ends), the empty one excluded.
fn lines(head: &[u8]) -> impl Iterator<Item = &[u8]> {
    head.split(|&b| b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
        .filter(|l| !l.is_empty())
}

/// Lossy text of `b`, cut to `max` bytes on a character boundary.
fn bounded(b: &[u8], max: usize) -> String {
    let s = String::from_utf8_lossy(b);
    if s.len() <= max {
        return s.into_owned();
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    s.get(..end).unwrap_or_default().to_owned()
}

fn trim(b: &[u8]) -> &[u8] {
    let start = b
        .iter()
        .position(|c| !c.is_ascii_whitespace())
        .unwrap_or(b.len());
    let end = b
        .iter()
        .rposition(|c| !c.is_ascii_whitespace())
        .map_or(start, |p| p.saturating_add(1));
    b.get(start..end.max(start)).unwrap_or_default()
}

/// Name and value of a header line (`None` without colon).
fn header(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let colon = line.iter().position(|&b| b == b':')?;
    let name = trim(line.get(..colon)?);
    let value = trim(line.get(colon.saturating_add(1)..)?);
    Some((name, value))
}

/// Comma-separated tokens of a header value, appended to `out` (at most [`MAX_TOKENS`] in
/// all); `names_only` keeps what precedes the first `;` (extension parameters), in lowercase.
fn push_tokens(value: &[u8], names_only: bool, out: &mut Vec<String>) {
    for part in value.split(|&b| b == b',') {
        let part = if names_only {
            part.split(|&b| b == b';').next().unwrap_or_default()
        } else {
            part
        };
        let token = trim(part);
        if token.is_empty() {
            continue;
        }
        if out.len() >= MAX_TOKENS {
            return;
        }
        let mut t = bounded(token, MAX_TOKEN);
        if names_only {
            t.make_ascii_lowercase();
        }
        out.push(t);
    }
}

/// The header value names the `websocket` token (`Upgrade` may list several protocols).
fn names_websocket(value: &[u8]) -> bool {
    value
        .split(|&b| b == b',')
        .any(|t| trim(t).eq_ignore_ascii_case(b"websocket"))
}

/// Reads the client's opening handshake at the start of `buf`: a `GET` request line of
/// HTTP/1.x, then its headers. Any other start is [`Head::Invalid`].
pub fn request_head(buf: &[u8]) -> Head<UpgradeRequest> {
    if buf.len() >= 4 && !buf.starts_with(b"GET ") {
        return Head::Invalid;
    }
    if buf.len() < 4 && !b"GET ".starts_with(buf) {
        return Head::Invalid;
    }
    let Some(len) = head_len(buf) else {
        return if buf.len() >= MAX_HEAD {
            Head::Invalid
        } else {
            Head::Incomplete
        };
    };
    let head = buf.get(..len).unwrap_or_default();
    let mut it = lines(head);
    let Some(first) = it.next() else {
        return Head::Invalid;
    };
    let mut parts = first.split(|&b| b == b' ').filter(|p| !p.is_empty());
    let (Some(b"GET"), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Head::Invalid;
    };
    if !version.starts_with(b"HTTP/1.") {
        return Head::Invalid;
    }
    let mut req = UpgradeRequest {
        path: bounded(target, MAX_PATH),
        ..UpgradeRequest::default()
    };
    for line in it.take(MAX_HEADERS) {
        let Some((name, value)) = header(line) else {
            continue;
        };
        if name.eq_ignore_ascii_case(b"host") {
            if req.host.is_none() {
                req.host = Some(bounded(value, MAX_HOST));
            }
        } else if name.eq_ignore_ascii_case(b"upgrade") {
            req.websocket |= names_websocket(value);
        } else if name.eq_ignore_ascii_case(b"sec-websocket-protocol") {
            push_tokens(value, false, &mut req.protocols);
        } else if name.eq_ignore_ascii_case(b"sec-websocket-extensions") {
            push_tokens(value, true, &mut req.extensions);
        }
    }
    Head::Complete(req, len)
}

/// Reads the server's answer at the start of `buf`: an HTTP/1.x status line, then its headers.
pub fn response_head(buf: &[u8]) -> Head<UpgradeResponse> {
    const PREFIX: &[u8] = b"HTTP/1.";
    let n = buf.len().min(PREFIX.len());
    if buf.get(..n) != PREFIX.get(..n) {
        return Head::Invalid;
    }
    let Some(len) = head_len(buf) else {
        return if buf.len() >= MAX_HEAD {
            Head::Invalid
        } else {
            Head::Incomplete
        };
    };
    let head = buf.get(..len).unwrap_or_default();
    let mut it = lines(head);
    let Some(first) = it.next() else {
        return Head::Invalid;
    };
    let mut parts = first.splitn(3, |&b| b == b' ');
    let (Some(version), Some(code)) = (parts.next(), parts.next()) else {
        return Head::Invalid;
    };
    if !version.starts_with(PREFIX) || code.len() != 3 || !code.iter().all(u8::is_ascii_digit) {
        return Head::Invalid;
    }
    let status = code.iter().fold(0u16, |acc, d| {
        acc.saturating_mul(10)
            .saturating_add(u16::from(d.wrapping_sub(b'0')))
    });
    let mut resp = UpgradeResponse {
        status,
        ..UpgradeResponse::default()
    };
    for line in it.take(MAX_HEADERS) {
        let Some((name, value)) = header(line) else {
            continue;
        };
        if name.eq_ignore_ascii_case(b"upgrade") {
            resp.websocket |= names_websocket(value);
        } else if name.eq_ignore_ascii_case(b"sec-websocket-protocol") {
            if resp.protocol.is_none() && !value.is_empty() {
                let mut one = Vec::new();
                push_tokens(value, false, &mut one);
                resp.protocol = one.into_iter().next();
            }
        } else if name.eq_ignore_ascii_case(b"sec-websocket-extensions") {
            push_tokens(value, true, &mut resp.extensions);
        }
    }
    Head::Complete(resp, len)
}

/// Frame opcode (section 5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Opcode {
    Continuation,
    Text,
    Binary,
    Close,
    Ping,
    Pong,
}

impl Opcode {
    /// The opcode of a 4-bit value; `None` for the reserved ones (3-7, 11-15).
    pub const fn of(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Continuation),
            1 => Some(Self::Text),
            2 => Some(Self::Binary),
            8 => Some(Self::Close),
            9 => Some(Self::Ping),
            10 => Some(Self::Pong),
            _ => None,
        }
    }

    pub const fn is_control(self) -> bool {
        matches!(self, Self::Close | Self::Ping | Self::Pong)
    }
}

/// Why a decoder stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FrameError {
    /// Opcode 3-7 or 11-15.
    ReservedOpcode(u8),
    /// RSV2 or RSV3 set, RSV1 set without negotiated extension, or RSV1 on a control frame or a
    /// continuation.
    ReservedBits,
    /// Control frame of more than [`MAX_CONTROL`] bytes.
    ControlTooLong,
    /// Control frame without FIN.
    FragmentedControl,
    /// Continuation frame outside a message.
    UnexpectedContinuation,
    /// Text or binary frame while a message is not finished.
    InterleavedMessage,
    /// 64-bit length with its most significant bit set.
    LengthTooLarge,
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReservedOpcode(op) => write!(f, "reserved opcode {op}"),
            Self::ReservedBits => f.write_str("reserved bits set"),
            Self::ControlTooLong => f.write_str("control frame too long"),
            Self::FragmentedControl => f.write_str("fragmented control frame"),
            Self::UnexpectedContinuation => f.write_str("continuation outside a message"),
            Self::InterleavedMessage => f.write_str("new message inside another"),
            Self::LengthTooLarge => f.write_str("payload length too large"),
        }
    }
}

/// What a [`Decoder`] reports, in stream order.
#[derive(Debug, PartialEq, Eq)]
pub enum Event<'a> {
    /// Unmasked payload bytes of a data message (its frames and continuations in order).
    Data {
        /// `Text` or `Binary` (the opcode of its first frame).
        kind: Opcode,
        /// RSV1 on its first frame (`permessage-deflate`): the bytes are compressed.
        compressed: bool,
        bytes: &'a [u8],
    },
    /// The data message ended (FIN of its last frame).
    MessageEnd {
        kind: Opcode,
        compressed: bool,
    },
    Ping(&'a [u8]),
    Pong(&'a [u8]),
    /// A close frame: its status code (absent from an empty payload) and reason.
    Close {
        code: Option<u16>,
        reason: &'a [u8],
    },
    /// Invalid frame: the decoder is stopped, nothing after it is read.
    Error(FrameError),
}

/// Header of the frame being read.
#[derive(Debug, Clone, Copy)]
struct Frame {
    opcode: Opcode,
    fin: bool,
    mask: Option<[u8; 4]>,
    /// Payload bytes still to read.
    remaining: u64,
    /// Payload bytes already read (position in the masking key).
    read: u64,
}

/// Incremental decoder of the frames of one direction. `Debug` shows its state, never payload.
#[derive(Default)]
pub struct Decoder {
    /// RSV1 is allowed on the first frame of a data message (`permessage-deflate` negotiated).
    allow_rsv1: bool,
    /// Header bytes of the next frame (at most 14).
    head: [u8; 14],
    head_len: usize,
    frame: Option<Frame>,
    /// Message in progress: opcode of its first frame and RSV1.
    message: Option<(Opcode, bool)>,
    /// Payload of the control frame being read (at most [`MAX_CONTROL`]).
    control: Vec<u8>,
    /// Unmasked bytes of a data frame (at most [`CHUNK`]).
    scratch: Vec<u8>,
    dead: bool,
    frames: u64,
    masked: u64,
}

impl fmt::Debug for Decoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Decoder")
            .field("allow_rsv1", &self.allow_rsv1)
            .field("frames", &self.frames)
            .field("dead", &self.dead)
            .finish_non_exhaustive()
    }
}

/// Header size from its first two bytes: 2, plus 2 or 8 bytes of extended length, plus 4 of
/// masking key.
fn header_size(b1: u8) -> usize {
    let ext = match b1 & 0x7F {
        126 => 2,
        127 => 8,
        _ => 0,
    };
    let mask = if b1 & 0x80 != 0 { 4 } else { 0 };
    2usize.saturating_add(ext).saturating_add(mask)
}

impl Decoder {
    /// A decoder; `allow_rsv1` when `permessage-deflate` was negotiated.
    pub fn new(allow_rsv1: bool) -> Self {
        Self {
            allow_rsv1,
            ..Self::default()
        }
    }

    /// Stopped by an invalid frame.
    pub fn is_dead(&self) -> bool {
        self.dead
    }

    /// Frames whose header was read.
    pub fn frames(&self) -> u64 {
        self.frames
    }

    /// Frames that carried a masking key (all of them from a client, none from a server).
    pub fn masked(&self) -> u64 {
        self.masked
    }

    /// A message is in progress (its last frame not read yet).
    pub fn in_message(&self) -> bool {
        self.message.is_some()
    }

    /// Decodes `data`, the next bytes of the direction, reporting each event to `on`.
    pub fn feed(&mut self, mut data: &[u8], on: &mut dyn FnMut(Event<'_>)) {
        while !self.dead && !data.is_empty() {
            match self.frame {
                None => data = self.read_header(data, on),
                Some(frame) => data = self.read_payload(frame, data, on),
            }
        }
    }

    fn fail(&mut self, e: FrameError, on: &mut dyn FnMut(Event<'_>)) {
        self.dead = true;
        self.frame = None;
        self.message = None;
        on(Event::Error(e));
    }

    /// Accumulates header bytes; once complete, checks the frame and starts its payload.
    fn read_header<'d>(&mut self, data: &'d [u8], on: &mut dyn FnMut(Event<'_>)) -> &'d [u8] {
        let need = if self.head_len < 2 {
            2
        } else {
            header_size(self.head.get(1).copied().unwrap_or_default())
        };
        let take = need.saturating_sub(self.head_len).min(data.len());
        let (head, rest) = data.split_at(take);
        for &b in head {
            if let Some(slot) = self.head.get_mut(self.head_len) {
                *slot = b;
            }
            self.head_len = self.head_len.saturating_add(1);
        }
        if self.head_len < need {
            return rest;
        }
        if need == 2 {
            let b1 = self.head.get(1).copied().unwrap_or_default();
            if header_size(b1) > 2 {
                // Extended length or masking key to come.
                return rest;
            }
        }
        self.start_frame(on);
        rest
    }

    fn start_frame(&mut self, on: &mut dyn FnMut(Event<'_>)) {
        let size = self.head_len;
        self.head_len = 0;
        let h = self.head;
        let [b0, b1, ..] = h;
        let fin = b0 & 0x80 != 0;
        let rsv1 = b0 & 0x40 != 0;
        let raw_op = b0 & 0x0F;
        let Some(opcode) = Opcode::of(raw_op) else {
            return self.fail(FrameError::ReservedOpcode(raw_op), on);
        };
        if b0 & 0x30 != 0 {
            return self.fail(FrameError::ReservedBits, on);
        }
        let len7 = b1 & 0x7F;
        let (len, mut pos) = match len7 {
            126 => {
                let [_, _, hi, lo, ..] = h;
                (u64::from(u16::from_be_bytes([hi, lo])), 4usize)
            }
            127 => {
                let mut bytes = [0u8; 8];
                if let Some(b) = h.get(2..10) {
                    bytes.copy_from_slice(b);
                }
                let v = u64::from_be_bytes(bytes);
                if v >> 63 != 0 {
                    return self.fail(FrameError::LengthTooLarge, on);
                }
                (v, 10usize)
            }
            n => (u64::from(n), 2usize),
        };
        let mask = if b1 & 0x80 != 0 {
            let mut key = [0u8; 4];
            if let Some(b) = h.get(pos..pos.saturating_add(4)) {
                key.copy_from_slice(b);
            }
            pos = pos.saturating_add(4);
            Some(key)
        } else {
            None
        };
        debug_assert_eq!(pos, size);
        if opcode.is_control() {
            if !fin {
                return self.fail(FrameError::FragmentedControl, on);
            }
            if rsv1 {
                return self.fail(FrameError::ReservedBits, on);
            }
            if len > MAX_CONTROL as u64 {
                return self.fail(FrameError::ControlTooLong, on);
            }
            self.control.clear();
        } else if opcode == Opcode::Continuation {
            if self.message.is_none() {
                return self.fail(FrameError::UnexpectedContinuation, on);
            }
            if rsv1 {
                return self.fail(FrameError::ReservedBits, on);
            }
        } else {
            if self.message.is_some() {
                return self.fail(FrameError::InterleavedMessage, on);
            }
            if rsv1 && !self.allow_rsv1 {
                return self.fail(FrameError::ReservedBits, on);
            }
            self.message = Some((opcode, rsv1));
        }
        self.frames = self.frames.saturating_add(1);
        if mask.is_some() {
            self.masked = self.masked.saturating_add(1);
        }
        let frame = Frame {
            opcode,
            fin,
            mask,
            remaining: len,
            read: 0,
        };
        if len == 0 {
            self.end_frame(frame, on);
        } else {
            self.frame = Some(frame);
        }
    }

    /// Reads payload bytes of `frame` from `data`; returns what follows the frame.
    fn read_payload<'d>(
        &mut self,
        mut frame: Frame,
        data: &'d [u8],
        on: &mut dyn FnMut(Event<'_>),
    ) -> &'d [u8] {
        let n = usize::try_from(frame.remaining)
            .unwrap_or(usize::MAX)
            .min(data.len());
        let (chunk, rest) = data.split_at(n);
        if frame.opcode.is_control() {
            for (i, &b) in chunk.iter().enumerate() {
                let k = frame.read.wrapping_add(i as u64);
                self.control.push(unmask(b, frame.mask, k));
            }
        } else if let Some((kind, compressed)) = self.message {
            match frame.mask {
                None => on(Event::Data {
                    kind,
                    compressed,
                    bytes: chunk,
                }),
                Some(key) => {
                    let mut offset = frame.read;
                    for piece in chunk.chunks(CHUNK) {
                        self.scratch.clear();
                        self.scratch.extend(
                            piece
                                .iter()
                                .enumerate()
                                .map(|(i, &b)| unmask(b, Some(key), offset.wrapping_add(i as u64))),
                        );
                        offset = offset.wrapping_add(piece.len() as u64);
                        on(Event::Data {
                            kind,
                            compressed,
                            bytes: &self.scratch,
                        });
                    }
                }
            }
        }
        let taken = n as u64;
        frame.read = frame.read.wrapping_add(taken);
        frame.remaining = frame.remaining.saturating_sub(taken);
        if frame.remaining == 0 {
            self.frame = None;
            self.end_frame(frame, on);
        } else {
            self.frame = Some(frame);
        }
        rest
    }

    fn end_frame(&mut self, frame: Frame, on: &mut dyn FnMut(Event<'_>)) {
        match frame.opcode {
            Opcode::Close => {
                let p = &self.control;
                let code = match (p.first(), p.get(1)) {
                    (Some(&a), Some(&b)) => Some(u16::from_be_bytes([a, b])),
                    _ => None,
                };
                let reason = p.get(2..).unwrap_or_default();
                on(Event::Close { code, reason });
            }
            Opcode::Ping => on(Event::Ping(&self.control)),
            Opcode::Pong => on(Event::Pong(&self.control)),
            Opcode::Text | Opcode::Binary | Opcode::Continuation => {
                if frame.fin
                    && let Some((kind, compressed)) = self.message.take()
                {
                    on(Event::MessageEnd { kind, compressed });
                }
            }
        }
    }
}

/// True when `data`, bytes of one direction read after a loss, is a whole number of valid frames
/// that starts a message: each frame masked when `masked` (client) and unmasked otherwise
/// (section 5.1), with a known opcode, no reserved bit (RSV1 only on the first frame of a data
/// message, when `allow_rsv1`), a length in its shortest encoding (section 5.2), control frames
/// whole and short, continuations only inside a message started in `data`, the last frame
/// ending exactly at the end of `data` and ending its message (FIN). Random bytes rarely pass all of it: a reader resynchronizes
/// on such a segment and gives up on the others (a frame cut by the segment end is not
/// recognized).
pub fn aligned(data: &[u8], masked: bool, allow_rsv1: bool) -> bool {
    let mut steps = usize::MAX;
    walk(data, masked, allow_rsv1, &mut steps)
}

/// Frame headers read by one [`resync_offset`], over all the offsets tried, per byte of data
/// (plus [`MAX_RESYNC_STEPS`]).
pub const RESYNC_STEPS_PER_BYTE: usize = 4;
/// Frame headers read by one [`resync_offset`] beyond [`RESYNC_STEPS_PER_BYTE`] per byte.
pub const MAX_RESYNC_STEPS: usize = 1 << 16;

/// First offset of `data` from which the bytes are [`aligned`]: the first frame boundary after a
/// loss, when the bytes read end on one. An offset that cannot start a frame costs one or two
/// frame headers read; at most [`RESYNC_STEPS_PER_BYTE`] per byte plus [`MAX_RESYNC_STEPS`] are
/// read in all, so that hostile data (chains of tiny frames that fail at the end) costs linear
/// time; `None` past it.
pub fn resync_offset(data: &[u8], masked: bool, allow_rsv1: bool) -> Option<usize> {
    let mut steps = data
        .len()
        .saturating_mul(RESYNC_STEPS_PER_BYTE)
        .saturating_add(MAX_RESYNC_STEPS);
    for at in 0..data.len() {
        if steps == 0 {
            return None;
        }
        if walk(data.get(at..)?, masked, allow_rsv1, &mut steps) {
            return Some(at);
        }
    }
    None
}

/// [`aligned`], reading at most `steps` frame headers (decremented).
fn walk(data: &[u8], masked: bool, allow_rsv1: bool, steps: &mut usize) -> bool {
    let mut pos = 0usize;
    let mut frames = 0usize;
    let mut in_message = false;
    while pos < data.len() {
        if *steps == 0 {
            return false;
        }
        *steps = steps.saturating_sub(1);
        let (Some(&b0), Some(&b1)) = (data.get(pos), data.get(pos.saturating_add(1))) else {
            return false;
        };
        let fin = b0 & 0x80 != 0;
        let rsv1 = b0 & 0x40 != 0;
        let Some(opcode) = Opcode::of(b0 & 0x0F) else {
            return false;
        };
        if b0 & 0x30 != 0 || (b1 & 0x80 != 0) != masked {
            return false;
        }
        let size = header_size(b1);
        let Some(head) = data.get(pos..pos.saturating_add(size)) else {
            return false;
        };
        let len = match b1 & 0x7F {
            126 => {
                let v = u64::from(u16::from_be_bytes([
                    head.get(2).copied().unwrap_or_default(),
                    head.get(3).copied().unwrap_or_default(),
                ]));
                if v < 126 {
                    return false;
                }
                v
            }
            127 => {
                let mut bytes = [0u8; 8];
                if let Some(b) = head.get(2..10) {
                    bytes.copy_from_slice(b);
                }
                let v = u64::from_be_bytes(bytes);
                if v <= u64::from(u16::MAX) || v >> 63 != 0 {
                    return false;
                }
                v
            }
            n => u64::from(n),
        };
        if opcode.is_control() {
            if !fin || rsv1 || len > MAX_CONTROL as u64 {
                return false;
            }
        } else if opcode == Opcode::Continuation {
            if !in_message || rsv1 {
                return false;
            }
            in_message = !fin;
        } else {
            if in_message || (rsv1 && !allow_rsv1) {
                return false;
            }
            in_message = !fin;
        }
        let Some(end) = usize::try_from(len)
            .ok()
            .and_then(|l| pos.checked_add(size)?.checked_add(l))
        else {
            return false;
        };
        if end > data.len() {
            return false;
        }
        pos = end;
        frames = frames.saturating_add(1);
    }
    frames > 0 && !in_message
}

/// Byte `b` at payload position `k` unmasked with `key` (section 5.3).
fn unmask(b: u8, key: Option<[u8; 4]>, k: u64) -> u8 {
    match key {
        Some(key) => {
            b ^ key
                .get(usize::try_from(k % 4).unwrap_or(0))
                .copied()
                .unwrap_or(0)
        }
        None => b,
    }
}

#[cfg(test)]
mod tests;
