//! Message bodies: framing (length, chunked, until close), content decoding (gzip, deflate,
//! brotli, stacked) with bounded output, and retention of the decoded bytes under a per-shard budget.

use std::io::{self, Write};

use super::types::{BodyState, HttpConfig, RATIO_CHECK_MIN};

/// Longest chunk-size line (size, extensions, CRLF).
const MAX_CHUNK_LINE: usize = 4096;
/// Longest trailer section of a chunked body.
const MAX_TRAILERS: usize = 16 * 1024;
/// Most hexadecimal digits of a chunk size (a `u64`).
const MAX_CHUNK_DIGITS: usize = 16;
/// Internal buffer of the brotli decoder.
const BROTLI_BUFFER: usize = 4096;
/// Decoded bytes kept for MIME sniffing when bodies are not stored, and decoded before deciding
/// whether a body that may become an object has an object signature ([`Retain::Object`]).
pub(crate) const SNIFF_BYTES: usize = 512;

/// How much of a decoded body is kept in memory (within the shard budget).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Retain {
    /// The start only (`preview_bytes`, at least [`SNIFF_BYTES`]): preview and MIME sniffing.
    Preview,
    /// Up to `max` bytes while the body may become an object: once [`SNIFF_BYTES`] are decoded,
    /// a body without the signature of an object type (image or document) falls back to
    /// [`Retain::Preview`].
    Object { max: usize },
}

/// Resources shared by every flow of one analyzer instance (one shard).
#[derive(Debug)]
pub(crate) struct Shared {
    pub(crate) config: HttpConfig,
    /// Decoded bytes currently retained, all bodies together.
    pub(crate) retained: usize,
    /// Content decoders alive.
    pub(crate) decoders: usize,
    /// Brotli decoders alive (also counted in `decoders`).
    pub(crate) brotli: usize,
}

impl Shared {
    pub(crate) fn new(config: HttpConfig) -> Self {
        Self {
            config,
            retained: 0,
            decoders: 0,
            brotli: 0,
        }
    }

    fn available(&self) -> usize {
        self.config.max_retained_bytes.saturating_sub(self.retained)
    }
}

/// How the end of a body is found (RFC 9112, section 6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Framing {
    Length(u64),
    Chunked,
    UntilClose,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Chunk {
    /// Reading a chunk-size line: digits so far, value, past the digits (extension).
    Size {
        line: usize,
        digits: usize,
        value: u64,
        ext: bool,
    },
    Data(u64),
    /// After the data of a chunk: CRLF expected.
    DataEnd {
        cr: bool,
    },
    /// Trailer section: length of the current line, total read.
    Trailer {
        line: usize,
        total: usize,
    },
}

impl Chunk {
    const START: Self = Self::Size {
        line: 0,
        digits: 0,
        value: 0,
        ext: false,
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reading {
    Length(u64),
    Chunked(Chunk),
    UntilClose,
    Done,
    Malformed,
}

/// Result of [`BodyReader::feed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Fed {
    /// Bytes of the input that belong to this body.
    pub(crate) used: usize,
    /// The body ended (complete or malformed).
    pub(crate) done: bool,
}

/// What a finished body yields: its figures and its decoded bytes (the retained prefix).
#[derive(Debug)]
pub(crate) struct Finished {
    pub(crate) wire_len: u64,
    /// Bytes of content actually received: neither the bytes lost in gaps nor the chunked
    /// framing.
    pub(crate) received: u64,
    pub(crate) decoded_len: u64,
    pub(crate) chunked: bool,
    pub(crate) state: BodyState,
    /// Decoded bytes kept in memory; the whole body only when `fully_retained`.
    pub(crate) data: Vec<u8>,
    pub(crate) fully_retained: bool,
}

/// Reads one body from the stream of its direction.
#[derive(Debug)]
pub(crate) struct BodyReader {
    reading: Reading,
    chunked: bool,
    wire_len: u64,
    /// Bytes of content received (see [`Finished::received`]).
    received: u64,
    /// Bytes were lost inside the body.
    gap: bool,
    collector: Collector,
}

impl BodyReader {
    pub(crate) fn new(
        framing: Framing,
        encoding: Option<&str>,
        retain: Retain,
        shared: &mut Shared,
    ) -> Self {
        let reading = match framing {
            Framing::Length(0) => Reading::Done,
            Framing::Length(n) => Reading::Length(n),
            Framing::Chunked => Reading::Chunked(Chunk::START),
            Framing::UntilClose => Reading::UntilClose,
        };
        Self {
            reading,
            chunked: framing == Framing::Chunked,
            wire_len: 0,
            received: 0,
            gap: false,
            collector: Collector::new(encoding, retain, shared),
        }
    }

    pub(crate) fn is_done(&self) -> bool {
        matches!(self.reading, Reading::Done | Reading::Malformed)
    }

    /// Consumes the bytes of `data` that belong to the body.
    pub(crate) fn feed(&mut self, data: &[u8], shared: &mut Shared) -> Fed {
        let mut used = 0usize;
        while used < data.len() && !self.is_done() {
            let rest = data.get(used..).unwrap_or_default();
            let n = match self.reading {
                Reading::Length(remaining) => {
                    let n = take(remaining, rest.len());
                    self.content(rest.get(..n).unwrap_or_default(), shared);
                    let left = remaining.saturating_sub(n as u64);
                    self.reading = if left == 0 {
                        Reading::Done
                    } else {
                        Reading::Length(left)
                    };
                    n
                }
                Reading::UntilClose => {
                    self.content(rest, shared);
                    rest.len()
                }
                Reading::Chunked(state) => self.chunked_step(state, rest, shared),
                Reading::Done | Reading::Malformed => 0,
            };
            used = used.saturating_add(n);
            self.wire_len = self.wire_len.saturating_add(n as u64);
        }
        Fed {
            used,
            done: self.is_done(),
        }
    }

    /// Bytes of content, counted and decoded.
    fn content(&mut self, data: &[u8], shared: &mut Shared) {
        self.received = self.received.saturating_add(data.len() as u64);
        self.collector.write(data, shared);
    }

    /// One step of the chunked decoder; returns the bytes consumed (at least one).
    fn chunked_step(&mut self, state: Chunk, rest: &[u8], shared: &mut Shared) -> usize {
        if let Chunk::Data(remaining) = state {
            let n = take(remaining, rest.len());
            self.content(rest.get(..n).unwrap_or_default(), shared);
            let left = remaining.saturating_sub(n as u64);
            self.reading = Reading::Chunked(if left == 0 {
                Chunk::DataEnd { cr: false }
            } else {
                Chunk::Data(left)
            });
            return n;
        }
        let Some(&b) = rest.first() else {
            return 0;
        };
        self.reading = match chunk_byte(state, b) {
            Some(Step::Next(next)) => Reading::Chunked(next),
            Some(Step::End) => Reading::Done,
            None => Reading::Malformed,
        };
        1
    }

    /// `len` bytes were lost in the body. Returns false when the body cannot continue
    /// (framing lost): the caller then ends it.
    pub(crate) fn gap(&mut self, len: u64, shared: &mut Shared) -> bool {
        self.gap = true;
        self.collector.interrupt(shared);
        self.wire_len = self.wire_len.saturating_add(len);
        match self.reading {
            Reading::Length(remaining) if len < remaining => {
                self.reading = Reading::Length(remaining - len);
                true
            }
            Reading::Length(remaining) if len == remaining => {
                self.reading = Reading::Done;
                true
            }
            Reading::Chunked(Chunk::Data(remaining)) if len < remaining => {
                self.reading = Reading::Chunked(Chunk::Data(remaining - len));
                true
            }
            Reading::Chunked(Chunk::Data(remaining)) if len == remaining => {
                self.reading = Reading::Chunked(Chunk::DataEnd { cr: false });
                true
            }
            Reading::UntilClose => true,
            _ => false,
        }
    }

    /// Ends the body. `clean_end`: the connection closed normally (a body read until the
    /// close is then complete).
    pub(crate) fn finish(mut self, clean_end: bool, shared: &mut Shared) -> Finished {
        let framing_state = match self.reading {
            Reading::Done => None,
            Reading::Malformed => Some(BodyState::Malformed),
            Reading::UntilClose if clean_end => None,
            _ => Some(BodyState::Incomplete),
        };
        let complete_input = framing_state.is_none() && !self.gap;
        let decode = self.collector.finish(complete_input, shared);
        let state = if self.gap {
            // A size or ratio stop happened before the loss: it says more than the gap.
            match decode.state {
                Some(stop @ (BodyState::Truncated | BodyState::Bomb)) => stop,
                _ => BodyState::Incomplete,
            }
        } else {
            framing_state
                .or(decode.state)
                .unwrap_or(if self.wire_len == 0 && decode.total == 0 {
                    BodyState::None
                } else {
                    BodyState::Complete
                })
        };
        Finished {
            wire_len: self.wire_len,
            received: self.received,
            decoded_len: decode.total,
            chunked: self.chunked,
            state,
            fully_retained: decode.fully_retained,
            data: decode.data,
        }
    }

    /// Releases the resources of a body that is dropped without being finished.
    #[cfg(test)]
    pub(crate) fn discard(mut self, shared: &mut Shared) {
        drop(self.collector.finish(false, shared));
    }
}

fn take(remaining: u64, available: usize) -> usize {
    usize::try_from(remaining).map_or(available, |r| r.min(available))
}

enum Step {
    Next(Chunk),
    End,
}

/// Chunked framing, one byte at a time outside chunk data (lenient on bare LF line ends).
fn chunk_byte(state: Chunk, b: u8) -> Option<Step> {
    match state {
        Chunk::Size {
            line,
            digits,
            value,
            ext,
        } => {
            let line = line.saturating_add(1);
            if line > MAX_CHUNK_LINE {
                return None;
            }
            if b == b'\n' {
                return match (digits, value) {
                    (0, _) => None,
                    (_, 0) => Some(Step::Next(Chunk::Trailer { line: 0, total: 0 })),
                    (_, v) => Some(Step::Next(Chunk::Data(v))),
                };
            }
            if !ext && let Some(d) = hex(b) {
                if digits >= MAX_CHUNK_DIGITS {
                    return None;
                }
                return Some(Step::Next(Chunk::Size {
                    line,
                    digits: digits + 1,
                    value: (value << 4) | u64::from(d),
                    ext,
                }));
            }
            // Past the digits: optional whitespace, extensions, CR.
            if digits == 0 && !matches!(b, b' ' | b'\t') {
                return None;
            }
            Some(Step::Next(Chunk::Size {
                line,
                digits,
                value,
                ext: true,
            }))
        }
        Chunk::DataEnd { cr } => match b {
            b'\r' if !cr => Some(Step::Next(Chunk::DataEnd { cr: true })),
            b'\n' => Some(Step::Next(Chunk::START)),
            _ => None,
        },
        Chunk::Trailer { line, total } => {
            let total = total.saturating_add(1);
            if total > MAX_TRAILERS {
                return None;
            }
            match b {
                b'\n' if line == 0 => Some(Step::End),
                b'\n' => Some(Step::Next(Chunk::Trailer { line: 0, total })),
                // A CR alone does not start a trailer line.
                b'\r' if line == 0 => Some(Step::Next(Chunk::Trailer { line: 0, total })),
                _ => Some(Step::Next(Chunk::Trailer {
                    line: line.saturating_add(1),
                    total,
                })),
            }
        }
        Chunk::Data(_) => None,
    }
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Output of the content decoder: bounded count, retained prefix.
#[derive(Debug, Default)]
struct Sink {
    data: Vec<u8>,
    /// Decoded bytes produced (at most `limit`).
    total: u64,
    limit: u64,
    /// Still appending to `data` (stops for good once a byte was not kept).
    keep: bool,
    /// Bytes that may still be retained during the current write (shard budget).
    allowance: usize,
    /// Bytes retained during the current write.
    added: usize,
    /// Most bytes kept for this body.
    keep_cap: usize,
    /// What is kept once the body is known not to be an object (preview and sniffing).
    preview_cap: usize,
    /// The object signature is still to be checked ([`Retain::Object`]).
    sniff: bool,
    truncated: bool,
}

impl Sink {
    fn new(limit: u64, keep_cap: usize, preview_cap: usize, sniff: bool) -> Self {
        Self {
            limit,
            keep: true,
            keep_cap,
            preview_cap,
            sniff,
            ..Self::default()
        }
    }
}

impl Write for Sink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let room = self.limit.saturating_sub(self.total);
        if room == 0 {
            self.truncated = true;
            return Err(io::Error::other("body size limit reached"));
        }
        let n = take(room, buf.len());
        let accepted = buf.get(..n).unwrap_or_default();
        if self.keep {
            let k = n
                .min(self.allowance)
                .min(self.keep_cap.saturating_sub(self.data.len()));
            self.data
                .extend_from_slice(accepted.get(..k).unwrap_or_default());
            self.allowance -= k;
            self.added = self.added.saturating_add(k);
            if k < n {
                self.keep = false;
            }
        }
        self.total = self.total.saturating_add(n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Most content codings undone on one body (`Content-Encoding: gzip, br` is two). A body with
/// more is kept as received (`not_decoded`).
pub(crate) const MAX_CODINGS: usize = 3;

/// One step of the decoding chain: a content decoder writing into the next step, or the sink.
///
/// The bytes written into a decoder step are counted (`fed`): the output of every intermediate
/// decoder is bounded like the decoded body ([`HttpConfig::max_body_bytes`]) and checked against
/// the decompression ratio, so that a stacked coding cannot hide a bomb inside an inner stream
/// whose final output stays small.
struct Stage {
    kind: StageKind,
    /// Bytes written into this decoder.
    fed: u64,
    /// Most bytes accepted by this decoder (`u64::MAX` for the outermost one, which reads the
    /// wire).
    limit: u64,
    /// `limit` was reached.
    over: bool,
}

enum StageKind {
    Sink(Sink),
    /// `deflate` before its first byte: zlib-wrapped (RFC 9110) or raw (seen in practice).
    Deflate(Box<Stage>),
    Gzip(Box<flate2::write::MultiGzDecoder<Stage>>),
    Zlib(Box<flate2::write::ZlibDecoder<Stage>>),
    RawDeflate(Box<flate2::write::DeflateDecoder<Stage>>),
    Brotli(Box<brotli_decompressor::DecompressorWriter<Stage>>),
    /// Placeholder of a step whose content was moved out (writes fail).
    Taken,
}

impl Default for Stage {
    fn default() -> Self {
        Self {
            kind: StageKind::Taken,
            fed: 0,
            limit: 0,
            over: false,
        }
    }
}

impl std::fmt::Debug for Stage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (name, next) = match &self.kind {
            StageKind::Sink(_) => ("sink", None),
            StageKind::Deflate(next) => ("deflate", Some(&**next)),
            StageKind::Gzip(d) => ("gzip", Some(d.get_ref())),
            StageKind::Zlib(d) => ("zlib", Some(d.get_ref())),
            StageKind::RawDeflate(d) => ("raw-deflate", Some(d.get_ref())),
            StageKind::Brotli(d) => ("brotli", Some(d.get_ref())),
            StageKind::Taken => ("taken", None),
        };
        match next {
            Some(next) => write!(f, "{name} > {next:?}"),
            None => f.write_str(name),
        }
    }
}

impl Stage {
    fn sink(sink: Sink) -> Self {
        Self {
            kind: StageKind::Sink(sink),
            fed: 0,
            limit: u64::MAX,
            over: false,
        }
    }

    /// A decoder of `coding` writing into `next`.
    fn decoder(coding: Coding, next: Self, limit: u64) -> Self {
        let kind = match coding {
            Coding::Gzip => StageKind::Gzip(Box::new(flate2::write::MultiGzDecoder::new(next))),
            Coding::Deflate => StageKind::Deflate(Box::new(next)),
            Coding::Brotli => StageKind::Brotli(Box::new(
                brotli_decompressor::DecompressorWriter::new(next, BROTLI_BUFFER),
            )),
        };
        Self {
            kind,
            fed: 0,
            limit,
            over: false,
        }
    }

    fn is_sink(&self) -> bool {
        matches!(self.kind, StageKind::Sink(_))
    }

    fn next_mut(&mut self) -> Option<&mut Self> {
        match &mut self.kind {
            StageKind::Deflate(next) => Some(next),
            StageKind::Gzip(d) => Some(d.get_mut()),
            StageKind::Zlib(d) => Some(d.get_mut()),
            StageKind::RawDeflate(d) => Some(d.get_mut()),
            StageKind::Brotli(d) => Some(d.get_mut()),
            StageKind::Sink(_) | StageKind::Taken => None,
        }
    }

    fn sink_mut(&mut self) -> Option<&mut Sink> {
        match &mut self.kind {
            StageKind::Sink(sink) => Some(sink),
            StageKind::Deflate(next) => next.sink_mut(),
            StageKind::Gzip(d) => d.get_mut().sink_mut(),
            StageKind::Zlib(d) => d.get_mut().sink_mut(),
            StageKind::RawDeflate(d) => d.get_mut().sink_mut(),
            StageKind::Brotli(d) => d.get_mut().sink_mut(),
            StageKind::Taken => None,
        }
    }

    /// Moves the sink out of the chain (the decoders are dropped).
    fn into_sink(mut self) -> Option<Sink> {
        match std::mem::replace(&mut self.kind, StageKind::Taken) {
            StageKind::Sink(sink) => Some(sink),
            StageKind::Deflate(next) => next.into_sink(),
            StageKind::Gzip(mut d) => std::mem::take(d.get_mut()).into_sink(),
            StageKind::Zlib(mut d) => std::mem::take(d.get_mut()).into_sink(),
            StageKind::RawDeflate(mut d) => std::mem::take(d.get_mut()).into_sink(),
            StageKind::Brotli(mut d) => std::mem::take(d.get_mut()).into_sink(),
            StageKind::Taken => None,
        }
    }

    /// A size bound was reached: the sink's (decoded body) or an intermediate decoder's.
    fn truncated(&mut self) -> bool {
        if let StageKind::Sink(sink) = &self.kind {
            return sink.truncated;
        }
        self.over || self.next_mut().is_some_and(Self::truncated)
    }

    /// Most bytes produced by one decoder of the chain (written into the next step).
    fn largest_output(&mut self) -> u64 {
        if let StageKind::Sink(sink) = &self.kind {
            return sink.total;
        }
        match self.next_mut() {
            Some(next) => {
                let produced = if next.is_sink() { 0 } else { next.fed };
                produced.max(next.largest_output())
            }
            None => 0,
        }
    }

    /// Flushes every decoder, outermost first (each one's output reaches the next).
    fn try_finish(&mut self) -> io::Result<()> {
        match &mut self.kind {
            StageKind::Sink(_) => return Ok(()),
            StageKind::Taken => return Err(io::Error::other("detached decoder")),
            // A deflate stream that never started: an empty body.
            StageKind::Deflate(_) => {}
            StageKind::Gzip(d) => d.try_finish()?,
            StageKind::Zlib(d) => d.try_finish()?,
            StageKind::RawDeflate(d) => d.try_finish()?,
            StageKind::Brotli(d) => d.close()?,
        }
        self.next_mut().map_or(Ok(()), Self::try_finish)
    }

    /// Chooses the deflate flavour from the first bytes of its stream.
    fn start_deflate(&mut self, first: &[u8]) {
        let StageKind::Deflate(next) = std::mem::replace(&mut self.kind, StageKind::Taken) else {
            return;
        };
        let zlib = match first {
            [cmf, flg, ..] => {
                cmf & 0x0F == 8
                    && cmf >> 4 <= 7
                    && (u16::from(*cmf) << 8 | u16::from(*flg)) % 31 == 0
            }
            [cmf] => cmf & 0x0F == 8 && cmf >> 4 <= 7,
            [] => false,
        };
        self.kind = if zlib {
            StageKind::Zlib(Box::new(flate2::write::ZlibDecoder::new(*next)))
        } else {
            StageKind::RawDeflate(Box::new(flate2::write::DeflateDecoder::new(*next)))
        };
    }
}

impl Write for Stage {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let StageKind::Sink(sink) = &mut self.kind {
            return sink.write(buf);
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let room = self.limit.saturating_sub(self.fed);
        if room == 0 {
            self.over = true;
            return Err(io::Error::other("decoded size limit reached"));
        }
        let accepted = buf.get(..take(room, buf.len())).unwrap_or_default();
        if matches!(self.kind, StageKind::Deflate(_)) {
            self.start_deflate(accepted);
        }
        let used = match &mut self.kind {
            StageKind::Gzip(d) => d.write(accepted)?,
            StageKind::Zlib(d) => d.write(accepted)?,
            StageKind::RawDeflate(d) => d.write(accepted)?,
            StageKind::Brotli(d) => d.write(accepted)?,
            StageKind::Sink(_) | StageKind::Deflate(_) | StageKind::Taken => {
                return Err(io::Error::other("detached decoder"));
            }
        };
        self.fed = self.fed.saturating_add(used as u64);
        Ok(used)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Coding {
    Gzip,
    Deflate,
    Brotli,
}

/// The content codings to undo, from a `Content-Encoding` value.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Codings {
    /// Nothing to undo (absent, empty or `identity` only).
    Identity,
    /// In the order they were applied (the first one listed is undone last).
    Decode(Vec<Coding>),
    /// An unknown coding, or more than [`MAX_CODINGS`]: the body is kept as received.
    Unsupported,
}

fn codings(value: Option<&str>) -> Codings {
    let Some(value) = value else {
        return Codings::Identity;
    };
    let mut found = Vec::new();
    for c in value
        .split(',')
        .map(str::trim)
        .filter(|c| !c.is_empty() && !c.eq_ignore_ascii_case("identity"))
    {
        if found.len() >= MAX_CODINGS {
            return Codings::Unsupported;
        }
        found.push(match c.to_ascii_lowercase().as_str() {
            "gzip" | "x-gzip" => Coding::Gzip,
            "deflate" => Coding::Deflate,
            "br" => Coding::Brotli,
            _ => return Codings::Unsupported,
        });
    }
    if found.is_empty() {
        Codings::Identity
    } else {
        Codings::Decode(found)
    }
}

/// Decodes a body and keeps the decoded bytes, within the limits of [`HttpConfig`].
#[derive(Debug)]
struct Collector {
    /// The content decoders, outermost first, ending in the sink; the sink alone when the body
    /// is not decoded (identity, unsupported coding) or decoding stopped.
    chain: Stage,
    /// Encoded bytes written so far.
    encoded: u64,
    /// Why decoding stopped, when it did.
    stopped: Option<BodyState>,
    /// Slots of [`Shared::decoders`] held (one per decoder of the chain).
    slots: usize,
    /// Slots of [`Shared::brotli`] held.
    brotli_slots: usize,
}

struct Decoded {
    total: u64,
    data: Vec<u8>,
    fully_retained: bool,
    state: Option<BodyState>,
}

impl Collector {
    fn new(encoding: Option<&str>, retain: Retain, shared: &mut Shared) -> Self {
        let config = &shared.config;
        let preview_cap = config.preview_bytes.max(SNIFF_BYTES);
        let sink = match retain {
            Retain::Preview => Sink::new(config.max_body_bytes, preview_cap, preview_cap, false),
            Retain::Object { max } => Sink::new(
                config.max_body_bytes,
                max.max(preview_cap),
                preview_cap,
                true,
            ),
        };
        let mut c = Self {
            chain: Stage::sink(sink),
            encoded: 0,
            stopped: None,
            slots: 0,
            brotli_slots: 0,
        };
        let list = match codings(encoding) {
            Codings::Identity => return c,
            Codings::Decode(list) => list,
            Codings::Unsupported => {
                // Kept as received.
                c.stopped = Some(BodyState::NotDecoded);
                return c;
            }
        };
        let brotli = list.iter().filter(|k| **k == Coding::Brotli).count();
        let no_brotli = shared.brotli.saturating_add(brotli) > config.max_brotli_decoders;
        if no_brotli || shared.decoders.saturating_add(list.len()) > config.max_decoders {
            c.stopped = Some(BodyState::NotDecoded);
            return c;
        }
        shared.decoders = shared.decoders.saturating_add(list.len());
        shared.brotli = shared.brotli.saturating_add(brotli);
        c.slots = list.len();
        c.brotli_slots = brotli;
        // The first coding listed was applied first: its decoder is the last before the sink.
        let last = list.len().saturating_sub(1);
        for (i, coding) in list.into_iter().enumerate() {
            let limit = if i == last {
                u64::MAX
            } else {
                config.max_body_bytes
            };
            let next = std::mem::take(&mut c.chain);
            c.chain = Stage::decoder(coding, next, limit);
        }
        c
    }

    fn write(&mut self, data: &[u8], shared: &mut Shared) {
        if data.is_empty() {
            return;
        }
        self.encoded = self.encoded.saturating_add(data.len() as u64);
        let available = shared.available();
        let Some(sink) = self.chain.sink_mut() else {
            return;
        };
        sink.allowance = available;
        sink.added = 0;
        // Not decoded (identity, unsupported coding) or decoding stopped: raw bytes are only
        // counted while nothing went wrong.
        let raw_ok = self.stopped.is_none() || self.stopped == Some(BodyState::NotDecoded);
        let result = if self.chain.is_sink() && !raw_ok {
            Ok(())
        } else {
            self.chain.write_all(data)
        };
        let added = self.chain.sink_mut().map_or(0, |s| s.added);
        shared.retained = shared.retained.saturating_add(added);
        if result.is_err() {
            let reason = if self.chain.truncated() {
                BodyState::Truncated
            } else {
                BodyState::DecodeError
            };
            self.stop(reason, shared);
        } else if !self.chain.is_sink() {
            let produced = self.chain.largest_output();
            if produced > RATIO_CHECK_MIN
                && produced
                    > self
                        .encoded
                        .saturating_mul(shared.config.max_decompression_ratio)
            {
                self.stop(BodyState::Bomb, shared);
            }
        }
        self.settle(shared);
    }

    /// Gives back to the shard budget what this body no longer needs: once [`SNIFF_BYTES`] are
    /// decoded, a body without an object signature keeps only its preview; so does a body that
    /// stopped being kept whole (budget, size, gap) or being decoded (it cannot be an object).
    fn settle(&mut self, shared: &mut Shared) {
        let stopped = self.stopped.is_some();
        let Some(sink) = self.chain.sink_mut() else {
            return;
        };
        if sink.sniff && sink.data.len() >= SNIFF_BYTES {
            sink.sniff = false;
            if !super::objects::is_object_content(&sink.data) {
                sink.keep_cap = sink.preview_cap;
                if sink.data.len() > sink.preview_cap {
                    sink.keep = false;
                }
            }
        }
        if (!sink.keep || stopped) && sink.data.len() > sink.preview_cap {
            let released = sink.data.len() - sink.preview_cap;
            sink.data.truncate(sink.preview_cap);
            sink.data.shrink_to_fit();
            sink.keep = false;
            shared.retained = shared.retained.saturating_sub(released);
        }
    }

    /// Stops decoding for good and keeps the output produced so far.
    fn stop(&mut self, reason: BodyState, shared: &mut Shared) {
        if self.stopped.is_none() || self.stopped == Some(BodyState::NotDecoded) {
            self.stopped = Some(reason);
        }
        if !self.chain.is_sink() {
            let chain = std::mem::take(&mut self.chain);
            self.chain = Stage::sink(chain.into_sink().unwrap_or_default());
        }
        self.release_slots(shared);
    }

    fn release_slots(&mut self, shared: &mut Shared) {
        shared.decoders = shared.decoders.saturating_sub(self.slots);
        shared.brotli = shared.brotli.saturating_sub(self.brotli_slots);
        self.slots = 0;
        self.brotli_slots = 0;
    }

    /// Bytes are missing: a compressed stream cannot go on, raw bytes stop being kept.
    fn interrupt(&mut self, shared: &mut Shared) {
        if self.chain.is_sink() {
            if let Some(s) = self.chain.sink_mut() {
                s.keep = false;
            }
        } else {
            let state = self.stopped.unwrap_or(BodyState::Incomplete);
            self.stop(state, shared);
            self.stopped = Some(state);
        }
        self.settle(shared);
    }

    /// Flushes the decoders. `complete_input`: every encoded byte was received.
    fn finish(&mut self, complete_input: bool, shared: &mut Shared) -> Decoded {
        let available = shared.available();
        if let Some(s) = self.chain.sink_mut() {
            s.allowance = available;
            s.added = 0;
        }
        let flushed = (!self.chain.is_sink()).then(|| self.chain.try_finish());
        let added = self.chain.sink_mut().map_or(0, |s| s.added);
        shared.retained = shared.retained.saturating_add(added);
        if let Some(Err(_)) = flushed {
            let reason = match (self.chain.truncated(), complete_input) {
                (true, _) => BodyState::Truncated,
                (false, true) => BodyState::DecodeError,
                (false, false) => BodyState::Incomplete,
            };
            self.stop(reason, shared);
        } else {
            self.stop(self.stopped.unwrap_or(BodyState::Complete), shared);
        }
        let sink = std::mem::take(&mut self.chain)
            .into_sink()
            .unwrap_or_default();
        shared.retained = shared.retained.saturating_sub(sink.data.len());
        let state = match self.stopped {
            Some(BodyState::Complete) => None,
            other => other,
        };
        Decoded {
            total: sink.total,
            fully_retained: sink.keep && !sink.truncated,
            data: sink.data,
            state,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bodies offered as objects (`store_bodies`, the default since P3.6).
    /// With a 4 KiB preview, so that the retention figures stay small.
    fn storing() -> HttpConfig {
        HttpConfig {
            store_bodies: true,
            preview_bytes: 4096,
            ..HttpConfig::default()
        }
    }

    /// A reader retaining as the analyzer does for a response (whole image bodies when
    /// `store_bodies`, the preview otherwise).
    fn open(framing: Framing, encoding: Option<&str>, sh: &mut Shared) -> BodyReader {
        let retain = if sh.config.store_bodies {
            Retain::Object { max: usize::MAX }
        } else {
            Retain::Preview
        };
        BodyReader::new(framing, encoding, retain, sh)
    }

    fn shared() -> Shared {
        Shared::new(storing())
    }

    fn read_all(
        framing: Framing,
        encoding: Option<&str>,
        input: &[u8],
        step: usize,
    ) -> (Finished, usize) {
        let mut sh = shared();
        let mut r = open(framing, encoding, &mut sh);
        let mut used = 0;
        for piece in input.chunks(step.max(1)) {
            if r.is_done() {
                break;
            }
            used += r.feed(piece, &mut sh).used;
        }
        let f = r.finish(true, &mut sh);
        assert_eq!(sh.retained, 0, "budget released");
        assert_eq!(sh.decoders, 0, "decoder slot released");
        assert_eq!(sh.brotli, 0, "brotli slot released");
        (f, used)
    }

    #[test]
    fn content_length_stops_at_the_end() {
        let (f, used) = read_all(Framing::Length(5), None, b"helloGET /", 3);
        assert_eq!(used, 5);
        assert_eq!(f.data, b"hello");
        assert_eq!(f.state, BodyState::Complete);
        assert_eq!((f.wire_len, f.decoded_len), (5, 5));
    }

    #[test]
    fn chunked_with_extensions_and_trailers_byte_by_byte() {
        let wire = b"4;name=v\r\nWiki\r\n5\r\npedia\r\nE\r\n in\r\n\r\nchunks.\r\n0\r\nExpires: x\r\n\r\nNEXT";
        for step in [1, 2, 7, 1000] {
            let (f, used) = read_all(Framing::Chunked, None, wire, step);
            assert_eq!(used, wire.len() - 4, "step {step}");
            assert_eq!(f.data, b"Wikipedia in\r\n\r\nchunks.");
            assert_eq!(f.state, BodyState::Complete);
            assert!(f.chunked);
        }
    }

    #[test]
    fn chunked_accepts_bare_lf() {
        let (f, _) = read_all(Framing::Chunked, None, b"3\nabc\n0\n\n", 100);
        assert_eq!(f.data, b"abc");
        assert_eq!(f.state, BodyState::Complete);
    }

    #[test]
    fn malformed_chunked_is_reported() {
        for wire in [
            &b"zz\r\nabc"[..],
            b"3\r\nabcX\r\n",
            b"11111111111111111\r\n",
            b"\r\n",
        ] {
            let mut sh = shared();
            let mut r = open(Framing::Chunked, None, &mut sh);
            let fed = r.feed(wire, &mut sh);
            assert!(fed.done, "{wire:?}");
            assert_eq!(r.finish(true, &mut sh).state, BodyState::Malformed);
        }
        // An endless chunk-size line is bounded.
        let mut sh = shared();
        let mut r = open(Framing::Chunked, None, &mut sh);
        let long = [b' '; MAX_CHUNK_LINE + 10];
        let mut line = b"1".to_vec();
        line.extend_from_slice(&long);
        assert!(r.feed(&line, &mut sh).done);
    }

    #[test]
    fn huge_chunk_size_does_not_allocate() {
        let mut sh = shared();
        let mut r = open(Framing::Chunked, None, &mut sh);
        let fed = r.feed(b"FFFFFFFFFFFFFFFF\r\nabc", &mut sh);
        assert!(!fed.done);
        let f = r.finish(true, &mut sh);
        assert_eq!(f.state, BodyState::Incomplete);
        assert_eq!(f.data, b"abc");
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn brotli(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut w = brotli::CompressorWriter::new(&mut out, 4096, 9, 22);
            w.write_all(data).unwrap();
        }
        out
    }

    #[test]
    fn gzip_deflate_and_brotli_are_decoded_incrementally() {
        let text = b"The quick brown fox jumps over the lazy dog. ".repeat(50);
        let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
        zlib.write_all(&text).unwrap();
        let zlib = zlib.finish().unwrap();
        let mut raw = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
        raw.write_all(&text).unwrap();
        let raw = raw.finish().unwrap();
        for (enc, wire) in [
            ("gzip", gzip(&text)),
            ("x-gzip", gzip(&text)),
            ("deflate", zlib),
            ("deflate", raw),
            ("br", brotli(&text)),
        ] {
            let (f, _) = read_all(Framing::Length(wire.len() as u64), Some(enc), &wire, 7);
            assert_eq!(f.state, BodyState::Complete, "{enc}");
            assert_eq!(f.data, text, "{enc}");
            assert_eq!(f.decoded_len, text.len() as u64);
            assert_eq!(f.wire_len, wire.len() as u64);
            assert!(f.fully_retained);
        }
    }

    #[test]
    fn corrupt_and_unsupported_codings() {
        let (f, _) = read_all(Framing::Length(6), Some("gzip"), b"garbag", 100);
        assert_eq!(f.state, BodyState::DecodeError);
        let (f, _) = read_all(Framing::Length(4), Some("zstd"), b"abcd", 100);
        assert_eq!(f.state, BodyState::NotDecoded);
        assert_eq!(f.data, b"abcd");
        let (f, _) = read_all(Framing::Length(4), Some("gzip, zstd"), b"abcd", 100);
        assert_eq!(f.state, BodyState::NotDecoded);
        assert_eq!(f.data, b"abcd");
        let (f, _) = read_all(Framing::Length(4), Some("gzip, br"), b"abcd", 100);
        assert_eq!(f.state, BodyState::DecodeError);
        let (f, _) = read_all(Framing::Length(4), Some("identity"), b"abcd", 100);
        assert_eq!(f.state, BodyState::Complete);
    }

    #[test]
    fn truncated_gzip_is_incomplete() {
        let wire = gzip(&[7u8; 10_000]);
        let half = &wire[..wire.len() / 2];
        let mut sh = shared();
        let mut r = open(Framing::Length(wire.len() as u64), Some("gzip"), &mut sh);
        r.feed(half, &mut sh);
        let f = r.finish(false, &mut sh);
        assert_eq!(f.state, BodyState::Incomplete);
        assert_eq!(sh.decoders, 0);
    }

    fn bomb_config(max_body: u64, ratio: u64) -> Shared {
        Shared::new(HttpConfig {
            max_body_bytes: max_body,
            max_decompression_ratio: ratio,
            ..storing()
        })
    }

    #[test]
    fn gzip_bomb_is_cut_at_the_body_limit() {
        // 64 MiB of zeros compress to about 64 KiB: a ratio around 1000.
        let wire = gzip(&vec![0u8; 64 * 1024 * 1024]);
        assert!(wire.len() < 100 * 1024);
        // Ratio check disabled: the size bound stops decoding.
        let mut sh = bomb_config(8 * 1024 * 1024, u64::MAX);
        let mut r = open(Framing::Length(wire.len() as u64), Some("gzip"), &mut sh);
        r.feed(&wire, &mut sh);
        let f = r.finish(true, &mut sh);
        assert_eq!(f.state, BodyState::Truncated);
        assert_eq!(f.decoded_len, 8 * 1024 * 1024);
        assert!(f.data.len() <= 8 * 1024 * 1024);
        assert!(!f.fully_retained);
        // Default ratio: stopped early as a bomb.
        let mut sh = shared();
        let mut r = open(Framing::Length(wire.len() as u64), Some("gzip"), &mut sh);
        r.feed(&wire, &mut sh);
        let f = r.finish(true, &mut sh);
        assert_eq!(f.state, BodyState::Bomb);
        assert!(f.decoded_len < 64 * 1024 * 1024);
    }

    #[test]
    fn brotli_bomb_is_bounded() {
        let wire = brotli(&vec![b'a'; 32 * 1024 * 1024]);
        assert!(wire.len() < 64 * 1024, "{}", wire.len());
        let mut sh = bomb_config(4 * 1024 * 1024, u64::MAX);
        let mut r = open(Framing::Length(wire.len() as u64), Some("br"), &mut sh);
        r.feed(&wire, &mut sh);
        let f = r.finish(true, &mut sh);
        assert_eq!(f.state, BodyState::Truncated);
        assert_eq!(f.decoded_len, 4 * 1024 * 1024);
        let mut sh = shared();
        let mut r = open(Framing::Length(wire.len() as u64), Some("br"), &mut sh);
        r.feed(&wire, &mut sh);
        assert_eq!(r.finish(true, &mut sh).state, BodyState::Bomb);
    }

    #[test]
    fn retention_budget_is_shared_and_released() {
        let mut sh = Shared::new(HttpConfig {
            max_retained_bytes: 10,
            ..storing()
        });
        let mut a = open(Framing::Length(8), None, &mut sh);
        let mut b = open(Framing::Length(8), None, &mut sh);
        a.feed(b"aaaaaaaa", &mut sh);
        assert_eq!(sh.retained, 8);
        b.feed(b"bbbbbbbb", &mut sh);
        assert_eq!(sh.retained, 10);
        let fb = b.finish(true, &mut sh);
        assert_eq!(fb.data, b"bb");
        assert!(!fb.fully_retained);
        assert_eq!(fb.decoded_len, 8);
        let fa = a.finish(true, &mut sh);
        assert!(fa.fully_retained);
        assert_eq!(sh.retained, 0);
    }

    #[test]
    fn decoder_slots_are_bounded() {
        let mut sh = Shared::new(HttpConfig {
            max_decoders: 1,
            ..storing()
        });
        let a = open(Framing::Length(8), Some("gzip"), &mut sh);
        let b = open(Framing::Length(8), Some("gzip"), &mut sh);
        assert_eq!(sh.decoders, 1);
        assert_eq!(b.finish(true, &mut sh).state, BodyState::Incomplete);
        a.discard(&mut sh);
        assert_eq!(sh.decoders, 0);
    }

    #[test]
    fn gaps_inside_a_known_length_keep_the_framing() {
        let mut sh = shared();
        let mut r = open(Framing::Length(10), None, &mut sh);
        r.feed(b"abc", &mut sh);
        assert!(r.gap(4, &mut sh));
        let fed = r.feed(b"xyzNEXT", &mut sh);
        assert_eq!(fed.used, 3);
        assert!(fed.done);
        let f = r.finish(true, &mut sh);
        assert_eq!(f.state, BodyState::Incomplete);
        assert_eq!(f.wire_len, 10);
        assert_eq!(f.data, b"abc");
        // A gap past the end of the body loses the framing.
        let mut r = open(Framing::Length(10), None, &mut sh);
        assert!(!r.gap(11, &mut sh));
        r.discard(&mut sh);
    }

    #[test]
    fn coding_parser() {
        use Coding::{Brotli, Deflate, Gzip};
        assert_eq!(codings(None), Codings::Identity);
        assert_eq!(codings(Some(" GZIP ")), Codings::Decode(vec![Gzip]));
        assert_eq!(codings(Some("identity, br")), Codings::Decode(vec![Brotli]));
        assert_eq!(codings(Some("identity,")), Codings::Identity);
        assert_eq!(codings(Some("compress")), Codings::Unsupported);
        assert_eq!(
            codings(Some("deflate, gzip,br")),
            Codings::Decode(vec![Deflate, Gzip, Brotli])
        );
        assert_eq!(
            codings(Some("gzip, gzip, gzip, gzip")),
            Codings::Unsupported
        );
    }

    #[test]
    fn stacked_codings_are_undone_in_reverse_order() {
        let text = b"Stacked content codings, applied one after the other. ".repeat(40);
        let mut raw = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
        raw.write_all(&text).unwrap();
        let deflated = raw.finish().unwrap();
        // `deflate, gzip, br`: deflate applied first, brotli last (on the wire).
        let wire = brotli(&gzip(&deflated));
        for step in [1, 5, 4096] {
            let (f, _) = read_all(
                Framing::Length(wire.len() as u64),
                Some("deflate, gzip, br"),
                &wire,
                step,
            );
            assert_eq!(f.state, BodyState::Complete, "step {step}");
            assert_eq!(f.data, text);
            assert_eq!(f.decoded_len, text.len() as u64);
        }
        // Listed in the wrong order: the outer stream is not brotli.
        let (f, _) = read_all(
            Framing::Length(wire.len() as u64),
            Some("br, gzip"),
            &wire,
            100,
        );
        assert_eq!(f.state, BodyState::DecodeError);
        // More codings than undone: kept as received.
        let (f, _) = read_all(
            Framing::Length(wire.len() as u64),
            Some("gzip, gzip, gzip, br"),
            &wire,
            100,
        );
        assert_eq!(f.state, BodyState::NotDecoded);
        assert_eq!(f.decoded_len, wire.len() as u64);
    }

    #[test]
    fn a_bomb_inside_an_inner_coding_is_stopped() {
        // The inner stream is 100 000 empty gzip members (about 2 MB that decode to nothing),
        // the outer gzip of it is a few kilobytes: only the intermediate output is large.
        let inner = gzip(b"").repeat(100_000);
        let wire = gzip(&inner);
        assert!(wire.len() * 250 < inner.len());
        let mut sh = shared();
        let mut r = open(
            Framing::Length(wire.len() as u64),
            Some("gzip, gzip"),
            &mut sh,
        );
        r.feed(&wire, &mut sh);
        let f = r.finish(true, &mut sh);
        assert_eq!(f.state, BodyState::Bomb);
        assert_eq!((sh.decoders, sh.retained), (0, 0));
        // Ratio check off: the intermediate stream is cut at the body limit.
        let mut sh = bomb_config(1024 * 1024, u64::MAX);
        let mut r = open(
            Framing::Length(wire.len() as u64),
            Some("gzip, gzip"),
            &mut sh,
        );
        r.feed(&wire, &mut sh);
        let f = r.finish(true, &mut sh);
        assert_eq!(f.state, BodyState::Truncated);
        assert_eq!(f.decoded_len, 0);
        // The same stream decodes completely when allowed.
        let mut sh = bomb_config(64 * 1024 * 1024, u64::MAX);
        let mut r = open(
            Framing::Length(wire.len() as u64),
            Some("gzip, gzip"),
            &mut sh,
        );
        r.feed(&wire, &mut sh);
        assert_eq!(r.finish(true, &mut sh).state, BodyState::Complete);
    }

    #[test]
    fn stacked_codings_take_one_decoder_slot_each() {
        let mut sh = Shared::new(HttpConfig {
            max_decoders: 2,
            max_brotli_decoders: 1,
            ..storing()
        });
        let a = open(Framing::Length(8), Some("gzip, br"), &mut sh);
        assert_eq!((sh.decoders, sh.brotli), (2, 1));
        let b = open(Framing::Length(8), Some("gzip"), &mut sh);
        assert_eq!(b.finish(true, &mut sh).state, BodyState::Incomplete);
        a.discard(&mut sh);
        assert_eq!((sh.decoders, sh.brotli), (0, 0));
        let c = open(Framing::Length(8), Some("br, br"), &mut sh);
        assert_eq!(sh.brotli, 0, "two brotli decoders over the bound of one");
        c.discard(&mut sh);
    }

    #[test]
    fn brotli_decoders_have_their_own_bound() {
        // Idle brotli streams announcing a 16 MiB window: only `max_brotli_decoders` of them
        // get a decoder, the others are kept encoded.
        let mut sh = Shared::new(HttpConfig {
            max_brotli_decoders: 2,
            ..storing()
        });
        let mut stream = Vec::new();
        {
            let mut w = brotli::CompressorWriter::new(&mut stream, 4096, 9, 24);
            let noise: Vec<u8> = (0..(1u32 << 20))
                .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
                .collect();
            w.write_all(&noise).unwrap();
        }
        let header = stream[..2].to_vec();
        let mut readers: Vec<BodyReader> = (0..5)
            .map(|_| {
                let mut r = open(Framing::Length(1 << 20), Some("br"), &mut sh);
                r.feed(&header, &mut sh);
                r
            })
            .collect();
        assert_eq!((sh.brotli, sh.decoders), (2, 2));
        // gzip still gets decoders.
        let gz = open(Framing::Length(10), Some("gzip"), &mut sh);
        assert_eq!(sh.decoders, 3);
        gz.discard(&mut sh);
        let last = readers.pop().unwrap();
        assert_eq!(last.finish(true, &mut sh).state, BodyState::Incomplete);
        let first = readers.remove(0);
        first.discard(&mut sh);
        assert_eq!(sh.brotli, 1);
        // A slot freed: the next brotli body is decoded again.
        let text = b"brotli again ".repeat(20);
        let wire = brotli(&text);
        let mut r = open(Framing::Length(wire.len() as u64), Some("br"), &mut sh);
        r.feed(&wire, &mut sh);
        assert_eq!(r.finish(true, &mut sh).state, BodyState::Complete);
        for r in readers {
            r.discard(&mut sh);
        }
        assert_eq!((sh.brotli, sh.decoders), (0, 0));
    }

    fn png_body(len: usize) -> Vec<u8> {
        let mut body = b"\x89PNG\r\n\x1a\n".to_vec();
        body.resize(len, 7);
        body
    }

    #[test]
    fn only_image_bodies_are_kept_whole() {
        let mut sh = shared();
        // Not an image: back to the preview once the signature is checked, mid-body.
        let page = vec![b'a'; 100_000];
        let mut r = open(Framing::Length(page.len() as u64), None, &mut sh);
        r.feed(&page[..50_000], &mut sh);
        assert_eq!(sh.retained, 4096, "budget given back before the end");
        r.feed(&page[50_000..], &mut sh);
        let f = r.finish(true, &mut sh);
        assert_eq!((f.data.len(), f.fully_retained), (4096, false));
        assert_eq!(sh.retained, 0);
        // An image: kept whole.
        let png = png_body(100_000);
        let mut r = open(Framing::Length(png.len() as u64), None, &mut sh);
        r.feed(&png, &mut sh);
        assert_eq!(sh.retained, 100_000);
        let f = r.finish(true, &mut sh);
        assert!(f.fully_retained);
        assert_eq!(f.data, png);
        // Preview only (request, partial response...): never more than the preview.
        let mut r = BodyReader::new(
            Framing::Length(png.len() as u64),
            None,
            Retain::Preview,
            &mut sh,
        );
        r.feed(&png, &mut sh);
        assert_eq!(sh.retained, 4096);
        r.discard(&mut sh);
        assert_eq!(sh.retained, 0);
    }

    #[test]
    fn an_abandoned_body_gives_its_bytes_back_at_once() {
        let mut sh = Shared::new(HttpConfig {
            max_retained_bytes: 30_000,
            ..storing()
        });
        // Beyond the shard budget: the image cannot be kept whole, only its preview stays.
        let big = png_body(50_000);
        let mut a = open(Framing::Length(big.len() as u64), None, &mut sh);
        a.feed(&big[..40_000], &mut sh);
        assert_eq!(sh.retained, 4096);
        // Another image of the same shard still fits.
        let small = png_body(20_000);
        let mut b = open(Framing::Length(small.len() as u64), None, &mut sh);
        b.feed(&small, &mut sh);
        assert!(b.finish(true, &mut sh).fully_retained);
        a.feed(&big[40_000..], &mut sh);
        assert!(!a.finish(true, &mut sh).fully_retained);
        assert_eq!(sh.retained, 0);
        // Above its cap (`object_max_bytes`): abandoned as well.
        let mut c = BodyReader::new(
            Framing::Length(big.len() as u64),
            None,
            Retain::Object { max: 10_000 },
            &mut sh,
        );
        c.feed(&big, &mut sh);
        assert_eq!(sh.retained, 4096);
        assert!(!c.finish(true, &mut sh).fully_retained);
        // A gap: the body cannot be complete, its bytes go back.
        let mut d = open(Framing::Length(big.len() as u64), None, &mut sh);
        d.feed(&big[..20_000], &mut sh);
        assert_eq!(sh.retained, 20_000);
        assert!(d.gap(1000, &mut sh));
        assert_eq!(sh.retained, 4096);
        d.discard(&mut sh);
        assert_eq!(sh.retained, 0);
    }

    #[test]
    fn without_storage_only_the_start_of_a_body_is_kept() {
        let mut sh = Shared::new(HttpConfig {
            store_bodies: false,
            ..storing()
        });
        let body = vec![b'a'; 100_000];
        let mut r = open(Framing::Length(body.len() as u64), None, &mut sh);
        r.feed(&body, &mut sh);
        assert_eq!(sh.retained, 4096);
        let f = r.finish(true, &mut sh);
        assert_eq!(f.state, BodyState::Complete);
        assert_eq!(f.decoded_len, 100_000);
        assert_eq!(f.data.len(), 4096);
        assert!(!f.fully_retained);
        assert_eq!(sh.retained, 0);
    }

    #[test]
    fn a_gap_covering_the_rest_of_a_chunk_keeps_the_framing() {
        let mut sh = shared();
        let mut r = open(Framing::Chunked, None, &mut sh);
        r.feed(b"5\r\nab", &mut sh);
        assert!(r.gap(3, &mut sh));
        let fed = r.feed(b"\r\n2\r\nok\r\n0\r\n\r\nNEXT", &mut sh);
        assert!(fed.done);
        let f = r.finish(true, &mut sh);
        assert_eq!(f.state, BodyState::Incomplete);
        assert_eq!(f.decoded_len, 4);
    }

    #[test]
    fn a_gap_does_not_hide_a_size_stop() {
        let wire = gzip(&vec![0u8; 4 * 1024 * 1024]);
        let mut sh = bomb_config(1024 * 1024, u64::MAX);
        let total = wire.len() as u64 + 1000;
        let mut r = open(Framing::Length(total), Some("gzip"), &mut sh);
        r.feed(&wire, &mut sh);
        assert!(r.gap(500, &mut sh));
        let f = r.finish(true, &mut sh);
        assert_eq!(f.state, BodyState::Truncated);
    }
}
