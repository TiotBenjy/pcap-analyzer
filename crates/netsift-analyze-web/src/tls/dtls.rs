//! DTLS over UDP (RFC 6347 for DTLS 1.0 and 1.2, RFC 9147 for DTLS 1.3): record layer and
//! handshake reassembly of one direction.
//!
//! A datagram carries one or more whole records (13-byte header: type, version, epoch, sequence
//! number, length). Handshake messages carry a 12-byte header (type, length, `message_seq`,
//! fragment offset and length): a message may be split into fragments, sent in any order and
//! retransmitted. [`DtlsDir`] rebuilds the plaintext messages of epoch 0 in `message_seq` order
//! and hands them to the analyzer in the TLS form (4-byte header), so that the TLS decoding of the
//! hellos and certificates is shared; the differences of the hellos are handled by
//! [`client_hello_as_tls`] and [`parse_server_hello`].
//!
//! Records of a later epoch are encrypted and skipped; DTLS 1.3 encrypted records use the unified
//! header (first bits `001`), read as application data like the TLS 1.3 encrypted records over TCP.
//! Nothing is decrypted and no key material is looked at.
//!
//! Bounds: a message longer than the analyzer bound is dropped, at most [`MAX_PENDING`] messages
//! are rebuilt at a time per direction with at most [`MAX_RANGES`] disjoint received ranges and
//! [`MAX_PARTS`] kept fragments each (more drop the message). Only the bytes received are held
//! (fragments kept as received, a fragment already covered or empty is not kept), at most the
//! analyzer bound plus [`SLACK`] per direction (a fragment beyond it is ignored). The bytes held
//! are counted at their cost, not their length: a kept fragment costs its list entry plus
//! [`PART_COST`] and at least [`MIN_ALLOC`] bytes, so a one-byte fragment at the end of a long
//! message costs some tens of bytes, not the message. The message is put together once complete. `message_seq` does not wrap: past 65,535 nothing more is handed
//! over. Hostile input never panics.

use super::hello::{self, ServerHello};
use super::stream::Event;

/// Record header length (RFC 6347 4.1).
pub const HEADER: usize = 13;
/// Handshake message header length (RFC 6347 4.2.2).
pub const HS_HEADER: usize = 12;
/// Messages rebuilt at the same time per direction.
pub const MAX_PENDING: usize = 4;
/// Disjoint byte ranges received per message: more fragments than this drop the message.
pub const MAX_RANGES: usize = 32;
/// Fragments kept per message (a 128 KiB message in fragments of 128 bytes): more drop the
/// message.
pub const MAX_PARTS: usize = 1024;
/// Bytes a direction may hold beyond the analyzer's message bound (fragment and range lists,
/// overlapping fragments, the small messages that follow a long one): about twice the bound per
/// flow.
pub const SLACK: usize = 16 * 1024;
/// Allocator bookkeeping counted per kept fragment, on top of its list entry.
pub const PART_COST: usize = 16;
/// Smallest allocation counted for the bytes of a kept fragment.
pub const MIN_ALLOC: usize = 16;
/// Size of an entry of a fragment list.
const PART_ENTRY: usize = std::mem::size_of::<(usize, Vec<u8>)>();
/// Size of an entry of a range list.
const RANGE_ENTRY: usize = std::mem::size_of::<(usize, usize)>();

/// Cost of keeping a fragment of `len` bytes, its list entry aside.
fn part_cost(len: usize) -> usize {
    len.max(MIN_ALLOC).saturating_add(PART_COST)
}

const CHANGE_CIPHER_SPEC: u8 = 20;
const ALERT: u8 = 21;
const HANDSHAKE: u8 = 22;
const APPLICATION_DATA: u8 = 23;
const TLS12_CID: u8 = 25;
const ACK: u8 = 26;

/// DTLS 1.0, 1.2 and 1.3 version values (one's complement of 1.0, 1.2, 1.3).
pub const DTLS_1_0: u16 = 0xfeff;
pub const DTLS_1_2: u16 = 0xfefd;
pub const DTLS_1_3: u16 = 0xfefc;

/// A DTLS version value (`0xfeXX`): record versions and hello versions.
pub fn is_dtls_version(v: u16) -> bool {
    v >> 8 == 0xfe
}

/// Handshake type carried by a datagram that starts a DTLS handshake: a plaintext handshake
/// record of epoch 0 whose first message is a `ClientHello` (1), a `ServerHello` (2) or a
/// `HelloVerifyRequest` (3), starting at offset 0.
pub fn hello_type(datagram: &[u8]) -> Option<u8> {
    let header = datagram.first_chunk::<HEADER>()?;
    let [kind, major, minor, e0, e1, ..] = *header;
    let version = u16::from_be_bytes([major, minor]);
    if kind != HANDSHAKE || !is_dtls_version(version) || [e0, e1] != [0, 0] {
        return None;
    }
    let msg = datagram.get(HEADER..)?.first_chunk::<HS_HEADER>()?;
    let [hs_type, _, _, _, _, _, o0, o1, o2, ..] = *msg;
    ((1..=3).contains(&hs_type) && [o0, o1, o2] == [0, 0, 0]).then_some(hs_type)
}

/// `random` of the `ClientHello` that starts `datagram` (see [`hello_type`]), when its first
/// fragment carries it.
pub fn client_random(datagram: &[u8]) -> Option<&[u8]> {
    let at = HEADER + HS_HEADER + 2;
    datagram.get(at..at + 32)
}

fn u24(b: [u8; 3]) -> usize {
    usize::try_from(u32::from_be_bytes([0, b[0], b[1], b[2]])).unwrap_or(usize::MAX)
}

/// A handshake message being rebuilt from its fragments.
#[derive(Debug)]
struct Pending {
    seq: u16,
    kind: u8,
    len: usize,
    /// Fragments as received (offset, bytes), in arrival order: a later one wins on overlap.
    parts: Vec<(usize, Vec<u8>)>,
    /// Received byte ranges, sorted and disjoint.
    ranges: Vec<(usize, usize)>,
}

impl Pending {
    /// Bytes held: the fragment and range lists at their capacity, and each kept fragment at its
    /// cost ([`part_cost`]).
    fn held(&self) -> usize {
        let lists = PART_ENTRY
            .saturating_mul(self.parts.capacity())
            .saturating_add(RANGE_ENTRY.saturating_mul(self.ranges.capacity()));
        self.parts
            .iter()
            .map(|(_, b)| part_cost(b.capacity()))
            .fold(lists, usize::saturating_add)
    }

    /// Bytes added by keeping one more fragment of `len` bytes, growth of the fragment and range
    /// lists included.
    fn cost_of_push(&self, len: usize) -> usize {
        // A full `Vec` at least doubles, from 4 entries for entries of these sizes.
        let growth = |len: usize, capacity: usize, entry: usize| {
            if len == capacity {
                entry.saturating_mul(capacity.max(4))
            } else {
                0
            }
        };
        part_cost(len)
            .saturating_add(growth(self.parts.len(), self.parts.capacity(), PART_ENTRY))
            .saturating_add(growth(
                self.ranges.len(),
                self.ranges.capacity(),
                RANGE_ENTRY,
            ))
    }

    /// True when `[start, end)` was already received whole.
    fn covers(&self, start: usize, end: usize) -> bool {
        self.ranges.iter().any(|&(s, e)| s <= start && end <= e)
    }

    /// The whole message, once complete.
    fn assemble(&self) -> Vec<u8> {
        let mut buf = vec![0u8; self.len];
        for (offset, bytes) in &self.parts {
            if let Some(slot) = buf.get_mut(*offset..offset.saturating_add(bytes.len())) {
                slot.copy_from_slice(bytes);
            }
        }
        buf
    }

    fn complete(&self) -> bool {
        self.len == 0 || self.ranges.first() == Some(&(0, self.len))
    }

    /// Adds `[start, end)`; false when the message has too many holes to follow.
    fn add(&mut self, start: usize, end: usize) -> bool {
        if start >= end {
            return true;
        }
        let mut merged = (start, end);
        self.ranges.retain(|&(s, e)| {
            if e < merged.0 || s > merged.1 {
                true
            } else {
                merged = (merged.0.min(s), merged.1.max(e));
                false
            }
        });
        let at = self.ranges.partition_point(|&(s, _)| s < merged.0);
        self.ranges.insert(at, merged);
        self.ranges.len() <= MAX_RANGES
    }
}

/// DTLS parser of one direction (the datagrams of one side of a UDP flow).
#[derive(Debug, Default)]
pub struct DtlsDir {
    /// `message_seq` of the next message to hand over (the first one seen, then in order);
    /// 65,536 once the last one was handed over.
    next_seq: Option<u32>,
    pending: Vec<Pending>,
    /// A `ChangeCipherSpec` was seen: later records of this side are encrypted.
    pub encrypted: bool,
    /// DTLS 1.3 negotiated: no `ChangeCipherSpec` meaning (it is never sent).
    pub tls13: bool,
}

impl DtlsDir {
    /// Bytes held in memory.
    pub fn buffered(&self) -> usize {
        self.pending
            .iter()
            .map(Pending::held)
            .fold(0, usize::saturating_add)
    }

    /// Drops the messages being rebuilt (memory bound reached); the order of the messages
    /// already handed over is kept.
    pub fn abandon(&mut self) {
        self.pending = Vec::new();
    }

    /// Parses one datagram, appending what it carried to `events`. Handshake messages longer
    /// than `max_message` bytes are ignored.
    pub fn feed(&mut self, mut data: &[u8], max_message: usize, events: &mut Vec<Event>) {
        while let Some(&first) = data.first() {
            if first & 0xe0 == 0x20 {
                // DTLS 1.3 unified header: encrypted (RFC 9147 4).
                events.push(Event::ApplicationData);
                data = unified_rest(data);
                continue;
            }
            let Some(&[kind, major, minor, e0, e1, _, _, _, _, _, _, l0, l1]) =
                data.first_chunk::<HEADER>()
            else {
                return;
            };
            if !is_dtls_version(u16::from_be_bytes([major, minor])) {
                return;
            }
            let len = usize::from(u16::from_be_bytes([l0, l1]));
            let Some(body) = data.get(HEADER..HEADER.saturating_add(len)) else {
                return; // truncated record: the rest of the datagram is lost
            };
            data = data.get(HEADER.saturating_add(len)..).unwrap_or_default();
            let epoch = u16::from_be_bytes([e0, e1]);
            match kind {
                CHANGE_CIPHER_SPEC => {
                    if !self.tls13 {
                        self.encrypted = true;
                    }
                    events.push(Event::ChangeCipherSpec);
                }
                ALERT if epoch == 0 => {
                    if let [level, description] = *body {
                        events.push(Event::Alert(level, description));
                    }
                }
                HANDSHAKE if epoch == 0 => self.handshake(body, max_message, events),
                APPLICATION_DATA | TLS12_CID => events.push(Event::ApplicationData),
                ALERT | HANDSHAKE | ACK => {}
                _ => return, // not DTLS anymore: the rest of the datagram is ignored
            }
        }
    }

    /// The fragments of one plaintext handshake record.
    fn handshake(&mut self, mut body: &[u8], max_message: usize, events: &mut Vec<Event>) {
        while let Some(&[kind, l0, l1, l2, s0, s1, o0, o1, o2, f0, f1, f2]) =
            body.first_chunk::<HS_HEADER>()
        {
            let len = u24([l0, l1, l2]);
            let seq = u16::from_be_bytes([s0, s1]);
            let offset = u24([o0, o1, o2]);
            let frag_len = u24([f0, f1, f2]);
            let Some(fragment) = body.get(HS_HEADER..HS_HEADER.saturating_add(frag_len)) else {
                return;
            };
            body = body
                .get(HS_HEADER.saturating_add(frag_len)..)
                .unwrap_or_default();
            if len > max_message || offset.saturating_add(frag_len) > len {
                continue;
            }
            self.fragment(kind, len, seq, offset, fragment, max_message);
        }
        self.drain(events);
    }

    /// One fragment; ignored when it would take the bytes held by the direction past
    /// `max_message` plus [`SLACK`]. An empty fragment only stands for a message of length 0: it
    /// is never kept.
    fn fragment(
        &mut self,
        kind: u8,
        len: usize,
        seq: u16,
        offset: usize,
        fragment: &[u8],
        max_message: usize,
    ) {
        if fragment.is_empty() && len > 0 {
            return; // carries nothing
        }
        let next = *self.next_seq.get_or_insert(u32::from(seq));
        if u32::from(seq) < next {
            return; // retransmission of a message already handed over
        }
        let held = self.buffered();
        let at = match self.pending.iter().position(|p| p.seq == seq) {
            Some(at) => at,
            None if self.pending.len() < MAX_PENDING => {
                self.pending.push(Pending {
                    seq,
                    kind,
                    len,
                    parts: Vec::new(),
                    ranges: Vec::new(),
                });
                self.pending.len() - 1
            }
            None => return,
        };
        let Some(p) = self.pending.get_mut(at) else {
            return;
        };
        if p.kind != kind || p.len != len {
            return; // inconsistent fragment: ignored
        }
        if fragment.is_empty() {
            return; // message of length 0: complete as is
        }
        let end = offset.saturating_add(fragment.len());
        if p.covers(offset, end) {
            return; // retransmitted fragment
        }
        if p.parts.len() >= MAX_PARTS {
            self.pending.remove(at);
            return;
        }
        if held.saturating_add(p.cost_of_push(fragment.len())) > max_message.saturating_add(SLACK) {
            if p.parts.is_empty() {
                self.pending.remove(at);
            }
            return;
        }
        p.parts.push((offset, fragment.to_vec()));
        if !p.add(offset, end) {
            self.pending.remove(at);
        }
    }

    /// Hands over the complete messages, in order. When every slot holds a message after a
    /// missing one (lost datagram), the missing one is given up.
    fn drain(&mut self, events: &mut Vec<Event>) {
        loop {
            let Some(next) = self.next_seq else { return };
            match self.pending.iter().position(|p| u32::from(p.seq) == next) {
                Some(at) if self.pending.get(at).is_some_and(Pending::complete) => {
                    let p = self.pending.remove(at);
                    let mut msg = Vec::with_capacity(p.len.saturating_add(4));
                    msg.push(p.kind);
                    let len = u32::try_from(p.len).unwrap_or(0).to_be_bytes();
                    msg.extend_from_slice(len.get(1..).unwrap_or_default());
                    msg.extend_from_slice(&p.assemble());
                    events.push(Event::Handshake(msg));
                    self.next_seq = Some(next.saturating_add(1));
                }
                None if self.pending.len() >= MAX_PENDING => {
                    self.next_seq = self.pending.iter().map(|p| u32::from(p.seq)).min();
                }
                _ => return,
            }
        }
    }
}

/// What follows a unified-header record (RFC 9147 4): the rest of the datagram when the record
/// has no length field or a connection id (whose length was negotiated, unknown here).
fn unified_rest(data: &[u8]) -> &[u8] {
    let Some(&first) = data.first() else {
        return data;
    };
    let cid = first & 0x10 != 0;
    let seq_len = if first & 0x08 != 0 { 2 } else { 1 };
    let has_len = first & 0x04 != 0;
    if cid || !has_len {
        return &[];
    }
    let Some(&[l0, l1]) = data.get(1 + seq_len..).and_then(|d| d.first_chunk::<2>()) else {
        return &[];
    };
    let start = 1 + seq_len + 2;
    data.get(start.saturating_add(usize::from(u16::from_be_bytes([l0, l1])))..)
        .unwrap_or_default()
}

/// A DTLS `ClientHello` body in the TLS layout: the `cookie` vector (RFC 6347 4.2.1), after the
/// session id, is removed.
pub fn client_hello_as_tls(body: &[u8]) -> Option<Vec<u8>> {
    let sid_len = usize::from(*body.get(34)?);
    let cookie_at = 35usize.checked_add(sid_len)?;
    let cookie_len = usize::from(*body.get(cookie_at)?);
    let rest = body.get(cookie_at.checked_add(1)?.checked_add(cookie_len)?..)?;
    let mut out = Vec::with_capacity(cookie_at.saturating_add(rest.len()));
    out.extend_from_slice(body.get(..cookie_at)?);
    out.extend_from_slice(rest);
    Some(out)
}

/// Decodes a DTLS `ServerHello` body: same layout as TLS 1.2, with a DTLS version that the TLS
/// decoder does not accept, so it reads a copy carrying TLS 1.2 and the version is put back.
pub fn parse_server_hello(body: &[u8]) -> Option<ServerHello> {
    let (&[v0, v1], rest) = body.split_first_chunk::<2>()?;
    let mut copy = Vec::with_capacity(body.len());
    copy.extend_from_slice(&0x0303u16.to_be_bytes());
    copy.extend_from_slice(rest);
    let mut sh = hello::parse_server_hello(&copy)?;
    sh.legacy_version = u16::from_be_bytes([v0, v1]);
    Some(sh)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(kind: u8, epoch: u16, body: &[u8]) -> Vec<u8> {
        let mut out = vec![kind, 0xfe, 0xfd];
        out.extend_from_slice(&epoch.to_be_bytes());
        out.extend_from_slice(&[0; 6]);
        out.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    fn fragment(kind: u8, seq: u16, total: &[u8], offset: usize, len: usize) -> Vec<u8> {
        let mut out = vec![kind];
        out.extend_from_slice(&u32::try_from(total.len()).unwrap().to_be_bytes()[1..]);
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(&u32::try_from(offset).unwrap().to_be_bytes()[1..]);
        out.extend_from_slice(&u32::try_from(len).unwrap().to_be_bytes()[1..]);
        out.extend_from_slice(&total[offset..offset + len]);
        out
    }

    fn tls_form(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![kind];
        out.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes()[1..]);
        out.extend_from_slice(body);
        out
    }

    fn run(datagrams: &[Vec<u8>]) -> (DtlsDir, Vec<Event>) {
        let mut d = DtlsDir::default();
        let mut events = Vec::new();
        for dg in datagrams {
            d.feed(dg, 1024, &mut events);
        }
        (d, events)
    }

    #[test]
    fn hello_detection() {
        let body = [7u8; 20];
        let dg = record(HANDSHAKE, 0, &fragment(1, 0, &body, 0, 20));
        assert_eq!(hello_type(&dg), Some(1));
        let mut tls = dg.clone();
        tls[1..3].copy_from_slice(&[3, 3]);
        assert_eq!(hello_type(&tls), None);
        let later = record(HANDSHAKE, 1, &fragment(1, 0, &body, 0, 20));
        assert_eq!(hello_type(&later), None);
        let middle = record(HANDSHAKE, 0, &fragment(1, 0, &body, 4, 10));
        assert_eq!(hello_type(&middle), None);
        assert_eq!(hello_type(&dg[..20]), None);
    }

    #[test]
    fn fragments_out_of_order_retransmitted_and_shared() {
        let a: Vec<u8> = (0..60).collect();
        let b = [9u8; 10];
        // Second half first, a retransmitted first half, then the next message in the same record.
        let dgs = vec![
            record(HANDSHAKE, 0, &fragment(11, 0, &a, 30, 30)),
            record(HANDSHAKE, 0, &fragment(11, 0, &a, 0, 40)),
            [
                record(HANDSHAKE, 0, &fragment(11, 0, &a, 0, 30)),
                record(HANDSHAKE, 0, &fragment(14, 1, &b, 0, 10)),
            ]
            .concat(),
        ];
        let (d, events) = run(&dgs);
        assert_eq!(
            events,
            vec![
                Event::Handshake(tls_form(11, &a)),
                Event::Handshake(tls_form(14, &b))
            ]
        );
        assert_eq!(d.buffered(), 0);
    }

    #[test]
    fn epochs_alerts_and_unified_headers() {
        let dgs = vec![
            [
                record(CHANGE_CIPHER_SPEC, 0, &[1]),
                record(HANDSHAKE, 1, &[0xaa; 40]),
            ]
            .concat(),
            record(ALERT, 0, &[2, 40]),
            record(ALERT, 1, &[0xbb; 20]),
            record(APPLICATION_DATA, 1, &[0xcc; 30]),
            // Unified header with sequence and length, then a plain record.
            [
                vec![0x2c, 0, 1, 0, 3, 1, 2, 3],
                record(APPLICATION_DATA, 1, &[1]),
            ]
            .concat(),
        ];
        let (d, events) = run(&dgs);
        assert_eq!(
            events,
            vec![
                Event::ChangeCipherSpec,
                Event::Alert(2, 40),
                Event::ApplicationData,
                Event::ApplicationData,
                Event::ApplicationData,
            ]
        );
        assert!(d.encrypted);
    }

    #[test]
    fn lost_message_is_given_up_when_the_slots_are_full() {
        let m = [5u8; 8];
        let dgs: Vec<Vec<u8>> = (1..=4)
            .map(|seq| record(HANDSHAKE, 0, &fragment(12, seq, &m, 0, 8)))
            .collect();
        let mut d = DtlsDir {
            next_seq: Some(0),
            ..DtlsDir::default()
        };
        let mut events = Vec::new();
        for dg in &dgs {
            d.feed(dg, 1024, &mut events);
        }
        assert_eq!(events.len(), 4);
    }

    /// A fragment at the end of a long message costs its own bytes; a direction never holds
    /// more than the bound plus the slack; `abandon` keeps the order.
    #[test]
    fn held_bytes_are_the_bytes_received() {
        let max = 128 * 1024;
        let long = vec![3u8; max];
        let mut d = DtlsDir::default();
        let mut events = Vec::new();
        for seq in 0..4u16 {
            let dg = record(HANDSHAKE, 0, &fragment(11, seq, &long, max - 1, 1));
            d.feed(&dg, max, &mut events);
        }
        assert_eq!(events, Vec::new());
        assert!(d.buffered() < 4 * 1024, "{}", d.buffered());
        // Inflating a message fragment after fragment stops at the bound.
        let mut d = DtlsDir::default();
        for offset in (0..max).step_by(1000) {
            let n = 1000.min(max - offset);
            let dg = record(HANDSHAKE, 0, &fragment(11, 1, &long, offset, n));
            d.feed(&dg, max, &mut events);
            let dg = record(HANDSHAKE, 0, &fragment(12, 2, &long, offset, n));
            d.feed(&dg, max, &mut events);
        }
        assert!(d.buffered() <= max + SLACK, "{}", d.buffered());
        d.abandon();
        assert_eq!((d.buffered(), d.next_seq), (0, Some(1)));
    }

    /// Fragments kept by a direction, counted apart from `buffered`.
    fn kept(d: &DtlsDir) -> usize {
        d.pending.iter().map(|p| p.parts.len()).sum()
    }

    /// Empty fragments of a message that is not empty are never kept; an empty message is still
    /// handed over.
    #[test]
    fn empty_fragments_are_not_kept() {
        let m = vec![1u8; 100];
        let mut d = DtlsDir::default();
        let mut events = Vec::new();
        for i in 0..10_000usize {
            let dg = record(HANDSHAKE, 0, &fragment(11, 0, &m, i % 100, 0));
            d.feed(&dg, 1024, &mut events);
        }
        assert_eq!((kept(&d), d.pending.len(), d.buffered()), (0, 0, 0));
        assert_eq!(events, Vec::new());
        d.feed(
            &record(HANDSHAKE, 0, &fragment(14, 0, &[], 0, 0)),
            1024,
            &mut events,
        );
        assert_eq!(events, vec![Event::Handshake(tls_form(14, &[]))]);
        assert_eq!(kept(&d), 0);
    }

    /// One-byte fragments cost their list entry and allocation: the bytes held, counted from the
    /// number of fragments kept, stay under the bound, and a message never keeps more than
    /// `MAX_PARTS` fragments.
    #[test]
    fn tiny_fragments_are_counted_at_their_cost() {
        let floor = PART_ENTRY + MIN_ALLOC + PART_COST;
        for max in [1024, 128 * 1024] {
            let m = vec![2u8; max];
            let mut d = DtlsDir::default();
            let mut events = Vec::new();
            let mut most = 0;
            for i in 0..10_000usize {
                let dg = record(HANDSHAKE, 0, &fragment(11, 0, &m, i % (max - 1), 1));
                d.feed(&dg, max, &mut events);
                let n = kept(&d);
                most = most.max(n);
                assert!(n <= MAX_PARTS, "{n}");
                assert!(n * floor <= max + SLACK, "{max}: {n} fragments");
                assert!(d.buffered() >= n * floor, "{max}: {}", d.buffered());
                assert!(d.buffered() <= max + SLACK, "{max}: {}", d.buffered());
            }
            assert_eq!(events, Vec::new());
            if max > 1024 {
                assert_eq!(most, MAX_PARTS);
            } else {
                assert!(most > 100, "{most}");
            }
        }
    }

    /// `message_seq` 65,535 handed over: no message is accepted again.
    #[test]
    fn message_seq_does_not_wrap() {
        let m = [5u8; 8];
        let mut d = DtlsDir::default();
        let mut events = Vec::new();
        for seq in [u16::MAX, 0, 1, u16::MAX] {
            d.feed(
                &record(HANDSHAKE, 0, &fragment(12, seq, &m, 0, 8)),
                1024,
                &mut events,
            );
        }
        assert_eq!(events.len(), 1);
    }

    #[test]
    fn hostile_lengths() {
        // Message above the bound, fragment beyond its message, truncated record and header.
        let big = vec![0u8; 2000];
        let (d, events) = run(&[
            record(HANDSHAKE, 0, &fragment(11, 0, &big, 0, 2000)),
            record(
                HANDSHAKE,
                0,
                &[1, 0, 0, 10, 0, 0, 0, 0, 8, 0, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8],
            ),
            record(HANDSHAKE, 0, &[1, 0, 0])[..10].to_vec(),
            vec![HANDSHAKE, 0xfe],
        ]);
        assert_eq!(events.len(), 0);
        assert!(d.buffered() <= 1024);
        // Too many holes: dropped.
        let m = vec![1u8; 200];
        let holes: Vec<Vec<u8>> = (0..40)
            .map(|i| record(HANDSHAKE, 0, &fragment(11, 0, &m, i * 4, 1)))
            .collect();
        let (d, events) = run(&holes);
        assert_eq!(events.len(), 0);
        assert!(d.pending.iter().all(|p| p.ranges.len() <= MAX_RANGES));
    }

    #[test]
    fn hello_layouts() {
        // version, random, session id (2 bytes), cookie (3 bytes), then the rest.
        let mut body = vec![0xfe, 0xfd];
        body.extend_from_slice(&[0x11; 32]);
        body.extend_from_slice(&[2, 0xaa, 0xbb, 3, 1, 2, 3, 0, 2, 0xc0, 0x2b, 1, 0]);
        let tls = client_hello_as_tls(&body).unwrap();
        assert_eq!(&tls[34..], &[2, 0xaa, 0xbb, 0, 2, 0xc0, 0x2b, 1, 0]);
        assert!(client_hello_as_tls(&body[..36]).is_none());
        let mut sh = vec![0xfe, 0xfd];
        sh.extend_from_slice(&[0x22; 32]);
        sh.extend_from_slice(&[0, 0xc0, 0x2b, 0, 0, 0]);
        let parsed = parse_server_hello(&sh).unwrap();
        assert_eq!(parsed.legacy_version, DTLS_1_2);
        assert_eq!(parsed.cipher_suite, 0xc02b);
        assert!(parse_server_hello(&[0xfe]).is_none());
    }
}
