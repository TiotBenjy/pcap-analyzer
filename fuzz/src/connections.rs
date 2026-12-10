//! Several TCP connections interleaved in one input (`ftp` target): a control connection and the
//! data connections it announces, a third host, connections that end, restart or expire.
//!
//! Input: a sequence of operations ([`ops`]), each on one of [`SLOTS`] connection slots. A slot
//! starts as `10.0.0.1:(40000 + slot) -> 10.0.0.2:21` and is redefined by a [`Kind::Define`]
//! operation (its payload: [`Conn::encode`]). [`Crafter`] turns each operation into raw IPv4
//! frames with coherent sequence numbers, which a flow table then reads like a capture
//! ([`drive`]).

use netsift_analyze::dissect::linktype;
use netsift_analyze::flow::{FlowConfig, FlowTable};
use netsift_analyze::{Analyzer, Record};

use crate::{BASE_TS_NS, Fanout, MAX_ITEMS, Sink, finish, step_ns, tcp_flags, tcp_frame};

/// Connection slots of one input.
pub const SLOTS: usize = 8;
/// Addresses of the hosts of the connections (index: 2 bits).
pub const HOSTS: [[u8; 4]; 4] = [[10, 0, 0, 1], [10, 0, 0, 2], [10, 0, 0, 3], [10, 0, 0, 4]];
/// Sequence space skipped by a lost segment (operation with its gap bit).
pub const GAP_BYTES: u32 = 1000;
/// Largest TCP payload put in one crafted frame.
const MAX_PAYLOAD: usize = 8192;

/// The two ends of a connection slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Conn {
    /// Host index ([`HOSTS`]) and port of the side that opens the connection.
    pub client: (u8, u16),
    /// Host index and port of the side that accepts it.
    pub server: (u8, u16),
}

impl Conn {
    /// Initial definition of slot `slot`: a control connection to port 21.
    pub fn initial(slot: usize) -> Self {
        Self {
            client: (0, 40_000 + u16::try_from(slot).unwrap_or(0)),
            server: (1, 21),
        }
    }

    /// Payload of a [`Kind::Define`] operation: host indexes (client in bits 0-1, server in bits
    /// 2-3), client port, server port (big endian).
    pub fn encode(&self) -> [u8; 5] {
        let [ch, cl] = self.client.1.to_be_bytes();
        let [sh, sl] = self.server.1.to_be_bytes();
        [
            (self.client.0 & 3) | ((self.server.0 & 3) << 2),
            ch,
            cl,
            sh,
            sl,
        ]
    }

    /// Reads [`Conn::encode`]; `None` when the payload is shorter.
    pub fn decode(data: &[u8]) -> Option<Self> {
        let [hosts, ch, cl, sh, sl, ..] = data else {
            return None;
        };
        Some(Self {
            client: (hosts & 3, u16::from_be_bytes([*ch, *cl])),
            server: ((hosts >> 2) & 3, u16::from_be_bytes([*sh, *sl])),
        })
    }
}

/// What an operation does on its connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Data (none: a bare acknowledgement).
    Data,
    /// `SYN` from the client, `SYN-ACK` from the server.
    Syn,
    /// `FIN` (after the data of the operation, if any).
    Fin,
    /// `RST`.
    Rst,
    /// Redefines the slot ([`Conn::decode`] of the data) and resets its sequence numbers.
    Define,
}

/// One operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Op<'a> {
    /// Connection slot (`0..SLOTS`).
    pub slot: u8,
    /// Sent by the server side of the slot.
    pub from_server: bool,
    pub kind: Kind,
    /// [`GAP_BYTES`] of sequence space lost before this operation.
    pub gap: bool,
    /// Time step before it ([`crate::step_ns`]).
    pub step: u8,
    pub data: &'a [u8],
}

impl Op<'_> {
    fn head(&self) -> u8 {
        let kind = match self.kind {
            Kind::Data => 0,
            Kind::Syn => 1,
            Kind::Fin => 2,
            Kind::Rst => 3,
            Kind::Define => 4,
        };
        (self.slot & 7)
            | (u8::from(self.from_server) << 3)
            | (kind << 4)
            | (u8::from(self.gap) << 7)
    }
}

/// Operations of an input. Per operation: a head byte (bits 0-2: slot, bit 3: sent by the
/// server, bits 4-6: kind, 0 data, 1 `SYN`, 2 `FIN`, 3 `RST`, 4 define, other values data; bit 7:
/// gap), a time step byte, a little-endian `u16` length, then the data.
pub fn ops(mut data: &[u8]) -> Vec<Op<'_>> {
    let mut out = Vec::new();
    while out.len() < MAX_ITEMS {
        let [head, step, lo, hi, rest @ ..] = data else {
            break;
        };
        let len = usize::from(u16::from_le_bytes([*lo, *hi]));
        let (payload, tail) = rest.split_at(len.min(rest.len()));
        let kind = match (head >> 4) & 7 {
            1 => Kind::Syn,
            2 => Kind::Fin,
            3 => Kind::Rst,
            4 => Kind::Define,
            _ => Kind::Data,
        };
        out.push(Op {
            slot: head & 7,
            from_server: head & 8 != 0,
            kind,
            gap: head & 0x80 != 0,
            step: *step,
            data: payload,
        });
        data = tail;
    }
    out
}

/// Appends one operation in the [`ops`] framing (data longer than `u16::MAX` is cut).
pub fn push_op(out: &mut Vec<u8>, op: &Op<'_>) {
    let data = op.data.get(..usize::from(u16::MAX)).unwrap_or(op.data);
    out.push(op.head());
    out.push(op.step);
    let len = u16::try_from(data.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(data);
}

/// Sequence state of one slot.
#[derive(Debug, Clone, Copy)]
struct Slot {
    conn: Conn,
    /// Next sequence number of the client and of the server.
    next: [u32; 2],
}

/// Turns operations into raw IPv4 frames.
#[derive(Debug)]
pub struct Crafter {
    slots: [Slot; SLOTS],
    /// Connections opened so far: each `SYN` takes new initial sequence numbers.
    opened: u32,
}

impl Default for Crafter {
    fn default() -> Self {
        Self {
            slots: std::array::from_fn(|i| Slot {
                conn: Conn::initial(i),
                next: [1, 1],
            }),
            opened: 0,
        }
    }
}

impl Crafter {
    /// The frames of `op` (none for a definition).
    pub fn frames(&mut self, op: &Op<'_>) -> Vec<Vec<u8>> {
        use tcp_flags::{ACK, FIN, PSH, RST, SYN};
        let Some(slot) = self.slots.get_mut(usize::from(op.slot)) else {
            return Vec::new();
        };
        if op.kind == Kind::Define {
            if let Some(conn) = Conn::decode(op.data) {
                slot.conn = conn;
            }
            slot.next = [1, 1];
            return Vec::new();
        }
        let host = |(h, port): (u8, u16)| (HOSTS[usize::from(h & 3)], port);
        let (client, server) = (host(slot.conn.client), host(slot.conn.server));
        let (src, dst, me, peer) = if op.from_server {
            (server, client, 1, 0)
        } else {
            (client, server, 0, 1)
        };
        let mut out = Vec::new();
        if op.kind == Kind::Syn {
            self.opened = self.opened.wrapping_add(1);
            let isn = self
                .opened
                .wrapping_mul(7_919_000)
                .wrapping_add(if op.from_server { 500_000 } else { 0 });
            slot.next[me] = isn.wrapping_add(1);
            let (flags, ack) = if op.from_server {
                (SYN | ACK, slot.next[peer])
            } else {
                (SYN, 0)
            };
            out.push(tcp_frame(src, dst, isn, ack, flags, &[]));
            return out;
        }
        if op.gap {
            slot.next[me] = slot.next[me].wrapping_add(GAP_BYTES);
        }
        let pieces: Vec<&[u8]> = if op.data.is_empty() {
            vec![&[]]
        } else {
            op.data.chunks(MAX_PAYLOAD).collect()
        };
        let last = pieces.len() - 1;
        for (i, piece) in pieces.into_iter().enumerate() {
            let mut flags = ACK | if piece.is_empty() { 0 } else { PSH };
            if i == last {
                match op.kind {
                    Kind::Fin => flags |= FIN,
                    Kind::Rst => flags |= RST,
                    Kind::Data | Kind::Syn | Kind::Define => {}
                }
            }
            out.push(tcp_frame(
                src,
                dst,
                slot.next[me],
                slot.next[peer],
                flags,
                piece,
            ));
            let len = u32::try_from(piece.len()).unwrap_or(0);
            slot.next[me] = slot.next[me].wrapping_add(len);
        }
        if op.kind == Kind::Fin {
            slot.next[me] = slot.next[me].wrapping_add(1);
        }
        out
    }
}

/// Runs the operations of `data` ([`ops`]) through a flow table into `analyzers`, calling
/// `after_op` after each one, then ends the capture.
pub fn drive(
    analyzers: &mut [Box<dyn Analyzer<Record>>],
    data: &[u8],
    sink: &mut Sink,
    mut after_op: impl FnMut(),
) {
    let mut table = FlowTable::new(FlowConfig::default());
    let mut crafter = Crafter::default();
    let mut fanout = Fanout { analyzers, sink };
    let mut ts = BASE_TS_NS;
    let mut frame = 0u64;
    for op in ops(data) {
        ts += step_ns(op.step);
        for f in crafter.frames(&op) {
            let len = u32::try_from(f.len()).unwrap_or(u32::MAX);
            table.process(ts, 0, frame, linktype::RAW, len, &f, &mut fanout);
            frame += 1;
        }
        after_op();
    }
    table.finish(&mut fanout);
    finish(fanout.analyzers, fanout.sink);
}

#[cfg(test)]
mod tests {
    use netsift_analyze::ftp::{FtpAnalyzer, FtpRecord};
    use netsift_analyze::{FilesConfig, FilesRecord, lift};

    use super::*;

    #[test]
    fn ops_round_trip() {
        let conn = Conn {
            client: (2, 50_000),
            server: (1, 2121),
        };
        let encoded = conn.encode();
        let list = [
            Op {
                slot: 3,
                from_server: false,
                kind: Kind::Define,
                gap: false,
                step: 0,
                data: &encoded,
            },
            Op {
                slot: 3,
                from_server: true,
                kind: Kind::Fin,
                gap: true,
                step: 255,
                data: b"226 done\r\n",
            },
        ];
        let mut buf = Vec::new();
        for op in &list {
            push_op(&mut buf, op);
        }
        assert_eq!(ops(&buf), list);
        assert_eq!(Conn::decode(&encoded), Some(conn));
    }

    #[test]
    fn crafted_frames_follow_the_sequence() {
        let mut c = Crafter::default();
        let syn = Op {
            slot: 0,
            from_server: false,
            kind: Kind::Syn,
            gap: false,
            step: 0,
            data: &[],
        };
        assert_eq!(c.frames(&syn).len(), 1);
        let big = vec![b'x'; MAX_PAYLOAD + 1];
        let data = Op {
            kind: Kind::Data,
            data: &big,
            ..syn
        };
        assert_eq!(c.frames(&data).len(), 2);
        let define = Op {
            kind: Kind::Define,
            data: &[0],
            ..syn
        };
        assert!(c.frames(&define).is_empty());
    }

    /// A passive download written as operations reaches the pairing of the `ftp` analyzer: the
    /// transfer gets its data connection and its object.
    #[test]
    fn passive_download_is_paired() {
        let mut buf = Vec::new();
        let mut op = |slot: u8, from_server: bool, kind: Kind, data: &[u8]| {
            push_op(
                &mut buf,
                &Op {
                    slot,
                    from_server,
                    kind,
                    gap: false,
                    step: 1,
                    data,
                },
            );
        };
        let data_conn = Conn {
            client: (0, 50_001),
            server: (1, 50_100),
        }
        .encode();
        op(0, false, Kind::Syn, b"");
        op(0, true, Kind::Syn, b"");
        op(0, true, Kind::Data, b"220 ready\r\n");
        op(0, false, Kind::Data, b"USER a\r\n");
        op(0, true, Kind::Data, b"331 password\r\n");
        op(0, false, Kind::Data, b"PASS b\r\n");
        op(0, true, Kind::Data, b"230 ok\r\n");
        op(0, false, Kind::Data, b"PASV\r\n");
        op(
            0,
            true,
            Kind::Data,
            b"227 Entering Passive Mode (10,0,0,2,195,180)\r\n",
        );
        op(1, false, Kind::Define, &data_conn);
        op(1, false, Kind::Syn, b"");
        op(1, true, Kind::Syn, b"");
        op(0, false, Kind::Data, b"RETR f.txt\r\n");
        op(0, true, Kind::Data, b"150 opening\r\n");
        op(1, true, Kind::Fin, b"file content\n");
        op(1, false, Kind::Fin, b"");
        op(0, true, Kind::Data, b"226 done\r\n");
        op(0, false, Kind::Fin, b"QUIT\r\n");
        op(0, true, Kind::Fin, b"221 bye\r\n");
        let mut analyzers: Vec<Box<dyn Analyzer<Record>>> =
            vec![lift(FtpAnalyzer::new(&FilesConfig::default()))];
        let mut sink = Sink::default();
        let mut ops_seen = 0;
        drive(&mut analyzers, &buf, &mut sink, || ops_seen += 1);
        assert_eq!(ops_seen, 19);
        let transfers: Vec<_> = sink
            .records
            .iter()
            .filter_map(|r| match r {
                Record::Files(FilesRecord::Ftp(FtpRecord::Transfer(t))) => Some(t),
                _ => None,
            })
            .collect();
        assert_eq!(transfers.len(), 1);
        assert!(transfers[0].data_flow.is_some());
        assert_eq!(transfers[0].bytes, 13);
        assert!(transfers[0].object.is_some());
    }
}
