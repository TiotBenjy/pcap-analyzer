//! `ftp`: the FTP showcase (passive, active, extended modes, refused, interrupted and TLS
//! sessions), connections between other address pairs (third host, FXP) and a demo round,
//! replayed as interleaved connections ([`netsift_fuzz::connections`]), with roomy and tight
//! settings. The two scenarios are also sources of every other target.

use std::collections::HashMap;
use std::net::IpAddr;

use netsift_analyze::dissect::{TcpFlags, decode};
use netsift_fixtures::{Packet, ftp};
use netsift_fuzz::connections::{Conn, Kind, Op, SLOTS, push_op};

use super::{Out, Result, Seeds, scenario};

pub const SEEDS: Seeds = Seeds {
    sources,
    handmade,
    ..Seeds::NONE
};

/// Largest seed.
const MAX_SEED: usize = 64 * 1024;

fn sources() -> Vec<(String, Vec<Packet>)> {
    vec![
        scenario("ftp-showcase", &|sc| {
            ftp::ftp_showcase(sc);
        }),
        scenario("ftp-cross", &ftp::ftp_cross_pair),
    ]
}

fn handmade(out: &mut Out) -> Result {
    let mut all = sources();
    all.push(scenario("ftp-round", &|sc| ftp::ftp_round(sc, 3)));
    for (name, packets) in &all {
        // Roomy settings, then every bound reduced (budget, objects, sessions, data flows).
        for settings in [0x00, 0x0f, 0x01, 0x02] {
            out.put("ftp", name, &to_ops(packets, settings))?;
        }
    }
    Ok(())
}

/// The TCP packets of `packets` as operations: one slot per connection (round robin, a new
/// connection takes the slot of the oldest), the first sender of a connection as its client,
/// bare acknowledgements left out, a jump forward of a sequence number as a gap.
fn to_ops(packets: &[Packet], settings: u8) -> Vec<u8> {
    let mut out = vec![settings];
    let mut hosts: Vec<IpAddr> = Vec::new();
    let mut slots: HashMap<(IpAddr, u16, IpAddr, u16), u8> = HashMap::new();
    let mut next_slot = 0u8;
    // Next sequence number expected per sender.
    let mut expected: HashMap<(IpAddr, u16), u32> = HashMap::new();
    let mut prev_ts = packets.first().map_or(0, |p| p.ts_ns);
    let mut host = |ip: IpAddr| -> u8 {
        let i = hosts.iter().position(|h| *h == ip).unwrap_or_else(|| {
            hosts.push(ip);
            hosts.len() - 1
        });
        u8::try_from(i % 4).unwrap_or(0)
    };
    for p in packets {
        let d = decode(p.linktype, &p.data);
        let (Some(ip), Some(tcp)) = (d.ip(), d.tcp()) else {
            continue;
        };
        let flags = tcp.flags;
        let kind = if flags.contains(TcpFlags::SYN) {
            Kind::Syn
        } else if flags.contains(TcpFlags::RST) {
            Kind::Rst
        } else if flags.contains(TcpFlags::FIN) {
            Kind::Fin
        } else if d.payload.is_empty() {
            continue;
        } else {
            Kind::Data
        };
        let key = (ip.src, tcp.src_port, ip.dst, tcp.dst_port);
        let rev = (ip.dst, tcp.dst_port, ip.src, tcp.src_port);
        let (slot, from_server) = if let Some(&s) = slots.get(&key) {
            (s, false)
        } else if let Some(&s) = slots.get(&rev) {
            (s, true)
        } else {
            let slot = next_slot;
            next_slot = (next_slot + 1) % u8::try_from(SLOTS).unwrap_or(8);
            slots.retain(|_, s| *s != slot);
            slots.insert(key, slot);
            let conn = Conn {
                client: (host(ip.src), tcp.src_port),
                server: (host(ip.dst), tcp.dst_port),
            };
            let encoded = conn.encode();
            let define = Op {
                slot,
                from_server: false,
                kind: Kind::Define,
                gap: false,
                step: 0,
                data: &encoded,
            };
            push_op(&mut out, &define);
            (slot, false)
        };
        let sender = (ip.src, tcp.src_port);
        let gap = kind != Kind::Syn
            && expected
                .get(&sender)
                .is_some_and(|&e| tcp.seq.wrapping_sub(e) as i32 > 0);
        let len = u32::try_from(d.payload.len()).unwrap_or(0);
        let consumed = len + u32::from(matches!(kind, Kind::Syn | Kind::Fin));
        expected.insert(sender, tcp.seq.wrapping_add(consumed));
        let step = u8::try_from(((p.ts_ns - prev_ts) / 10_000_000).clamp(0, 239)).unwrap_or(0);
        prev_ts = p.ts_ns;
        let op = Op {
            slot,
            from_server,
            kind,
            gap,
            step,
            data: d.payload,
        };
        if out.len() + d.payload.len() + 4 > MAX_SEED {
            break;
        }
        push_op(&mut out, &op);
    }
    out
}
