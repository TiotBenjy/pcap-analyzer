//! Seed corpus of the fuzz targets, built from `netsift-fixtures` traffic: nothing binary is
//! committed, `./x.sh fuzz corpus` regenerates it.
//!
//! Usage: `gen_corpus <out_dir>`, writes `<out_dir>/<target>/<name>`.
//!
//! The scenarios are run once through a flow table; what it reports (TCP stream data per
//! direction, UDP payloads) is cut into the inputs of each target with the framings of
//! `netsift_fuzz`, so that every seed decodes exactly as its target reads it.
//!
//! The seeds that depend on a protocol (its scenarios, the ports of its flows, inputs written by
//! hand) are in one module per protocol or target ([`Seeds`]), registered by one line of
//! [`protocols!`]; this file keeps the inputs of every source (capture files, frames, flows).

#![allow(clippy::print_stdout)]

use std::collections::{BTreeMap, HashSet};
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use netsift_analyze::dissect::{Decoded, linktype};
use netsift_analyze::flow::{
    Direction, FlowConfig, FlowCtx, FlowId, FlowKey, FlowSink, FlowTable, PacketCtx, StreamCtx,
};
use netsift_fixtures::Packet;
use netsift_fixtures::scenario::Scenario;
use netsift_fixtures::scenarios::{self, Kind};
use netsift_fixtures::writer::{Encoding, encode};
use netsift_fuzz::{Conversation, conversation_head, push_frame, push_segment};

/// Result of a seed writer.
type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;

/// Seeds of one protocol or target (one module each).
struct Seeds {
    /// Source scenarios: name and packets, cut into the inputs of every target.
    sources: fn() -> Vec<(String, Vec<Packet>)>,
    /// Seeds of this protocol cut from one flow of any source (by transport and server port).
    flow: fn(&mut Out, &str, &Flow) -> Result,
    /// Seeds written by hand.
    handmade: fn(&mut Out) -> Result,
}

impl Seeds {
    /// Nothing: the base of a module that only fills some fields.
    const NONE: Seeds = Seeds {
        sources: Vec::new,
        flow: |_, _, _| Ok(()),
        handmade: |_| Ok(()),
    };
}

/// Declares the protocol modules and [`PROTOCOLS`].
macro_rules! protocols {
    ($($module:ident),* $(,)?) => {
        $(mod $module;)*
        /// Every protocol, in the order of the list.
        const PROTOCOLS: &[&Seeds] = &[$(&$module::SEEDS),*];
    };
}

// REGISTRATION POINT: one line per protocol or target module, sorted.
protocols! {
    capture,
    credential_text,
    credentials,
    dns,
    documents,
    ftp,
    gss,
    http,
    ibm_mq,
    ldap,
    lineproto,
    mmdb,
    mqtt,
    mqtt_sn,
    ntlmssp,
    servers,
    sip,
    smb,
    snmp,
    ssdp,
    telnet,
    thumbs,
    tls,
    udp_services,
    websocket,
    wifi,
}

/// Largest capture-file seed.
const MAX_FILE: usize = 64 * 1024;
/// Largest stream seed.
const MAX_STREAM: usize = 32 * 1024;
/// Most seeds per target and source scenario.
const MAX_PER_SOURCE: usize = 24;

/// What the flow table reported for one flow.
#[derive(Debug)]
struct Flow {
    key: FlowKey,
    udp: bool,
    /// `(to_server, gap, bytes)` in arrival order.
    pieces: Vec<(bool, u64, Vec<u8>)>,
}

#[derive(Default)]
struct Collector {
    order: Vec<FlowId>,
    flows: BTreeMap<FlowId, Flow>,
}

impl Collector {
    fn flow(&mut self, id: FlowId, key: FlowKey, udp: bool) -> &mut Flow {
        if !self.flows.contains_key(&id) {
            self.order.push(id);
        }
        self.flows.entry(id).or_insert_with(|| Flow {
            key,
            udp,
            pieces: Vec::new(),
        })
    }
}

impl FlowSink for Collector {
    fn on_packet(&mut self, ctx: &PacketCtx, pkt: &Decoded<'_>) {
        let (Some(f), Some(_)) = (ctx.flow, pkt.udp()) else {
            return;
        };
        let to_server = f.dir == Direction::ToServer;
        let payload = pkt.payload.to_vec();
        self.flow(f.id, f.key, true)
            .pieces
            .push((to_server, 0, payload));
    }

    fn on_stream(&mut self, ctx: &StreamCtx, dir: Direction, data: &[u8]) {
        let to_server = dir == Direction::ToServer;
        self.flow(ctx.id, ctx.key, false)
            .pieces
            .push((to_server, ctx.gap_before, data.to_vec()));
    }

    fn on_flow_end(&mut self, _ctx: &FlowCtx) {}
}

struct Out {
    root: PathBuf,
    count: usize,
    seen: HashSet<(String, Vec<u8>)>,
}

impl Out {
    fn put(&mut self, target: &str, name: &str, data: &[u8]) -> Result {
        if data.is_empty() || !self.seen.insert((target.to_owned(), data.to_vec())) {
            return Ok(());
        }
        let dir = self.root.join(target);
        fs::create_dir_all(&dir)?;
        let n = fs::read_dir(&dir)?.count();
        fs::write(dir.join(format!("{name}-{n:03}")), data)?;
        self.count += 1;
        Ok(())
    }
}

/// A scenario built from an empty [`Scenario`].
fn scenario(name: &str, build: &dyn Fn(&mut Scenario)) -> (String, Vec<Packet>) {
    let mut sc = Scenario::new();
    build(&mut sc);
    (name.to_owned(), sc.into_packets())
}

fn sources() -> Vec<(String, Vec<Packet>)> {
    let mut out: Vec<(String, Vec<Packet>)> = Kind::ALL
        .iter()
        .map(|k| (k.name().to_owned(), scenarios::generate(*k, 1, 7)))
        .collect();
    for protocol in PROTOCOLS {
        out.extend((protocol.sources)());
    }
    out.push(("frag".into(), scenarios::fragmentation().0.into_packets()));
    out
}

/// The first packets of `packets` whose encoding stays under [`MAX_FILE`].
fn bounded_file(packets: &[Packet], encoding: &Encoding) -> Result<Vec<u8>> {
    let mut n = packets.len();
    loop {
        let file = encode(packets.get(..n).unwrap_or_default(), encoding)?;
        if file.len() <= MAX_FILE || n <= 1 {
            return Ok(file);
        }
        n = n * 3 / 4;
    }
}

fn collect(packets: &[Packet]) -> Collector {
    let mut table = FlowTable::new(FlowConfig::default());
    let mut sink = Collector::default();
    for (frame, p) in (0u64..).zip(packets) {
        let len = u32::try_from(p.data.len()).unwrap_or(u32::MAX);
        table.process(p.ts_ns, 0, frame, p.linktype, len, &p.data, &mut sink);
    }
    table.finish(&mut sink);
    sink
}

/// The pieces of `flow` in the segments framing, bounded.
fn segments_of(flow: &Flow) -> Vec<u8> {
    let mut out = Vec::new();
    for (to_server, gap, data) in &flow.pieces {
        if out.len() + data.len() > MAX_STREAM {
            break;
        }
        push_segment(
            &mut out,
            *to_server,
            u8::try_from(*gap).unwrap_or(u8::MAX),
            data,
        );
    }
    out
}

/// Concatenated bytes of one direction, bounded.
fn side(flow: &Flow, to_server: bool) -> Vec<u8> {
    let mut out = Vec::new();
    for (dir, _, data) in &flow.pieces {
        if *dir == to_server && out.len() + data.len() <= MAX_STREAM {
            out.extend_from_slice(data);
        }
    }
    out
}

fn linktype_index(lt: u32) -> u8 {
    let i = linktype::SUPPORTED
        .iter()
        .position(|&l| l == lt)
        .unwrap_or(0);
    u8::try_from(i).unwrap_or(0)
}

/// The payloads of a UDP flow, at most [`MAX_PER_SOURCE`].
fn udp_payloads(flow: &Flow) -> impl Iterator<Item = &[u8]> {
    flow.pieces
        .iter()
        .take(MAX_PER_SOURCE)
        .map(|(_, _, payload)| payload.as_slice())
}

fn from_scenario(out: &mut Out, name: &str, packets: &[Packet]) -> Result {
    // Whole files: capture readers and the end-to-end pipeline.
    let encodings = [
        ("pcap", Encoding::pcap()),
        ("pcapns", Encoding::pcap_ns()),
        ("pcapng", Encoding::pcapng()),
        ("pcapnggz", Encoding::pcapng().gz()),
        ("pcapngzst", Encoding::pcapng().zst()),
        ("pcaplz4", Encoding::pcap().lz4()),
    ];
    for (i, (ename, enc)) in encodings.iter().enumerate() {
        let file = bounded_file(packets, enc)?;
        out.put("capture", &format!("{name}-{ename}"), &file)?;
        if i == 0 || i == 2 {
            out.put("pipeline", &format!("{name}-{ename}"), &file)?;
        }
    }

    // Frames: dissect (one per seed) and the flow layer (sequences).
    let mut seq = vec![linktype_index(
        packets.first().map_or(linktype::ETHERNET, |p| p.linktype),
    )];
    let mut prev = packets.first().map_or(0, |p| p.ts_ns);
    for (i, p) in packets.iter().enumerate() {
        if i < MAX_PER_SOURCE * 2 {
            let mut d = vec![linktype_index(p.linktype)];
            d.extend_from_slice(&p.data);
            out.put("dissect", name, &d)?;
            // The same frame without its Ethernet header, as raw IP.
            if p.linktype == linktype::ETHERNET && p.data.len() > 14 {
                let mut raw = vec![linktype_index(linktype::RAW)];
                raw.extend_from_slice(p.data.get(14..).unwrap_or_default());
                out.put("dissect", &format!("{name}-raw"), &raw)?;
            }
        }
        if seq.len() + p.data.len() < MAX_FILE {
            let step = u8::try_from(((p.ts_ns - prev) / 10_000_000).clamp(0, 239)).unwrap_or(0);
            push_frame(&mut seq, step, &p.data);
            prev = p.ts_ns;
        }
    }
    out.put("flow_table", name, &seq)?;

    // What the flow table reported, per flow.
    let collected = collect(packets);
    for id in collected.order.iter().take(64) {
        let Some(flow) = collected.flows.get(id) else {
            continue;
        };
        let (sport, cport) = (flow.key.server.port, flow.key.client.port);
        let segs = segments_of(flow);
        let conv = Conversation {
            udp: flow.udp,
            client_port: cport,
            server_port: sport,
            handshake: true,
            close: true,
        };
        if let Some(head) = conversation_head(&conv) {
            let mut d = head.to_vec();
            d.extend_from_slice(&segs);
            out.put("analyzers", name, &d)?;
        }
        for protocol in PROTOCOLS {
            (protocol.flow)(out, name, flow)?;
        }
    }
    Ok(())
}

fn main() -> Result {
    let root = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .ok_or("usage: gen_corpus <out_dir>")?;
    fs::create_dir_all(&root)?;
    let mut out = Out {
        root,
        count: 0,
        seen: HashSet::new(),
    };
    for (name, packets) in sources() {
        from_scenario(&mut out, &name, &packets)?;
    }
    for protocol in PROTOCOLS {
        (protocol.handmade)(&mut out)?;
    }
    report(&out.root, out.count)?;
    Ok(())
}

fn report(root: &Path, total: usize) -> Result {
    let mut dirs: Vec<_> = fs::read_dir(root)?
        .filter_map(std::result::Result::ok)
        .collect();
    dirs.sort_by_key(fs::DirEntry::file_name);
    for d in dirs {
        let n = fs::read_dir(d.path())?.count();
        println!("{:<14} {n}", d.file_name().to_string_lossy());
    }
    println!("{total} seeds in {}", root.display());
    Ok(())
}
