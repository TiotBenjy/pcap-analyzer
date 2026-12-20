//! The `credentials` analyzer: authentication material of the protocols that have no analyzer
//! of their own. Every credential is a [`TrafficRecord::Credential`]; the Credentials tab aggregates
//! them with those of the other analyzers (SMB/NTLM in `smb`, HTTP Basic, forms and NTLM in
//! `http`).
//!
//! - [`lineproto`]: FTP, SMTP AUTH, POP3 and IMAP (TCP, by server port);
//! - [`ldap`]: LDAP simple binds (TCP 389 / 3268);
//! - [`snmp`]: SNMP v1/v2c communities (UDP 161 / 162).
//!
//! Recognition is by well-known port (both ends are tried, for connections picked up in the
//! middle), else by content on the flows whose ports identify nothing (ADR-056): TCP by the shared
//! rules of [`netsift_analyze_core::detect`] (the segments seen before the decision are replayed),
//! SNMP datagrams by [`snmp::parse_strict`]. Line protocols stop at their upgrade to TLS
//! (`STARTTLS`, `STLS`, `AUTH TLS`): what follows is encrypted. Per-flow state is small and bounded (lines, one BER message, a few pending binds),
//! and at most [`MAX_PER_FLOW`] credentials are emitted per flow. Secrets never reach a log:
//! [`Credential`](netsift_analyze_core::Credential)'s `Debug` redacts them.

mod ldap;
mod lineproto;
pub(crate) mod snmp;

use std::collections::HashMap;
use std::fmt;

use netsift_analyze_core::classify::{AppProto, flow_app_proto};
use netsift_analyze_core::detect::starttls::Starttls;
use netsift_analyze_core::detect::{self, SniffTable, Sniffed, UdpTries, Verdict};
use netsift_dissect::Decoded;
use netsift_flow::{Direction, FlowCtx, FlowId, FlowKey, PacketCtx, StreamCtx};

use crate::TrafficConfig;
use crate::analyzer::{Analyzer, AnalyzerId, RecordSink};
use crate::record::TrafficRecord;
use ldap::LdapFlow;
use lineproto::{LineFlow, LineProto};
use netsift_analyze_core::credential::{base_credential, text};
use text::LineBuf;

pub use lineproto::HASHCAT_CRAM_MD5;
pub use netsift_analyze_core::credential::MAX_PER_FLOW;

/// What a TCP flow is parsed as.
enum Parser {
    Lines {
        flow: Box<LineFlow>,
        client: LineBuf,
        server: LineBuf,
        /// Upgrade to TLS, after which nothing more is parsed.
        starttls: Option<Box<Starttls>>,
    },
    Ldap(Box<LdapFlow>),
}

impl fmt::Debug for Parser {
    /// The variant only: the line buffers may hold a password.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Lines { flow, .. } => f.debug_tuple("Lines").field(flow).finish(),
            Self::Ldap(flow) => f.debug_tuple("Ldap").field(flow).finish(),
        }
    }
}

#[derive(Debug)]
struct TcpFlow {
    /// The flow key's client is the real server (connection picked up in the middle).
    swapped: bool,
    parser: Parser,
}

/// The `credentials` analyzer (one instance per shard). `Debug` shows counts only.
pub struct CredentialsAnalyzer {
    flows: HashMap<FlowId, Option<TcpFlow>>,
    /// Communities emitted per SNMP flow (bounded by [`MAX_PER_FLOW`]).
    /// Per SNMP flow: credentials emitted, and the access of the last request (that of its
    /// response).
    snmp: HashMap<FlowId, (usize, &'static str)>,
    /// TCP flows whose ports identify nothing, recognized by content.
    sniffers: SniffTable,
    /// UDP flows whose ports identify nothing, tried as SNMP.
    udp: UdpTries,
}

impl fmt::Debug for CredentialsAnalyzer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialsAnalyzer")
            .field("tcp_flows", &self.flows.len())
            .field("snmp_flows", &self.snmp.len())
            .field("sniffers", &self.sniffers)
            .field("udp", &self.udp)
            .finish()
    }
}

impl CredentialsAnalyzer {
    pub const ID: AnalyzerId = AnalyzerId("credentials");

    pub fn new(_config: &TrafficConfig) -> Self {
        Self {
            flows: HashMap::new(),
            snmp: HashMap::new(),
            sniffers: SniffTable::replaying(),
            udp: UdpTries::new(),
        }
    }

    /// Feeds stream data to the parser of a flow.
    fn feed(
        flow: &mut TcpFlow,
        ctx: &StreamCtx,
        dir: Direction,
        data: &[u8],
        out: &mut dyn RecordSink<TrafficRecord>,
    ) {
        let to_server = (dir == Direction::ToServer) != flow.swapped;
        let gap = ctx.gap_before > 0;
        match &mut flow.parser {
            Parser::Lines {
                flow,
                client,
                server,
                starttls,
            } => {
                if let Some(t) = starttls {
                    if t.upgraded() {
                        return;
                    }
                    let _ = t.feed(!to_server, data, gap);
                }
                let buf = if to_server { client } else { server };
                if gap {
                    buf.reset();
                }
                for line in buf.push(data) {
                    if to_server {
                        flow.client_line(&line, ctx.ts_ns, out);
                    } else {
                        flow.server_line(&line, out);
                    }
                }
            }
            Parser::Ldap(flow) => {
                if to_server {
                    flow.client_data(data, gap, ctx.ts_ns, out);
                } else {
                    flow.server_data(data, gap, out);
                }
            }
        }
    }
}

fn line_parser(proto: LineProto, id: FlowId, key: FlowKey) -> Parser {
    let app = match proto {
        LineProto::Ftp => AppProto::Ftp,
        LineProto::Smtp => AppProto::Smtp,
        LineProto::Pop3 => AppProto::Pop3,
        LineProto::Imap => AppProto::Imap,
    };
    Parser::Lines {
        flow: Box::new(LineFlow::new(proto, id, key)),
        client: LineBuf::default(),
        server: LineBuf::default(),
        starttls: Starttls::new(app).map(Box::new),
    }
}

/// Parser of a TCP flow recognized by content.
fn parser_of(id: FlowId, key: &FlowKey, verdict: Verdict) -> Option<TcpFlow> {
    let swapped = verdict.swapped();
    let key = if swapped { reversed(key) } else { *key };
    let parser = match verdict.proto {
        AppProto::Ftp => line_parser(LineProto::Ftp, id, key),
        AppProto::Smtp => line_parser(LineProto::Smtp, id, key),
        AppProto::Pop3 => line_parser(LineProto::Pop3, id, key),
        AppProto::Imap => line_parser(LineProto::Imap, id, key),
        AppProto::Ldap => Parser::Ldap(Box::new(LdapFlow::new(id, key))),
        _ => return None,
    };
    Some(TcpFlow { swapped, parser })
}

fn reversed(key: &FlowKey) -> FlowKey {
    FlowKey {
        proto: key.proto,
        client: key.server,
        server: key.client,
    }
}

/// Parser of a TCP flow, from its ports (server side first).
fn parser_for(id: FlowId, key: &FlowKey) -> Option<TcpFlow> {
    let pick = |port: u16, key: FlowKey| -> Option<Parser> {
        if let Some(proto) = LineProto::of_port(port) {
            return Some(line_parser(proto, id, key));
        }
        ldap::PORTS
            .contains(&port)
            .then(|| Parser::Ldap(Box::new(LdapFlow::new(id, key))))
    };
    if let Some(parser) = pick(key.server.port, *key) {
        return Some(TcpFlow {
            swapped: false,
            parser,
        });
    }
    pick(key.client.port, reversed(key)).map(|parser| TcpFlow {
        swapped: true,
        parser,
    })
}

impl Analyzer<TrafficRecord> for CredentialsAnalyzer {
    fn id(&self) -> AnalyzerId {
        Self::ID
    }

    fn on_packet(
        &mut self,
        ctx: &PacketCtx,
        pkt: &Decoded<'_>,
        out: &mut dyn RecordSink<TrafficRecord>,
    ) {
        if pkt.udp().is_none() {
            return;
        }
        let (Some((sport, dport)), Some(ip)) = (pkt.ports(), pkt.ip()) else {
            return;
        };
        // Datagrams outside a tracked flow are not counted, so not emitted either.
        let Some(packet_flow) = ctx.flow else {
            return;
        };
        let flow = packet_flow.id;
        let (src, dst) = ((ip.src, sport), (ip.dst, dport));
        let (community, client, server) = match snmp::orient(src, dst) {
            Some((client, server)) => (snmp::parse(pkt.payload), client, server),
            // No SNMP port: recognized by content when no other port identifies the flow.
            // The first datagrams of the flow only, unless one was SNMP (`UdpTries`).
            None if flow_app_proto(&packet_flow.key).is_none() => {
                let payload = pkt.payload;
                let Some(c) = self.udp.check(flow, || {
                    (payload.first() == Some(&0x30))
                        .then(|| snmp::parse_strict(payload))
                        .flatten()
                }) else {
                    return;
                };
                let (client, server) = snmp::orient_by_pdu(c.pdu, src, dst);
                (Some(c), client, server)
            }
            None => return,
        };
        let (emitted, last_access) = self.snmp.entry(flow).or_insert((0, "read"));
        if *emitted >= MAX_PER_FLOW {
            return;
        }
        if let Some(c) = community {
            *emitted += 1;
            let access = snmp::access(c.pdu, last_access);
            out.emit(TrafficRecord::Credential(snmp::credential(
                c,
                access,
                Some(flow),
                client,
                server,
                ctx.ts_ns,
            )));
        }
    }

    fn on_stream(
        &mut self,
        ctx: &StreamCtx,
        dir: Direction,
        data: &[u8],
        out: &mut dyn RecordSink<TrafficRecord>,
    ) {
        if !self.flows.contains_key(&ctx.id) {
            if let Some(flow) = parser_for(ctx.id, &ctx.key) {
                self.flows.insert(ctx.id, Some(flow));
            } else if !detect::sniffable(&ctx.key) {
                self.flows.insert(ctx.id, None);
                return;
            } else {
                let Sniffed::Decided { verdict, replay } = self.sniffers.push(ctx, dir, data)
                else {
                    return;
                };
                let Some(mut flow) = parser_of(ctx.id, &ctx.key, verdict) else {
                    self.flows.insert(ctx.id, None);
                    return;
                };
                for (seg_ctx, seg_dir, seg_data) in replay.segments() {
                    Self::feed(&mut flow, &seg_ctx, seg_dir, seg_data, out);
                }
                self.flows.insert(ctx.id, Some(flow));
            }
        }
        if let Some(Some(flow)) = self.flows.get_mut(&ctx.id) {
            Self::feed(flow, ctx, dir, data, out);
        }
    }

    fn on_flow_end(&mut self, ctx: &FlowCtx, out: &mut dyn RecordSink<TrafficRecord>) {
        self.snmp.remove(&ctx.id);
        self.udp.remove(ctx.id);
        self.sniffers.remove(ctx.id);
        if let Some(Some(flow)) = self.flows.remove(&ctx.id) {
            end(flow, out);
        }
    }

    fn finish(&mut self, out: &mut dyn RecordSink<TrafficRecord>) {
        self.snmp.clear();
        self.udp.clear();
        self.sniffers.clear();
        let mut left: Vec<(FlowId, Option<TcpFlow>)> = self.flows.drain().collect();
        left.sort_unstable_by_key(|(id, _)| *id);
        for flow in left.into_iter().filter_map(|(_, f)| f) {
            end(flow, out);
        }
    }
}

fn end(flow: TcpFlow, out: &mut dyn RecordSink<TrafficRecord>) {
    match flow.parser {
        Parser::Lines { mut flow, .. } => flow.end(out),
        Parser::Ldap(mut flow) => flow.end(out),
    }
}

#[cfg(test)]
mod tests;
