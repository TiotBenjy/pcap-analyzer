//! Translation of analyzer records and chunk-set metadata into store rows.

use netsift_analyze::connections::{ConversationDelta, HostTrafficDelta};
use netsift_analyze::flow::TcpState;
use netsift_analyze::http::{HttpMessage, HttpTransaction};
use netsift_analyze::ports::OpenPortSeen;
use netsift_analyze::{
    Credential, FilesRecord, FlowSummary, HostSeen, LocalRecord, MessagingRecord, Record,
    SmbAnnounce, SmbFile, SmbRecord, SmbSession, TrafficRecord, TrafficSample, WebRecord,
};
use netsift_capture::chunkset::{Anomaly, AnomalyKind, ChunkGroup, ChunkStats, MemberStatus};
use netsift_capture::{CaptureFormat, Compression, ReadReason, ReadWarning, ReasonParam};
use netsift_store::http::{HttpMessageRow, HttpRow};
use netsift_store::{
    AnomalyRow, ChunkCodec, ChunkFormat, ChunkRow, ChunkStatus, ConversationRow, FlowRow, HostRow,
    HostTrafficRow, OpenPortRow, SmbAnnounceRow, SmbFileRow, SmbSessionRow, StoreRecord,
    TimeseriesRow,
};
use serde_json::{Value, json};

// --- analyzers: one translation module each, sorted ---
mod arp;
mod credentials;
mod ethernet;
mod ftp;
mod ibm_mq;
mod mqtt;
mod mqtt_sn;
mod servers;
mod sip;
mod ssdp;
mod telnet;
mod tls;
mod wifi;

/// Store row of an analyzer record, or `None` for records that are not persisted (yet).
/// Registration point: each analyzer that adds a variant to its group's record enum adds
/// **one arm** in the sorted zone of its group's function.
pub fn to_store(record: Record) -> Option<StoreRecord> {
    Some(match record {
        // --- groups: one arm each, sorted alphabetically ---
        Record::Files(r) => files_row(r),
        Record::Local(r) => local_row(r),
        Record::Messaging(r) => messaging_row(r),
        Record::Traffic(r) => traffic_row(r),
        Record::Web(r) => web_row(r),
    })
}

/// Credentials of every group (`credentials` table).
fn credential_row(c: Credential) -> StoreRecord {
    StoreRecord::Credential(Box::new(credentials::credential_row(c)))
}

fn files_row(record: FilesRecord) -> StoreRecord {
    match record {
        FilesRecord::Credential(c) => credential_row(c),
        FilesRecord::Ftp(f) => StoreRecord::Ftp(Box::new(ftp::ftp_row(f))),
        FilesRecord::Smb(SmbRecord::Announce(a)) => {
            StoreRecord::SmbAnnounce(Box::new(smb_announce_row(a)))
        }
        FilesRecord::Smb(SmbRecord::File(f)) => StoreRecord::SmbFile(Box::new(smb_file_row(*f))),
        FilesRecord::Smb(SmbRecord::Session(s)) => {
            StoreRecord::SmbSession(Box::new(smb_session_row(s)))
        }
    }
}

fn local_row(record: LocalRecord) -> StoreRecord {
    match record {
        LocalRecord::Arp(m) => StoreRecord::Arp(Box::new(arp::arp_row(m))),
        LocalRecord::Ethernet(e) => StoreRecord::Ethernet(ethernet::ethernet_row(e)),
        LocalRecord::Ssdp(s) => StoreRecord::Ssdp(Box::new(ssdp::ssdp_row(*s))),
        LocalRecord::Wifi(w) => StoreRecord::Wifi(Box::new(wifi::wifi_row(*w))),
    }
}

fn messaging_row(record: MessagingRecord) -> StoreRecord {
    match record {
        MessagingRecord::Credential(c) => credential_row(c),
        MessagingRecord::IbmMq(m) => StoreRecord::IbmMq(Box::new(ibm_mq::ibm_mq_row(m))),
        MessagingRecord::Mqtt(m) => StoreRecord::Mqtt(Box::new(mqtt::mqtt_row(m))),
        MessagingRecord::MqttSn(m) => StoreRecord::MqttSn(Box::new(mqtt_sn::mqtt_sn_row(m))),
        MessagingRecord::Sip(s) => StoreRecord::Sip(Box::new(sip::sip_row(*s))),
        MessagingRecord::SipRtp(r) => StoreRecord::SipRtp(sip::rtp_run_row(&r)),
        MessagingRecord::Telnet(s) => StoreRecord::Telnet(Box::new(telnet::telnet_row(*s))),
    }
}

fn traffic_row(record: TrafficRecord) -> StoreRecord {
    match record {
        // --- core ---
        TrafficRecord::Timeseries(s) => StoreRecord::Timeseries(timeseries_row(&s)),
        TrafficRecord::Host(h) => StoreRecord::Host(host_row(h)),
        TrafficRecord::Flow(f) => StoreRecord::Flow(flow_row(&f)),
        // --- analyzers ---
        TrafficRecord::Conversation(c) => StoreRecord::Conversation(conversation_row(&c)),
        TrafficRecord::Credential(c) => credential_row(c),
        TrafficRecord::HostTraffic(h) => StoreRecord::HostTraffic(host_traffic_row(&h)),
        TrafficRecord::OpenPort(p) => StoreRecord::OpenPort(open_port_row(p)),
        TrafficRecord::Server(s) => StoreRecord::Server(servers::server_row(s)),
    }
}

fn web_row(record: WebRecord) -> StoreRecord {
    match record {
        WebRecord::Credential(c) => credential_row(c),
        WebRecord::Dns(t) => StoreRecord::Dns(Box::new(dns_row(*t))),
        WebRecord::Http(t) => StoreRecord::Http(Box::new(http_row(*t))),
        WebRecord::Tls(s) => StoreRecord::Tls(Box::new(tls::session_row(*s))),
        WebRecord::TlsUnfollowed(n) => {
            StoreRecord::TlsUnfollowed(netsift_store::tls::TlsUnfollowedRow(n))
        }
    }
}

fn dns_row(t: netsift_analyze::dns::DnsTransaction) -> netsift_store::dns::DnsRow {
    netsift_store::dns::DnsRow {
        ts: t.ts_ns,
        // Flow ids are non-negative by construction (`FlowId::from_first_frame`).
        flow_id: t.flow.map(|f| f.0),
        transport: t.transport,
        proto: t.proto.as_str().to_owned(),
        client_ip: t.client.ip,
        client_port: t.client.port,
        server_ip: t.server.ip,
        server_port: t.server.port,
        responder_ip: t.responder,
        txid: t.id,
        opcode: t.opcode,
        qname: t.qname,
        qtype: t.qtype,
        nb_suffix: t.nb_suffix,
        flags: t.flags,
        rcode: t.rcode,
        latency_ns: t.latency_ns,
        answers: t
            .answers
            .into_iter()
            .map(|a| netsift_store::dns::DnsAnswerRow {
                name: a.name,
                rtype: a.rtype,
                value: a.value,
                ttl: a.ttl,
            })
            .collect(),
        has_query: t.has_query,
        has_response: t.has_response,
        pending: t.pending,
    }
}

/// Lower-case hex of a byte slice.
fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

fn smb_announce_row(a: SmbAnnounce) -> SmbAnnounceRow {
    SmbAnnounceRow {
        ts: a.ts,
        src_ip: a.src_ip,
        kind: a.kind.as_str().to_owned(),
        server_name: a.server_name,
        dst_name: a.dst_name,
        os_major: a.os_major,
        os_minor: a.os_minor,
        os_label: a.os_label,
        server_type: a.server_type,
        comment: a.comment,
    }
}

fn smb_session_row(s: SmbSession) -> SmbSessionRow {
    SmbSessionRow {
        flow_id: s.flow_id.0.unsigned_abs(),
        client_ip: s.client.ip,
        client_port: s.client.port,
        server_ip: s.server.ip,
        server_port: s.server.port,
        first_ts: s.first_ts,
        last_ts: s.last_ts,
        protocol: s.protocol.as_str().to_owned(),
        dialect: s.dialect,
        signing: s.signing.as_str().to_owned(),
        server_guid: s.server_guid.map(|g| to_hex(&g)),
        domain: s.domain,
        account: s.account,
        workstation: s.workstation,
        ntlm_phase: s.ntlm_phase.map(|p| p.as_str().to_owned()),
        encrypted: s.encrypted,
    }
}

fn smb_file_row(f: SmbFile) -> SmbFileRow {
    SmbFileRow {
        flow_id: f.flow_id.0.unsigned_abs(),
        seq: f.seq,
        ts: f.ts,
        end_ts: f.end_ts,
        client_ip: f.client.ip,
        client_port: f.client.port,
        server_ip: f.server.ip,
        server_port: f.server.port,
        share: f.share,
        path: f.path,
        direction: f.direction.as_str(),
        size: f.size,
        bytes: f.bytes,
        status: f.status.as_str(),
        closed: f.closed,
        sha256: f.object.map(|b| b.to_hex()),
        mime: f.mime,
    }
}

/// Approximate memory footprint of a store row, to bound record batches in bytes.
pub fn approx_size(record: &StoreRecord) -> usize {
    let heap = match record {
        StoreRecord::Meta(m) => m.key.len() + m.value.len(),
        StoreRecord::Chunk(c) => {
            c.path.len() + 4 * c.linktypes.len() + c.head_hash.as_ref().map_or(0, String::len)
        }
        // The JSON detail is small and bounded by construction.
        StoreRecord::Anomaly(a) => a.kind.len() + 256,
        StoreRecord::Timeseries(t) => t.proto.len(),
        StoreRecord::Host(h) => {
            6 * h.macs.len()
                + h.names
                    .iter()
                    .map(|n| n.len() + std::mem::size_of::<String>())
                    .sum::<usize>()
        }
        StoreRecord::Flow(f) => {
            f.app_proto.as_ref().map_or(0, String::len)
                + f.tcp_state.as_ref().map_or(0, String::len)
        }
        StoreRecord::Conversation(c) => c.protocols.iter().map(|p| p.len() + 24).sum(),
        StoreRecord::OpenPort(p) => {
            p.evidence.len()
                + p.service.as_ref().map_or(0, String::len)
                + p.detected.as_ref().map_or(0, String::len)
                + p.banner.as_ref().map_or(0, String::len)
        }
        StoreRecord::HostTraffic(_) => 0,
        StoreRecord::Arp(_) => std::mem::size_of::<netsift_store::arp::ArpRow>(),
        StoreRecord::Ethernet(netsift_store::ethernet::EthernetRow::Mac(m)) => {
            m.vlans.iter().map(|v| v.len() + 24).sum::<usize>() + 64
        }
        StoreRecord::Ethernet(netsift_store::ethernet::EthernetRow::Pair(p)) => {
            p.vlans.iter().map(|v| v.len() + 24).sum::<usize>() + 4 * p.ethertypes.len()
        }
        StoreRecord::Ethernet(_) => 16,
        StoreRecord::Ftp(f) => f.approx_size(),
        StoreRecord::Http(h) => h.heap_size(),
        StoreRecord::IbmMq(m) => m.approx_size(),
        StoreRecord::Mqtt(m) => m.approx_size(),
        StoreRecord::Server(s) => s.heap_size(),
        StoreRecord::Sip(s) => s.approx_size(),
        StoreRecord::SipRtp(_) => std::mem::size_of::<netsift_store::sip::SipRtpRunRow>(),
        StoreRecord::Ssdp(s) => s.approx_size(),
        StoreRecord::Wifi(w) => match w.as_ref() {
            netsift_store::wifi::WifiRow::AccessPoint(a) => {
                a.ssid.as_ref().map_or(0, Vec::len) + 64
            }
            netsift_store::wifi::WifiRow::ProbeRequest(p) => p.ssid.len() + 48,
            _ => 48,
        },
        StoreRecord::Telnet(t) => t.approx_size(),
        StoreRecord::Tls(t) => t.approx_size(),
        // Rows of analyzers: a conservative estimate until they provide their own.
        _ => 1024,
    };
    std::mem::size_of::<StoreRecord>() + heap
}

fn timeseries_row(s: &TrafficSample) -> TimeseriesRow {
    TimeseriesRow {
        bucket_s: s.bucket_s,
        proto: s.proto.as_str().to_owned(),
        bytes: s.bytes,
        packets: s.packets,
    }
}

fn host_row(h: HostSeen) -> HostRow {
    HostRow {
        ip: h.ip,
        macs: h.macs,
        names: h.names,
        country: h.country.map(|c| c.as_str().to_owned()),
        category: Some(h.category.as_str().to_owned()),
        first_ts: h.first_ts,
        last_ts: h.last_ts,
    }
}

/// Stable label of a TCP state (`flows.tcp_state`).
pub fn tcp_state_label(state: TcpState) -> &'static str {
    match state {
        TcpState::SynSent => "syn_sent",
        TcpState::SynReceived => "syn_received",
        TcpState::Established => "established",
        TcpState::Closing => "closing",
        TcpState::Closed => "closed",
        TcpState::Reset => "reset",
        TcpState::Midstream => "midstream",
    }
}

fn flow_row(f: &FlowSummary) -> FlowRow {
    let c = &f.flow;
    FlowRow {
        // Flow ids are non-negative by construction (`FlowId::from_first_frame`).
        id: c.id.0.unsigned_abs(),
        transport: c.key.proto,
        src_ip: c.key.client.ip,
        src_port: c.key.client.port,
        dst_ip: c.key.server.ip,
        dst_port: c.key.server.port,
        first_ts: c.first_ts_ns,
        last_ts: c.last_ts_ns,
        bytes_fwd: c.to_server.bytes,
        bytes_rev: c.to_client.bytes,
        packets_fwd: c.to_server.packets,
        packets_rev: c.to_client.packets,
        app_proto: f.app_proto.map(|p| p.as_str().to_owned()),
        tcp_state: c.tcp_state.map(|s| tcp_state_label(s).to_owned()),
    }
}

fn conversation_row(c: &ConversationDelta) -> ConversationRow {
    ConversationRow {
        src_ip: c.client,
        dst_ip: c.server,
        first_ts: c.first_ts,
        last_ts: c.last_ts,
        bytes_fwd: c.bytes_fwd,
        bytes_rev: c.bytes_rev,
        packets_fwd: c.packets_fwd,
        packets_rev: c.packets_rev,
        flows: c.flows,
        dns_bytes_fwd: c.dns_bytes_fwd,
        dns_bytes_rev: c.dns_bytes_rev,
        dns_flows: c.dns_flows,
        protocols: c.protocols.iter().map(|p| p.as_str().to_owned()).collect(),
    }
}

fn host_traffic_row(h: &HostTrafficDelta) -> HostTrafficRow {
    HostTrafficRow {
        ip: h.ip,
        bytes_sent: h.bytes_sent,
        bytes_received: h.bytes_received,
        packets_sent: h.packets_sent,
        packets_received: h.packets_received,
    }
}

fn open_port_row(p: OpenPortSeen) -> OpenPortRow {
    OpenPortRow {
        ip: p.ip,
        transport: p.transport,
        port: p.port,
        evidence: p.evidence.as_str().to_owned(),
        service: p.iana().map(str::to_owned),
        detected: p.detected.map(str::to_owned),
        banner: p.banner,
        first_ts: p.first_ts,
        last_ts: p.last_ts,
    }
}

fn http_message(m: HttpMessage) -> HttpMessageRow {
    HttpMessageRow {
        ts: m.ts_ns,
        frame: m.frame,
        head_len: m.head_len,
        body_wire: m.body.wire_len,
        body_len: m.body.decoded_len,
        body_state: m.body.state.as_str().to_owned(),
        chunked: m.body.chunked,
        encoding: m.body.content_encoding,
        mime_magic: m.body.mime_magic.map(ToOwned::to_owned),
        sha256: m.body.blob.map(|b| b.to_hex()),
        preview: m.body.preview,
        headers: m.headers.into_iter().map(|h| (h.name, h.value)).collect(),
    }
}

fn http_row(t: HttpTransaction) -> HttpRow {
    let version = t
        .request
        .as_ref()
        .map(|r| r.minor_version)
        .or_else(|| t.response.as_ref().map(|r| r.minor_version))
        .map(|minor| format!("HTTP/1.{minor}"));
    HttpRow {
        // Flow ids are non-negative by construction (`FlowId::from_first_frame`).
        flow_id: t.flow.0.unsigned_abs(),
        seq: t.seq,
        client_ip: t.client.ip,
        client_port: t.client.port,
        server_ip: t.server.ip,
        server_port: t.server.port,
        ts: t.ts_ns(),
        end_ts: t.end_ts_ns(),
        host: t.host(),
        path: t.path(),
        query: t.query(),
        version,
        content_type: t.content_type(),
        user_agent: t.user_agent().map(ToOwned::to_owned),
        referer: t.referer().map(ToOwned::to_owned),
        req_content_type: t.request_content_type(),
        method: t.request.as_ref().map(|r| r.method.clone()),
        uri: t.request.as_ref().map(|r| r.target.clone()),
        status: t.response.as_ref().map(|r| r.status),
        reason: t.response.as_ref().map(|r| r.reason.clone()),
        request: t.request.map(|r| http_message(r.message)),
        response: t.response.map(|r| http_message(r.message)),
    }
}

fn is_truncated(chunk: u32, anomalies: &[Anomaly]) -> bool {
    anomalies.iter().any(|a| {
        a.chunk == Some(chunk)
            && matches!(a.kind, AnomalyKind::Read(ReadWarning::TruncatedTail { .. }))
    })
}

/// One `chunks` row per member of the group (read, duplicate or ignored). `stats` are the
/// per-chunk statistics of the import (indexed by chunk id), empty before reading.
pub fn chunk_rows(
    group: &ChunkGroup,
    stats: &[ChunkStats],
    anomalies: &[Anomaly],
) -> Vec<ChunkRow> {
    chunk_rows_at(group, stats, anomalies, 0)
}

/// Same as [`chunk_rows`] for a group whose first member has session id `base` (an append,
/// ADR-040). `stats` and `anomalies` use the ids of the group (0-based).
pub fn chunk_rows_at(
    group: &ChunkGroup,
    stats: &[ChunkStats],
    anomalies: &[Anomaly],
    base: u32,
) -> Vec<ChunkRow> {
    group
        .members
        .iter()
        .enumerate()
        .map(|(index, member)| {
            let id = u32::try_from(index).unwrap_or(u32::MAX);
            let entry = &member.entry;
            let meta = entry.capture();
            let st = stats.get(index);
            let status = match member.status {
                MemberStatus::Active if is_truncated(id, anomalies) => ChunkStatus::Truncated,
                MemberStatus::Active => ChunkStatus::Ok,
                MemberStatus::Duplicate { .. } => ChunkStatus::Duplicate,
                MemberStatus::Skipped => ChunkStatus::Ignored,
            };
            ChunkRow {
                id: id.saturating_add(base),
                seq: member.seq.and_then(|s| i64::try_from(s).ok()),
                path: entry.path.to_string_lossy().into_owned(),
                format: meta.map(|m| match m.info.format {
                    CaptureFormat::Pcap => ChunkFormat::Pcap,
                    CaptureFormat::PcapNg => ChunkFormat::PcapNg,
                }),
                compressed: meta.is_some_and(|m| m.info.compressed()),
                codec: meta.map(|m| match m.info.compression {
                    Compression::None => ChunkCodec::None,
                    Compression::Gzip => ChunkCodec::Gzip,
                    Compression::Zstd => ChunkCodec::Zstd,
                    Compression::Lz4 => ChunkCodec::Lz4,
                }),
                linktypes: meta.map(|m| m.info.linktypes.clone()).unwrap_or_default(),
                snaplen: meta.and_then(|m| m.info.snaplen),
                first_ts: st.and_then(|s| s.min_ts).or_else(|| entry.first_ts()),
                last_ts: st.and_then(|s| s.max_ts),
                packets: st.map_or(0, |s| s.packets),
                bytes: st.map_or(0, |s| s.captured_bytes),
                file_size: entry.size,
                mtime_ns: entry.mtime_ns,
                head_hash: entry.fingerprint.map(|f| f.to_hex()),
                status,
            }
        })
        .collect()
}

/// Moves the chunk ids of an anomaly row of a group whose first member has session id `base`
/// (an append, ADR-040): `chunk_id`, and the chunk named in the detail (`previous` of `time_gap`
/// and `overlap`, `of` of `duplicate`). A new kind of anomaly that names another chunk in its
/// detail must be added here.
pub fn shift_anomaly_row(mut row: AnomalyRow, base: u32) -> AnomalyRow {
    if base == 0 {
        return row;
    }
    row.chunk_id = row.chunk_id.map(|c| c.saturating_add(base));
    let key = match row.kind.as_str() {
        "time_gap" | "overlap" => Some("previous"),
        "duplicate" => Some("of"),
        _ => None,
    };
    if let Some(value) = key.and_then(|k| row.detail.get_mut(k))
        && let Some(chunk) = value.as_u64()
    {
        *value = json!(chunk.saturating_add(u64::from(base)));
    }
    row
}

/// `anomalies` row of a continuity finding. `stats` give the start time of the chunk concerned.
pub fn anomaly_row(anomaly: &Anomaly, stats: &[ChunkStats]) -> AnomalyRow {
    anomaly_row_with(anomaly, |c| {
        stats.get(usize::try_from(c).ok()?).and_then(|s| s.min_ts)
    })
}

/// Same as [`anomaly_row`], `chunk_start` giving the start time of a chunk by id (lets the
/// caller look it up without copying every chunk's statistics).
pub fn anomaly_row_with(anomaly: &Anomaly, chunk_start: impl Fn(u32) -> Option<i64>) -> AnomalyRow {
    let chunk_start = anomaly.chunk.and_then(chunk_start);
    let (ts, detail) = match &anomaly.kind {
        AnomalyKind::MissingSequence { first, last } => {
            (chunk_start, json!({ "first": first, "last": last }))
        }
        AnomalyKind::SequenceReused { seq } => (chunk_start, json!({ "seq": seq })),
        AnomalyKind::TimeGap {
            previous,
            gap_ns,
            threshold_ns,
        } => (
            chunk_start,
            json!({ "previous": previous, "gap_ns": gap_ns, "threshold_ns": threshold_ns }),
        ),
        AnomalyKind::Overlap {
            previous,
            overlap_ns,
        } => (
            chunk_start,
            json!({ "previous": previous, "overlap_ns": overlap_ns }),
        ),
        AnomalyKind::Duplicate { of } => (None, json!({ "of": of })),
        AnomalyKind::LinktypeChange { previous, current } => (
            chunk_start,
            json!({ "previous": previous, "current": current }),
        ),
        AnomalyKind::SnaplenChange { previous, current } => (
            chunk_start,
            json!({ "previous": previous, "current": current }),
        ),
        AnomalyKind::EmptyChunk { last } => (None, json!({ "last": last })),
        AnomalyKind::UnreadableChunk { reason, last } => {
            (None, with_reason(json!({ "last": last }), reason))
        }
        AnomalyKind::Read(w) => read_warning(w, chunk_start),
        AnomalyKind::ReadError { reason } => (chunk_start, with_reason(json!({}), reason)),
        AnomalyKind::MergeFanoutLimit { limit } | AnomalyKind::LimitReached { limit } => {
            (None, json!({ "limit": limit }))
        }
        AnomalyKind::OutOfOrder {
            packets,
            max_backstep_ns,
        } => (
            None,
            json!({ "packets": packets, "max_backstep_ns": max_backstep_ns }),
        ),
    };
    AnomalyRow {
        kind: anomaly.kind.code().to_owned(),
        chunk_id: anomaly.chunk,
        ts,
        detail,
    }
}

fn read_warning(w: &ReadWarning, chunk_start: Option<i64>) -> (Option<i64>, Value) {
    match w {
        ReadWarning::TruncatedTail { offset } => (None, json!({ "offset": offset })),
        ReadWarning::TimestampBackwards {
            offset,
            previous_ns,
            ts_ns,
        } => (
            Some(*ts_ns),
            json!({ "offset": offset, "previous_ns": previous_ns, "ts_ns": ts_ns }),
        ),
        ReadWarning::UnknownBlock { offset, block_type } => (
            chunk_start,
            json!({ "offset": offset, "block_type": block_type }),
        ),
        ReadWarning::SkippedRecord { offset, reason } => (
            chunk_start,
            with_reason(json!({ "offset": offset }), reason),
        ),
    }
}

/// Adds a read reason to anomaly details (ADR-068): its stable code (`reason_code`), the parameters
/// of its translation (`reason_params`) and its English text (`reason`), kept as a technical detail
/// and as the text shown by builds that do not know the code (sessions read by older versions).
pub fn with_reason(mut detail: Value, reason: &ReadReason) -> Value {
    if let Value::Object(map) = &mut detail {
        let params: serde_json::Map<String, Value> = reason
            .params()
            .into_iter()
            .map(|(name, value)| {
                let value = match value {
                    ReasonParam::Number(n) => Value::from(n),
                    ReasonParam::Text(t) => Value::from(t),
                };
                (name.to_owned(), value)
            })
            .collect();
        map.insert("reason".to_owned(), Value::from(reason.to_string()));
        map.insert("reason_code".to_owned(), Value::from(reason.code()));
        map.insert("reason_params".to_owned(), Value::Object(params));
    }
    detail
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use netsift_analyze::AppProto;
    use netsift_analyze::flow::{DirStats, EndReason, Endpoint, FlowCtx, FlowId, FlowKey};

    use super::*;

    /// The time range databases fold the protocol labels of the flows into a bit mask
    /// (`netsift_store::ranges`): every label the analyzers can store fits.
    #[test]
    fn every_protocol_label_fits_the_range_label_mask() {
        assert!(AppProto::ALL.len() <= netsift_store::ranges::MAX_LABELS);
    }

    #[test]
    fn flow_summary_maps_client_to_src() {
        let key = FlowKey {
            proto: 6,
            client: Endpoint {
                ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                port: 40_000,
            },
            server: Endpoint {
                ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                port: 443,
            },
        };
        let flow = FlowCtx {
            id: FlowId::from_first_frame(7),
            key,
            first_ts_ns: 7,
            last_ts_ns: 9,
            to_server: DirStats {
                packets: 2,
                bytes: 120,
            },
            to_client: DirStats {
                packets: 1,
                bytes: 60,
            },
            tcp_state: Some(TcpState::Reset),
            end: EndReason::Closed,
        };
        let Some(StoreRecord::Flow(row)) =
            to_store(Record::Traffic(TrafficRecord::Flow(FlowSummary {
                flow,
                app_proto: Some(AppProto::Tls),
            })))
        else {
            panic!("not a flow row");
        };
        assert_eq!(row.id, u64::try_from(flow.id.0).unwrap());
        assert_eq!(row.src_port, 40_000);
        assert_eq!(row.dst_port, 443);
        assert_eq!((row.bytes_fwd, row.bytes_rev), (120, 60));
        assert_eq!((row.packets_fwd, row.packets_rev), (2, 1));
        assert_eq!(row.app_proto.as_deref(), Some("tls"));
        assert_eq!(row.tcp_state.as_deref(), Some("reset"));
    }

    #[test]
    fn read_reasons_carry_a_stable_code_parameters_and_their_english_text() {
        let row = anomaly_row(
            &Anomaly {
                chunk: Some(1),
                kind: AnomalyKind::Read(ReadWarning::SkippedRecord {
                    offset: 96,
                    reason: ReadReason::BlockBadLength {
                        len: 7,
                        block_type: 6,
                    },
                }),
            },
            &[],
        );
        assert_eq!(row.kind, "skipped_record");
        assert_eq!(
            row.detail,
            json!({
                "offset": 96,
                "reason": "invalid length 7 for block type 0x00000006",
                "reason_code": "block_bad_length",
                "reason_params": { "len": 7, "block_type": 6 },
            })
        );
        let error = anomaly_row(
            &Anomaly {
                chunk: Some(0),
                kind: AnomalyKind::ReadError {
                    reason: ReadReason::StreamCutShort {
                        codec: Compression::Zstd,
                    },
                },
            },
            &[],
        );
        assert_eq!(error.detail["reason_code"], "stream_cut_short");
        assert_eq!(error.detail["reason_params"], json!({ "codec": "zstd" }));
        let unreadable = anomaly_row(
            &Anomaly {
                chunk: Some(2),
                kind: AnomalyKind::UnreadableChunk {
                    reason: ReadReason::FileTooShort,
                    last: true,
                },
            },
            &[],
        );
        assert_eq!(
            unreadable.detail,
            json!({
                "last": true,
                "reason": "file too short to be a capture",
                "reason_code": "file_too_short",
                "reason_params": {},
            })
        );
    }

    #[test]
    fn anomaly_details_are_json_objects() {
        let kinds = [
            AnomalyKind::MissingSequence { first: 3, last: 4 },
            AnomalyKind::TimeGap {
                previous: 0,
                gap_ns: 10,
                threshold_ns: 5,
            },
            AnomalyKind::Read(ReadWarning::TimestampBackwards {
                offset: 24,
                previous_ns: 10,
                ts_ns: 5,
            }),
            AnomalyKind::EmptyChunk { last: true },
        ];
        let stats = [ChunkStats {
            min_ts: Some(42),
            ..ChunkStats::default()
        }];
        for kind in kinds {
            let row = anomaly_row(
                &Anomaly {
                    chunk: Some(0),
                    kind: kind.clone(),
                },
                &stats,
            );
            assert_eq!(row.kind, kind.code());
            assert!(row.detail.is_object());
        }
        let gap = anomaly_row(
            &Anomaly {
                chunk: Some(0),
                kind: AnomalyKind::TimeGap {
                    previous: 0,
                    gap_ns: 1,
                    threshold_ns: 1,
                },
            },
            &stats,
        );
        assert_eq!(gap.ts, Some(42));
    }
}
