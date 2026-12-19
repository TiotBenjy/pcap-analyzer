//! Rows, end-of-import step and read queries of the MQTT-SN analyzer (`docs/specs/mqtt-sn.md`).
//!
//! A session lives on the shard of its address pair (ADR-038): each of its rows is written once
//! (`ON CONFLICT DO NOTHING`), whatever the arrival order and the number of shards. The step
//! `mqttsn` ([`finalize`]) resolves the end of the sessions emitted without one against the last
//! timestamp of the capture.

pub mod queries;

use std::net::IpAddr;

use rusqlite::{Connection, OptionalExtension, params};

use crate::error::Result;
use crate::records::sat;

pub use queries::*;

/// `meta` key: sessions detected but not followed (session maximum or state budget reached),
/// summed over the shards; a minimum.
pub const META_UNFOLLOWED: &str = "mqtt_sn.sessions_unfollowed";
/// `meta` key: flows of UDP 1883 or 1884 dropped after undecodable datagrams.
pub const META_NOT_MQTT_SN: &str = "mqtt_sn.not_mqtt_sn";
/// `meta` key: session messages sent to a broadcast or multicast address.
pub const META_BROADCAST_ERRORS: &str = "mqtt_sn.broadcast_errors";

/// One MQTT-SN session.
#[allow(clippy::struct_excessive_bools)] // Independent facts about one session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MqttSnSessionRow {
    pub id: i64,
    pub first_ts: i64,
    pub last_ts: i64,
    pub client_ip: IpAddr,
    pub client_port: u16,
    pub gateway_ip: IpAddr,
    pub gateway_port: u16,
    /// Hexadecimal.
    pub node_id: Option<String>,
    pub kind: &'static str,
    pub client_id: Option<String>,
    pub clean_session: Option<bool>,
    pub keep_alive: Option<u16>,
    pub will_topic: Option<String>,
    pub will_qos: Option<i8>,
    pub will_retain: Option<bool>,
    pub will_payload_len: Option<u64>,
    pub will_payload: Option<Vec<u8>>,
    pub will_updates: u32,
    pub connack_ts: Option<i64>,
    pub connack_code: Option<u8>,
    pub last_state: &'static str,
    pub expires_ts: i64,
    pub end_kind: Option<&'static str>,
    pub end_ts: Option<i64>,
    pub sleeps: u32,
    pub sleep_max_s: Option<u16>,
    pub last_sleep_s: Option<u16>,
    pub wakeups: u32,
    pub port_changes: u32,
    pub inherited_from: Option<i64>,
    pub inherited_topics: u32,
    pub pings: u64,
    pub last_ping_ts: Option<i64>,
    pub flows: u32,
    pub datagrams_c2g: u64,
    pub datagrams_g2c: u64,
    pub bytes_c2g: u64,
    pub bytes_g2c: u64,
    pub publish_c2g: u64,
    pub publish_g2c: u64,
    pub qos_m1: u64,
    pub payload_bytes_c2g: u64,
    pub payload_bytes_g2c: u64,
    pub registered: u32,
    pub unresolved: u64,
    pub subscribe_count: u32,
    pub rejections: u32,
    pub stored_messages: u32,
    pub messages_truncated: bool,
    pub malformed: u32,
    pub protocol_errors: u32,
    pub state_dropped: u32,
}

/// One stored message.
#[allow(clippy::struct_excessive_bools)] // Independent facts about one message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MqttSnMessageRow {
    pub session_id: i64,
    pub seq: u32,
    pub ts: i64,
    pub frame: i64,
    pub dir: &'static str,
    pub mtype: u8,
    pub qos: Option<i8>,
    pub retain: bool,
    pub dup: bool,
    pub topic_type: Option<&'static str>,
    pub topic_id: Option<u16>,
    pub topic: Option<String>,
    pub topic_source: Option<&'static str>,
    pub msg_id: Option<u16>,
    pub return_code: Option<u8>,
    pub duration: Option<u16>,
    pub client_id: Option<String>,
    pub size: u32,
    pub payload_len: Option<u64>,
    pub payload: Option<Vec<u8>>,
    pub ack_state: Option<&'static str>,
    pub ack_code: Option<u8>,
    pub ack_ns: Option<i64>,
    pub buffered: bool,
    pub malformed: bool,
}

/// One entry of the topic table of a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MqttSnRegistrationRow {
    pub session_id: i64,
    pub topic_id: u16,
    pub topic: String,
    pub source: &'static str,
    pub ts: i64,
    pub return_code: Option<u8>,
}

/// One SUBSCRIBE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MqttSnSubscriptionRow {
    pub session_id: i64,
    pub seq: u32,
    pub ts: i64,
    pub topic_type: &'static str,
    pub filter: Option<String>,
    pub topic_id: Option<u16>,
    pub qos: i8,
    pub granted_qos: Option<i8>,
    pub granted_topic_id: Option<u16>,
    pub return_code: Option<u8>,
    pub wildcard: bool,
    pub unsubscribed_ts: Option<i64>,
}

/// PUBLISH of one topic in one direction of a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MqttSnTopicRow {
    pub session_id: i64,
    pub dir: &'static str,
    pub topic_type: Option<&'static str>,
    pub topic_id: Option<u16>,
    pub topic: Option<String>,
    pub messages: u64,
    pub payload_bytes: u64,
    pub qos_m1: u64,
    pub qos0: u64,
    pub qos1: u64,
    pub qos2: u64,
    pub retained: u64,
    pub buffered: u64,
    pub max_payload: u64,
    pub first_ts: i64,
    pub last_ts: i64,
}

/// Discovery messages of one UDP flow, per (type, gateway id).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MqttSnDiscoveryRow {
    pub flow_id: i64,
    pub mtype: u8,
    pub src_ip: IpAddr,
    pub src_port: u16,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
    pub broadcast: bool,
    pub gw_id: Option<u8>,
    pub duration: Option<u16>,
    pub radius: Option<u8>,
    pub gw_add: Option<String>,
    pub messages: u64,
    pub first_ts: i64,
    pub last_ts: i64,
}

/// A row of the MQTT-SN tables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MqttSnRow {
    Session(Box<MqttSnSessionRow>),
    Message(Box<MqttSnMessageRow>),
    Registration(MqttSnRegistrationRow),
    Subscription(MqttSnSubscriptionRow),
    Topic(MqttSnTopicRow),
    Discovery(MqttSnDiscoveryRow),
    /// Counters of a shard, added to [`META_UNFOLLOWED`], [`META_NOT_MQTT_SN`] and
    /// [`META_BROADCAST_ERRORS`].
    Counts {
        unfollowed: u64,
        not_mqtt_sn: u64,
        broadcast_errors: u64,
    },
}

netsift_store_core::write_record!(MqttSnRow, dynamic);

impl MqttSnRow {
    /// Name of the record type (`WriterStats::rows` of the writer).
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Session(_) => "mqttsn_sessions",
            Self::Message(_) => "mqttsn_messages",
            Self::Registration(_) => "mqttsn_registry",
            Self::Subscription(_) => "mqttsn_subscriptions",
            Self::Topic(_) => "mqttsn_topic_sessions",
            Self::Discovery(_) => "mqttsn_discovery",
            Self::Counts { .. } => "mqttsn_counts",
        }
    }

    #[allow(clippy::too_many_lines)] // One insert per row type.
    pub(crate) fn insert(&self, conn: &Connection) -> Result<()> {
        match self {
            Self::Session(s) => insert_session(conn, s),
            Self::Message(m) => insert_message(conn, m),
            Self::Registration(r) => {
                conn.prepare_cached(
                    "INSERT INTO mqttsn_registry (session_id, topic_id, topic, source, ts, \
                     return_code) VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT DO NOTHING",
                )?
                .execute(params![
                    r.session_id,
                    r.topic_id,
                    r.topic,
                    r.source,
                    r.ts,
                    r.return_code
                ])?;
                Ok(())
            }
            Self::Subscription(s) => {
                conn.prepare_cached(
                    "INSERT INTO mqttsn_subscriptions (session_id, seq, ts, topic_type, filter, \
                     topic_id, qos, granted_qos, granted_topic_id, return_code, wildcard, \
                     unsubscribed_ts) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12) \
                     ON CONFLICT DO NOTHING",
                )?
                .execute(params![
                    s.session_id,
                    s.seq,
                    s.ts,
                    s.topic_type,
                    s.filter,
                    s.topic_id,
                    s.qos,
                    s.granted_qos,
                    s.granted_topic_id,
                    s.return_code,
                    s.wildcard,
                    s.unsubscribed_ts,
                ])?;
                Ok(())
            }
            Self::Topic(t) => {
                conn.prepare_cached(
                    "INSERT INTO mqttsn_topic_sessions (session_id, dir, topic_type, topic_id, \
                     topic, messages, payload_bytes, qos_m1, qos0, qos1, qos2, retained, \
                     buffered, max_payload, first_ts, last_ts, tkey) VALUES (?1, ?2, ?3, ?4, ?5, \
                     ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17) \
                     ON CONFLICT DO NOTHING",
                )?
                .execute(params![
                    t.session_id,
                    t.dir,
                    t.topic_type,
                    t.topic_id,
                    t.topic,
                    sat(t.messages),
                    sat(t.payload_bytes),
                    sat(t.qos_m1),
                    sat(t.qos0),
                    sat(t.qos1),
                    sat(t.qos2),
                    sat(t.retained),
                    sat(t.buffered),
                    sat(t.max_payload),
                    t.first_ts,
                    t.last_ts,
                    topic_key(t.topic_type, t.topic.as_deref(), t.topic_id),
                ])?;
                Ok(())
            }
            Self::Discovery(d) => {
                conn.prepare_cached(
                    "INSERT INTO mqttsn_discovery (flow_id, mtype, src_ip, src_port, dst_ip, \
                     dst_port, broadcast, gw_id, duration, radius, gw_add, messages, first_ts, \
                     last_ts) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, \
                     ?14) ON CONFLICT DO NOTHING",
                )?
                .execute(params![
                    d.flow_id,
                    d.mtype,
                    d.src_ip.to_string(),
                    d.src_port,
                    d.dst_ip.to_string(),
                    d.dst_port,
                    d.broadcast,
                    d.gw_id,
                    d.duration,
                    d.radius,
                    d.gw_add,
                    sat(d.messages),
                    d.first_ts,
                    d.last_ts,
                ])?;
                Ok(())
            }
            Self::Counts {
                unfollowed,
                not_mqtt_sn,
                broadcast_errors,
            } => {
                let mut stmt = conn.prepare_cached(
                    "INSERT INTO meta (key, value) VALUES (?1, ?2) ON CONFLICT (key) DO UPDATE \
                     SET value = CAST(CAST(value AS INTEGER) + CAST(excluded.value AS INTEGER) \
                     AS TEXT)",
                )?;
                for (key, n) in [
                    (META_UNFOLLOWED, unfollowed),
                    (META_NOT_MQTT_SN, not_mqtt_sn),
                    (META_BROADCAST_ERRORS, broadcast_errors),
                ] {
                    if *n > 0 {
                        stmt.execute(params![key, n.to_string()])?;
                    }
                }
                Ok(())
            }
        }
    }
}

/// Key of the topic list (`mqttsn_topic_sessions.tkey`): names (registered and short) by name,
/// then predefined ids, then unresolved ids, each part separated by U+001F; `None` for the
/// bucket of the topics beyond the bound.
pub fn topic_key(
    topic_type: Option<&str>,
    topic: Option<&str>,
    topic_id: Option<u16>,
) -> Option<String> {
    let kind = topic_type?;
    let class = match (topic, kind) {
        (Some(_), _) => '0',
        (None, "predefined") => '1',
        (None, _) => '2',
    };
    let id = match topic {
        Some(_) => String::new(),
        None => format!("{:05}", topic_id.unwrap_or(0)),
    };
    Some(format!(
        "{class}\u{1f}{}\u{1f}{kind}\u{1f}{id}",
        topic.unwrap_or("")
    ))
}

fn insert_session(conn: &Connection, s: &MqttSnSessionRow) -> Result<()> {
    let result = s
        .connack_code
        .map(|c| if c == 0 { "accepted" } else { "rejected" });
    conn.prepare_cached(
        "INSERT INTO mqttsn_sessions (id, first_ts, last_ts, client_ip, client_port, gateway_ip, \
         gateway_port, node_id, kind, client_id, clean_session, keep_alive, will_topic, \
         will_qos, will_retain, will_payload_len, will_payload, will_updates, connack_ts, \
         connack_code, result, last_state, expires_ts, end_kind, end_ts, sleeps, sleep_max_s, \
         last_sleep_s, wakeups, port_changes, inherited_from, inherited_topics, pings, \
         last_ping_ts, flows, datagrams_c2g, \
         datagrams_g2c, bytes_c2g, bytes_g2c, publish_c2g, publish_g2c, qos_m1, \
         payload_bytes_c2g, payload_bytes_g2c, registered, unresolved, subscribe_count, \
         rejections, stored_messages, messages_truncated, malformed, protocol_errors, \
         state_dropped) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, \
         ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31, \
         ?32, ?33, ?34, ?35, ?36, ?37, ?38, ?39, ?40, ?41, ?42, ?43, ?44, ?45, ?46, ?47, ?48, \
         ?49, ?50, ?51, ?52, ?53) ON CONFLICT (id) DO NOTHING",
    )?
    .execute(params![
        s.id,
        s.first_ts,
        s.last_ts,
        s.client_ip.to_string(),
        s.client_port,
        s.gateway_ip.to_string(),
        s.gateway_port,
        s.node_id,
        s.kind,
        s.client_id,
        s.clean_session,
        s.keep_alive,
        s.will_topic,
        s.will_qos,
        s.will_retain,
        s.will_payload_len.map(sat),
        s.will_payload,
        s.will_updates,
        s.connack_ts,
        s.connack_code,
        result,
        s.last_state,
        s.expires_ts,
        s.end_kind,
        s.end_ts,
        s.sleeps,
        s.sleep_max_s,
        s.last_sleep_s,
        s.wakeups,
        s.port_changes,
        s.inherited_from,
        s.inherited_topics,
        sat(s.pings),
        s.last_ping_ts,
        s.flows,
        sat(s.datagrams_c2g),
        sat(s.datagrams_g2c),
        sat(s.bytes_c2g),
        sat(s.bytes_g2c),
        sat(s.publish_c2g),
        sat(s.publish_g2c),
        sat(s.qos_m1),
        sat(s.payload_bytes_c2g),
        sat(s.payload_bytes_g2c),
        s.registered,
        sat(s.unresolved),
        s.subscribe_count,
        s.rejections,
        s.stored_messages,
        s.messages_truncated,
        s.malformed,
        s.protocol_errors,
        s.state_dropped,
    ])?;
    Ok(())
}

fn insert_message(conn: &Connection, m: &MqttSnMessageRow) -> Result<()> {
    conn.prepare_cached(
        "INSERT INTO mqttsn_messages (session_id, seq, ts, frame, dir, mtype, qos, retain, dup, \
         topic_type, topic_id, topic, topic_source, msg_id, return_code, duration, client_id, \
         size, payload_len, payload, ack_state, ack_code, ack_ns, buffered, malformed) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, \
         ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25) ON CONFLICT DO NOTHING",
    )?
    .execute(params![
        m.session_id,
        m.seq,
        m.ts,
        m.frame,
        m.dir,
        m.mtype,
        m.qos,
        m.retain,
        m.dup,
        m.topic_type,
        m.topic_id,
        m.topic,
        m.topic_source,
        m.msg_id,
        m.return_code,
        m.duration,
        m.client_id,
        m.size,
        m.payload_len.map(sat),
        m.payload,
        m.ack_state,
        m.ack_code,
        m.ack_ns,
        m.buffered,
        m.malformed,
    ])?;
    Ok(())
}

/// End-of-import step `mqttsn` ([`finalize`]), registered in
/// `netsift_store::finalize::SESSION_FINALIZERS` (ADR-014, ADR-036).
pub const FINALIZER: crate::finalize::Finalizer = crate::finalize::Finalizer {
    id: "mqttsn",
    version: 1,
    after: &["indexes"],
    fills: &["mqttsn_gateways", "mqttsn_topics"],
    reads: &[
        "mqttsn_discovery",
        "mqttsn_sessions",
        "mqttsn_topic_sessions",
    ],
    run: finalize,
    // Over the whole session after an append: gateways and topics fold every session (P6.7).
    incremental: None,
};

/// Last timestamp of the capture: the one of the session summary (`stats.last_ts`), else the
/// end of the last chunk.
fn capture_end(conn: &Connection) -> Result<Option<i64>> {
    let meta: Option<String> = conn
        .query_row(
            "SELECT value FROM meta WHERE key = 'stats.last_ts'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(v) = meta.and_then(|v| v.parse::<i64>().ok()) {
        return Ok(Some(v));
    }
    Ok(conn.query_row("SELECT max(last_ts) FROM chunks", [], |r| r.get(0))?)
}

/// End-of-import step `mqttsn`: the end of the sessions emitted without one (`end_kind` NULL, or
/// resolved by a previous run: an append of chunks moves the end of the capture, ADR-040),
/// against the last timestamp of the capture, the same whatever the chunking: `capture` when
/// the session was still live then (its deadline not passed), else `asleep` when it slept, else
/// `timeout` (ended at its deadline), in one `UPDATE`; then the topics and gateways of the whole
/// session (`mqttsn_topics`, `mqttsn_gateways`), read by the lists without time range.
/// Idempotent.
pub(crate) fn finalize(conn: &Connection) -> Result<()> {
    if let Some(end) = capture_end(conn)? {
        resolve_ends(conn, end)?;
    }
    queries::materialize(conn)
}

fn resolve_ends(conn: &Connection, end: i64) -> Result<()> {
    conn.execute(
        "UPDATE mqttsn_sessions SET \
         end_kind = CASE WHEN expires_ts >= ?1 THEN 'capture' \
                         WHEN last_state = 'asleep' THEN 'asleep' ELSE 'timeout' END, \
         end_ts = CASE WHEN expires_ts >= ?1 OR last_state = 'asleep' THEN NULL \
                       ELSE expires_ts END \
         WHERE end_kind IS NULL OR end_kind IN ('capture', 'asleep', 'timeout')",
        params![end],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests;
