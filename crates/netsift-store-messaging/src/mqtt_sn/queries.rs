//! Read queries of the MQTT-SN sub-tab. Time range (ADR-030): sessions, clients, gateways, topic
//! aggregates, discovery aggregates and signals are folded rows (overlap, counters of the whole
//! row); stored messages are point records (`ts`).

use std::collections::BTreeMap;
use std::net::IpAddr;

use rusqlite::types::Value;
use rusqlite::{Connection, OptionalExtension, Row, ToSql, params};

use crate::error::{Result, StoreError};
use crate::query::{
    Conditions, EndpointInfo, Keyset, Page, PageRequest, decode_cursor, encode_cursor, keyset_page,
};
use crate::range::TimeRange;
use crate::records::conversion;

/// Rows per signal of [`signals`].
pub const MAX_SIGNAL_ITEMS: usize = 50;
/// Topics of a session detail.
pub const MAX_DETAIL_TOPICS: usize = 50;
/// Sleep cycles of a session detail.
pub const MAX_CYCLES: usize = 100;
/// Topic ids used without a registration seen, in a session detail.
const MAX_UNKNOWN_IDS: usize = 100;

/// Public addresses (core analyzer category).
const PUBLIC: &str = "(SELECT ip FROM hosts WHERE category = 'public')";
/// Gateway ids announced (ADVERTISE, or GWINFO of a gateway) by at least two addresses.
const CONFLICT_IDS: &str = "(SELECT gw_id FROM mqttsn_discovery WHERE mtype IN (0, 2) \
    AND gw_add IS NULL AND gw_id IS NOT NULL GROUP BY gw_id HAVING count(DISTINCT src_ip) >= 2)";
/// Addresses announcing a shared gateway id.
const CONFLICT_ADDRS: &str = "(SELECT src_ip FROM mqttsn_discovery WHERE mtype IN (0, 2) \
    AND gw_add IS NULL AND gw_id IN (SELECT gw_id FROM mqttsn_discovery WHERE mtype IN (0, 2) \
    AND gw_add IS NULL AND gw_id IS NOT NULL GROUP BY gw_id HAVING count(DISTINCT src_ip) >= 2))";

fn unsigned(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

fn ip(raw: &str, col: usize) -> rusqlite::Result<IpAddr> {
    raw.parse().map_err(|e| conversion(col, e))
}

fn parse_ip(raw: &str, field: &'static str) -> Result<IpAddr> {
    raw.parse().map_err(|_| StoreError::InvalidValue {
        field,
        reason: "not an address",
    })
}

fn json_strings(raw: Option<String>, col: usize) -> rusqlite::Result<Vec<String>> {
    match raw {
        None => Ok(Vec::new()),
        Some(raw) => serde_json::from_str(&raw).map_err(|e| conversion(col, e)),
    }
}

/// `%q%` with LIKE wildcards escaped; `None` for an empty search.
fn like_pattern(q: Option<&str>) -> Option<String> {
    let q = q.map(str::trim).filter(|q| !q.is_empty())?;
    let mut out = String::with_capacity(q.len() + 2);
    out.push('%');
    for c in q.chars() {
        if matches!(c, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('%');
    Some(out)
}

fn endpoint_info(r: &Row<'_>, prefix: &str) -> rusqlite::Result<EndpointInfo> {
    let names = format!("{prefix}_names");
    Ok(EndpointInfo {
        names: json_strings(r.get(names.as_str())?, 0)?,
        category: r.get(format!("{prefix}_category").as_str())?,
        country: r.get(format!("{prefix}_country").as_str())?,
    })
}

fn host_info(conn: &Connection, ip: &str) -> Result<EndpointInfo> {
    Ok(conn
        .query_row(
            "SELECT names, category, country FROM hosts WHERE ip = ?1",
            params![ip],
            |r| {
                Ok(EndpointInfo {
                    names: json_strings(r.get(0)?, 0)?,
                    category: r.get(1)?,
                    country: r.get(2)?,
                })
            },
        )
        .optional()?
        .unwrap_or_default())
}

fn where_sql(c: &Conditions) -> String {
    c.sql().map_or_else(String::new, |w| format!(" WHERE {w}"))
}

fn count(conn: &Connection, sql: &str, c: &Conditions) -> Result<u64> {
    let n: i64 = conn.query_row(sql, c.params().as_slice(), |r| r.get(0))?;
    Ok(unsigned(n))
}

/// Text cursor of a grouped page: `(sort, key)` encoded like the keyset cursors.
fn group_cursor(sort: i64, key: &str) -> Result<String> {
    encode_cursor(&Value::Integer(sort), &Value::Text(key.to_owned()))
}

fn read_group_cursor(cursor: Option<&str>) -> Result<Option<(i64, String)>> {
    let Some(cursor) = cursor else {
        return Ok(None);
    };
    match decode_cursor(cursor)? {
        (Value::Integer(a), Value::Text(b)) => Ok(Some((a, b))),
        _ => Err(StoreError::InvalidCursor),
    }
}

fn limit_of(request: &PageRequest) -> usize {
    usize::try_from(request.effective_limit()).unwrap_or(usize::MAX)
}

// ---- signals and filters -----------------------------------------------------------------------

/// A signal of `docs/specs/mqtt-sn.md` (« Signalements »).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Signal {
    /// Gateway of public address (side of a session, or sender of an ADVERTISE).
    PublicGateway,
    /// Gateway of non-public address with a session of a public client.
    ExposedGateway,
    /// `QoS` -1 PUBLISH without connection.
    Connectionless,
    /// A gateway id announced by at least two addresses.
    GatewayIdConflict,
    /// Subscription to `#` or `+/#`.
    Wildcard,
}

impl Signal {
    pub const ALL: [Self; 5] = [
        Self::PublicGateway,
        Self::ExposedGateway,
        Self::Connectionless,
        Self::GatewayIdConflict,
        Self::Wildcard,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PublicGateway => "public-gateway",
            Self::ExposedGateway => "exposed-gateway",
            Self::Connectionless => "connectionless",
            Self::GatewayIdConflict => "gateway-id-conflict",
            Self::Wildcard => "wildcard",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|x| x.as_str() == s)
    }

    /// Condition on a session `s`.
    fn sql(self) -> String {
        match self {
            Self::PublicGateway => format!("s.gateway_ip IN {PUBLIC}"),
            Self::ExposedGateway => {
                format!("s.gateway_ip NOT IN {PUBLIC} AND s.client_ip IN {PUBLIC}")
            }
            Self::Connectionless => "s.kind = 'connectionless'".to_owned(),
            Self::GatewayIdConflict => format!("s.gateway_ip IN {CONFLICT_ADDRS}"),
            Self::Wildcard => "EXISTS (SELECT 1 FROM mqttsn_subscriptions w \
                 WHERE w.session_id = s.id AND w.wildcard = 1)"
                .to_owned(),
        }
    }
}

/// Result filter of the session list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultFilter {
    Accepted,
    Rejected,
    /// No CONNACK seen.
    None,
}

/// Client of the client list (and its filter of the other lists).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientKey {
    /// A non-empty client identifier.
    Id(String),
    /// Sessions without identifier from this address (and wireless node, hexadecimal).
    Addr(IpAddr, Option<String>),
}

impl ClientKey {
    /// `id:<client id>`, `ip:<address>` or `ip:<address>/<node>`.
    pub fn parse(s: &str) -> Option<Self> {
        if let Some(id) = s.strip_prefix("id:") {
            return (!id.is_empty()).then(|| Self::Id(id.to_owned()));
        }
        let rest = s.strip_prefix("ip:")?;
        let (addr, node) = match rest.split_once('/') {
            Some((a, n)) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_hexdigit()) => {
                (a, Some(n.to_ascii_lowercase()))
            }
            Some(_) => return None,
            None => (rest, None),
        };
        addr.parse().ok().map(|a| Self::Addr(a, node))
    }

    pub fn to_key(&self) -> String {
        match self {
            Self::Id(id) => format!("id:{id}"),
            Self::Addr(ip, None) => format!("ip:{ip}"),
            Self::Addr(ip, Some(n)) => format!("ip:{ip}/{n}"),
        }
    }

    fn push(&self, c: &mut Conditions) {
        match self {
            Self::Id(id) => c.push("s.client_id = ?", [Value::Text(id.clone())]),
            Self::Addr(ip, node) => c.push(
                "coalesce(s.client_id, '') = '' AND s.client_ip = ? AND coalesce(s.node_id, '') = ?",
                [
                    Value::Text(ip.to_string()),
                    Value::Text(node.clone().unwrap_or_default()),
                ],
            ),
        }
    }
}

/// SQL of the client key of a session `s`.
const CLIENT_KEY: &str = "CASE WHEN coalesce(s.client_id, '') = '' THEN 'ip:' || s.client_ip \
    || CASE WHEN s.node_id IS NULL THEN '' ELSE '/' || s.node_id END \
    ELSE 'id:' || s.client_id END";

/// Filters of the session list (all optional, combined with AND).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionFilter {
    /// Text in the addresses, client identifier or wireless node.
    pub q: Option<String>,
    /// `connected`, `partial`, `connectionless`.
    pub kind: Option<&'static str>,
    pub result: Option<ResultFilter>,
    /// A value of `end_kind`.
    pub end: Option<&'static str>,
    pub gateway: Option<(IpAddr, u16)>,
    pub client: Option<ClientKey>,
    pub signal: Option<Signal>,
    /// One session.
    pub session: Option<i64>,
    pub range: Option<TimeRange>,
}

fn session_conditions(f: &SessionFilter) -> Conditions {
    let mut c = Conditions::new();
    if let Some(p) = like_pattern(f.q.as_deref()) {
        c.push(
            "s.client_ip LIKE ? ESCAPE '\\' OR s.gateway_ip LIKE ? ESCAPE '\\' \
             OR s.client_id LIKE ? ESCAPE '\\' OR s.node_id LIKE ? ESCAPE '\\'",
            std::iter::repeat_n(Value::Text(p), 4),
        );
    }
    if let Some(k) = f.kind {
        c.push("s.kind = ?", [Value::Text(k.to_owned())]);
    }
    match f.result {
        Some(ResultFilter::Accepted) => c.push("s.result = 'accepted'", []),
        Some(ResultFilter::Rejected) => c.push("s.result = 'rejected'", []),
        Some(ResultFilter::None) => c.push("s.result IS NULL", []),
        None => {}
    }
    if let Some(e) = f.end {
        c.push("s.end_kind = ?", [Value::Text(e.to_owned())]);
    }
    if let Some((ip, port)) = f.gateway {
        c.push(
            "s.gateway_ip = ? AND s.gateway_port = ?",
            [Value::Text(ip.to_string()), Value::Integer(i64::from(port))],
        );
    }
    if let Some(k) = &f.client {
        k.push(&mut c);
    }
    if let Some(s) = f.signal {
        c.push_owned(s.sql(), []);
    }
    if let Some(id) = f.session {
        c.push("s.id = ?", [Value::Integer(id)]);
    }
    if let Some(r) = f.range {
        r.push_overlap(&mut c, "s.first_ts", "s.last_ts");
    }
    c
}

fn range_conditions(
    range: Option<TimeRange>,
    first: &'static str,
    last: &'static str,
) -> Conditions {
    let mut c = Conditions::new();
    if let Some(r) = range {
        r.push_overlap(&mut c, first, last);
    }
    c
}

// ---- sessions ------------------------------------------------------------------------------------

/// A stored session with what the session knows about both ends.
#[allow(clippy::struct_excessive_bools)] // Independent facts about one session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionEntry {
    pub id: i64,
    pub first_ts: i64,
    pub last_ts: i64,
    pub client_ip: IpAddr,
    pub client_port: u16,
    pub gateway_ip: IpAddr,
    pub gateway_port: u16,
    pub node_id: Option<String>,
    pub kind: String,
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
    pub result: Option<String>,
    pub last_state: String,
    pub expires_ts: i64,
    pub end_kind: Option<String>,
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
    pub client: EndpointInfo,
    pub gateway: EndpointInfo,
    /// A subscription reads every topic.
    pub wildcard: bool,
}

const SESSION_FROM: &str = "mqttsn_sessions s \
    LEFT JOIN hosts hc ON hc.ip = s.client_ip LEFT JOIN hosts hg ON hg.ip = s.gateway_ip";
const SESSION_SELECT: &str = "s.*, hc.names AS hc_names, hc.category AS hc_category, \
    hc.country AS hc_country, hg.names AS hg_names, hg.category AS hg_category, \
    hg.country AS hg_country, EXISTS (SELECT 1 FROM mqttsn_subscriptions w \
    WHERE w.session_id = s.id AND w.wildcard = 1) AS wildcard_any";

fn session_entry(r: &Row<'_>) -> rusqlite::Result<SessionEntry> {
    let client: String = r.get("client_ip")?;
    let gateway: String = r.get("gateway_ip")?;
    let u = |name: &str| -> rusqlite::Result<u64> { Ok(unsigned(r.get(name)?)) };
    Ok(SessionEntry {
        id: r.get("id")?,
        first_ts: r.get("first_ts")?,
        last_ts: r.get("last_ts")?,
        client_ip: ip(&client, 0)?,
        client_port: r.get("client_port")?,
        gateway_ip: ip(&gateway, 0)?,
        gateway_port: r.get("gateway_port")?,
        node_id: r.get("node_id")?,
        kind: r.get("kind")?,
        client_id: r.get("client_id")?,
        clean_session: r.get("clean_session")?,
        keep_alive: r.get("keep_alive")?,
        will_topic: r.get("will_topic")?,
        will_qos: r.get("will_qos")?,
        will_retain: r.get("will_retain")?,
        will_payload_len: r.get::<_, Option<i64>>("will_payload_len")?.map(unsigned),
        will_payload: r.get("will_payload")?,
        will_updates: r.get("will_updates")?,
        connack_ts: r.get("connack_ts")?,
        connack_code: r.get("connack_code")?,
        result: r.get("result")?,
        last_state: r.get("last_state")?,
        expires_ts: r.get("expires_ts")?,
        end_kind: r.get("end_kind")?,
        end_ts: r.get("end_ts")?,
        sleeps: r.get("sleeps")?,
        sleep_max_s: r.get("sleep_max_s")?,
        last_sleep_s: r.get("last_sleep_s")?,
        wakeups: r.get("wakeups")?,
        port_changes: r.get("port_changes")?,
        inherited_from: r.get("inherited_from")?,
        inherited_topics: r.get("inherited_topics")?,
        pings: u("pings")?,
        last_ping_ts: r.get("last_ping_ts")?,
        flows: r.get("flows")?,
        datagrams_c2g: u("datagrams_c2g")?,
        datagrams_g2c: u("datagrams_g2c")?,
        bytes_c2g: u("bytes_c2g")?,
        bytes_g2c: u("bytes_g2c")?,
        publish_c2g: u("publish_c2g")?,
        publish_g2c: u("publish_g2c")?,
        qos_m1: u("qos_m1")?,
        payload_bytes_c2g: u("payload_bytes_c2g")?,
        payload_bytes_g2c: u("payload_bytes_g2c")?,
        registered: r.get("registered")?,
        unresolved: u("unresolved")?,
        subscribe_count: r.get("subscribe_count")?,
        rejections: r.get("rejections")?,
        stored_messages: r.get("stored_messages")?,
        messages_truncated: r.get("messages_truncated")?,
        malformed: r.get("malformed")?,
        protocol_errors: r.get("protocol_errors")?,
        state_dropped: r.get("state_dropped")?,
        client: endpoint_info(r, "hc")?,
        gateway: endpoint_info(r, "hg")?,
        wildcard: r.get("wildcard_any")?,
    })
}

/// One page of sessions, by start time then id.
pub fn sessions_page(
    conn: &Connection,
    filter: &SessionFilter,
    request: &PageRequest,
) -> Result<Page<SessionEntry>> {
    let c = session_conditions(filter);
    let w = c.sql();
    let query = Keyset {
        from: SESSION_FROM,
        select: SESSION_SELECT,
        sort: "s.first_ts",
        tiebreak: "s.id",
        descending: false,
        filter: w.as_deref(),
    };
    keyset_page(conn, &query, &c.params(), request, session_entry)
}

/// Number of sessions matching `filter`.
pub fn count_sessions(conn: &Connection, filter: &SessionFilter) -> Result<u64> {
    let c = session_conditions(filter);
    count(
        conn,
        &format!("SELECT count(*) FROM mqttsn_sessions s{}", where_sql(&c)),
        &c,
    )
}

/// One entry of the topic table of a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryEntry {
    pub topic_id: u16,
    pub topic: String,
    pub source: String,
    pub ts: i64,
    pub return_code: Option<u8>,
}

/// A subscription of a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriptionEntry {
    pub ts: i64,
    pub topic_type: String,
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
pub struct SessionTopic {
    /// `None`: the bucket of the topics beyond the bound.
    pub topic_type: Option<String>,
    pub topic_id: Option<u16>,
    pub topic: Option<String>,
    pub dir: String,
    pub messages: u64,
    pub payload_bytes: u64,
    pub buffered: u64,
}

/// One sleep cycle: DISCONNECT with a duration, then the waking PINGREQ.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SleepCycle {
    pub start_ts: i64,
    pub duration_s: u16,
    pub wake_ts: Option<i64>,
    /// Messages of the gateway delivered at the wake-up.
    pub delivered: u64,
}

/// A session with its topic table, subscriptions, topics and sleep cycles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionDetail {
    pub entry: SessionEntry,
    pub registry: Vec<RegistryEntry>,
    /// Registered ids published without a registration seen.
    pub unknown_ids: Vec<u16>,
    pub subscriptions: Vec<SubscriptionEntry>,
    pub topics: Vec<SessionTopic>,
    pub cycles: Vec<SleepCycle>,
}

/// The sleep cycles of a session, from its stored messages (at most [`MAX_CYCLES`]).
fn cycles(conn: &Connection, id: i64) -> Result<Vec<SleepCycle>> {
    let mut stmt = conn.prepare(
        "SELECT ts, dir, mtype, duration, client_id, buffered FROM mqttsn_messages \
         WHERE session_id = ?1 ORDER BY seq",
    )?;
    let mut rows = stmt.query(params![id])?;
    let mut out: Vec<SleepCycle> = Vec::new();
    while let Some(r) = rows.next()? {
        let ts: i64 = r.get(0)?;
        let dir: String = r.get(1)?;
        let mtype: u8 = r.get(2)?;
        let duration: Option<u16> = r.get(3)?;
        let client_id: Option<String> = r.get(4)?;
        let buffered: bool = r.get(5)?;
        match (dir.as_str(), mtype, duration) {
            ("c", 0x18, Some(d)) => {
                if out.len() >= MAX_CYCLES {
                    break;
                }
                out.push(SleepCycle {
                    start_ts: ts,
                    duration_s: d,
                    wake_ts: None,
                    delivered: 0,
                });
            }
            ("c", 0x16, _) if client_id.is_some() => {
                if let Some(c) = out.last_mut()
                    && c.wake_ts.is_none()
                {
                    c.wake_ts = Some(ts);
                }
            }
            ("g", _, _) if buffered => {
                if let Some(c) = out.last_mut() {
                    c.delivered = c.delivered.saturating_add(1);
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

/// The session `id`, `None` when unknown.
pub fn session_detail(conn: &Connection, id: i64) -> Result<Option<SessionDetail>> {
    let sql = format!("SELECT {SESSION_SELECT} FROM {SESSION_FROM} WHERE s.id = ?1");
    let Some(entry) = conn
        .query_row(&sql, params![id], session_entry)
        .optional()?
    else {
        return Ok(None);
    };
    let registry = conn
        .prepare(
            "SELECT topic_id, topic, source, ts, return_code FROM mqttsn_registry \
             WHERE session_id = ?1 ORDER BY ts, topic_id, source",
        )?
        .query_map(params![id], |r| {
            Ok(RegistryEntry {
                topic_id: r.get(0)?,
                topic: r.get(1)?,
                source: r.get(2)?,
                ts: r.get(3)?,
                return_code: r.get(4)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let registry = with_inherited(conn, &entry, registry)?;
    let unknown_ids = conn
        .prepare(
            "SELECT DISTINCT topic_id FROM mqttsn_topic_sessions WHERE session_id = ?1 \
             AND topic_type = 'normal' AND topic IS NULL AND topic_id IS NOT NULL \
             ORDER BY topic_id LIMIT ?2",
        )?
        .query_map(params![id, MAX_UNKNOWN_IDS], |r| r.get::<_, u16>(0))?
        .collect::<rusqlite::Result<Vec<u16>>>()?;
    let subscriptions = conn
        .prepare(
            "SELECT ts, topic_type, filter, topic_id, qos, granted_qos, granted_topic_id, \
             return_code, wildcard, unsubscribed_ts FROM mqttsn_subscriptions \
             WHERE session_id = ?1 ORDER BY seq",
        )?
        .query_map(params![id], |r| {
            Ok(SubscriptionEntry {
                ts: r.get(0)?,
                topic_type: r.get(1)?,
                filter: r.get(2)?,
                topic_id: r.get(3)?,
                qos: r.get(4)?,
                granted_qos: r.get(5)?,
                granted_topic_id: r.get(6)?,
                return_code: r.get(7)?,
                wildcard: r.get(8)?,
                unsubscribed_ts: r.get(9)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let topics = conn
        .prepare(
            "SELECT topic_type, topic_id, topic, dir, messages, payload_bytes, buffered \
             FROM mqttsn_topic_sessions WHERE session_id = ?1 \
             ORDER BY messages DESC, topic, topic_id, dir LIMIT ?2",
        )?
        .query_map(params![id, MAX_DETAIL_TOPICS], |r| {
            Ok(SessionTopic {
                topic_type: r.get(0)?,
                topic_id: r.get(1)?,
                topic: r.get(2)?,
                dir: r.get(3)?,
                messages: unsigned(r.get(4)?),
                payload_bytes: unsigned(r.get(5)?),
                buffered: unsigned(r.get(6)?),
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Some(SessionDetail {
        entry,
        registry,
        unknown_ids,
        subscriptions,
        topics,
        cycles: cycles(conn, id)?,
    }))
}

// ---- messages ----------------------------------------------------------------------------------

/// A stored message, with its session's client and gateway (messages list).
#[allow(clippy::struct_excessive_bools)] // Independent facts about one message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageEntry {
    pub id: i64,
    pub session_id: i64,
    pub seq: u32,
    pub ts: i64,
    pub dir: String,
    pub mtype: u8,
    pub qos: Option<i8>,
    pub retain: bool,
    pub dup: bool,
    pub topic_type: Option<String>,
    pub topic_id: Option<u16>,
    pub topic: Option<String>,
    pub topic_source: Option<String>,
    pub msg_id: Option<u16>,
    pub return_code: Option<u8>,
    pub duration: Option<u16>,
    pub client_id: Option<String>,
    pub size: u64,
    pub payload_len: Option<u64>,
    pub payload: Option<Vec<u8>>,
    pub ack_state: Option<String>,
    pub ack_code: Option<u8>,
    pub ack_ns: Option<i64>,
    pub buffered: bool,
    pub malformed: bool,
    /// From the session (messages list only; `None` in a transcript).
    pub peer: Option<MessagePeer>,
}

/// Session of a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessagePeer {
    pub client_id: Option<String>,
    pub client_ip: IpAddr,
    pub node_id: Option<String>,
    pub client: EndpointInfo,
    pub gateway_ip: IpAddr,
    pub gateway_port: u16,
    pub gateway: EndpointInfo,
}

const MESSAGE_COLUMNS: &str = "m.id, m.session_id, m.seq, m.ts, m.dir, m.mtype, m.qos, m.retain, \
    m.dup, m.topic_type, m.topic_id, m.topic, m.topic_source, m.msg_id, m.return_code, \
    m.duration, m.client_id, m.size, m.payload_len, m.payload, m.ack_state, m.ack_code, \
    m.ack_ns, m.buffered, m.malformed";
const PEER_SELECT: &str = "m.id, m.session_id, m.seq, m.ts, m.dir, m.mtype, m.qos, m.retain, \
    m.dup, m.topic_type, m.topic_id, m.topic, m.topic_source, m.msg_id, m.return_code, \
    m.duration, m.client_id, m.size, m.payload_len, m.payload, m.ack_state, m.ack_code, \
    m.ack_ns, m.buffered, m.malformed, s.client_id AS peer_client_id, \
    s.client_ip AS peer_client_ip, s.node_id AS peer_node_id, s.gateway_ip AS peer_gateway_ip, \
    s.gateway_port AS peer_gateway_port, hc.names AS hc_names, hc.category AS hc_category, \
    hc.country AS hc_country, hg.names AS hg_names, hg.category AS hg_category, \
    hg.country AS hg_country";
const PEER_FROM: &str = "mqttsn_messages m JOIN mqttsn_sessions s ON s.id = m.session_id \
    LEFT JOIN hosts hc ON hc.ip = s.client_ip LEFT JOIN hosts hg ON hg.ip = s.gateway_ip";

fn message_entry(r: &Row<'_>, with_peer: bool) -> rusqlite::Result<MessageEntry> {
    let peer = if with_peer {
        let client: String = r.get("peer_client_ip")?;
        let gateway: String = r.get("peer_gateway_ip")?;
        Some(MessagePeer {
            client_id: r.get("peer_client_id")?,
            client_ip: ip(&client, 0)?,
            node_id: r.get("peer_node_id")?,
            client: endpoint_info(r, "hc")?,
            gateway_ip: ip(&gateway, 0)?,
            gateway_port: r.get("peer_gateway_port")?,
            gateway: endpoint_info(r, "hg")?,
        })
    } else {
        None
    };
    Ok(MessageEntry {
        id: r.get("id")?,
        session_id: r.get("session_id")?,
        seq: r.get("seq")?,
        ts: r.get("ts")?,
        dir: r.get("dir")?,
        mtype: r.get("mtype")?,
        qos: r.get("qos")?,
        retain: r.get("retain")?,
        dup: r.get("dup")?,
        topic_type: r.get("topic_type")?,
        topic_id: r.get("topic_id")?,
        topic: r.get("topic")?,
        topic_source: r.get("topic_source")?,
        msg_id: r.get("msg_id")?,
        return_code: r.get("return_code")?,
        duration: r.get("duration")?,
        client_id: r.get("client_id")?,
        size: unsigned(r.get("size")?),
        payload_len: r.get::<_, Option<i64>>("payload_len")?.map(unsigned),
        payload: r.get("payload")?,
        ack_state: r.get("ack_state")?,
        ack_code: r.get("ack_code")?,
        ack_ns: r.get("ack_ns")?,
        buffered: r.get("buffered")?,
        malformed: r.get("malformed")?,
        peer,
    })
}

/// Filters of a transcript.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TranscriptFilter {
    pub mtype: Option<u8>,
    pub range: Option<TimeRange>,
}

fn transcript_conditions(session: i64, f: &TranscriptFilter) -> Conditions {
    let mut c = Conditions::new();
    c.push("m.session_id = ?", [Value::Integer(session)]);
    if let Some(t) = f.mtype {
        c.push("m.mtype = ?", [Value::Integer(i64::from(t))]);
    }
    if let Some(r) = f.range {
        r.push_point_scan(&mut c, "m.ts");
    }
    c
}

/// One page of the stored messages of a session, by `seq`.
pub fn transcript_page(
    conn: &Connection,
    session: i64,
    filter: &TranscriptFilter,
    request: &PageRequest,
) -> Result<Page<MessageEntry>> {
    let c = transcript_conditions(session, filter);
    let w = c.sql();
    let query = Keyset {
        from: "mqttsn_messages m",
        select: MESSAGE_COLUMNS,
        sort: "m.seq",
        tiebreak: "m.id",
        descending: false,
        filter: w.as_deref(),
    };
    keyset_page(conn, &query, &c.params(), request, |r| {
        message_entry(r, false)
    })
}

/// Number of stored messages of a session matching `filter`.
pub fn count_transcript(conn: &Connection, session: i64, filter: &TranscriptFilter) -> Result<u64> {
    let c = transcript_conditions(session, filter);
    count(
        conn,
        &format!("SELECT count(*) FROM mqttsn_messages m{}", where_sql(&c)),
        &c,
    )
}

/// Filters of the message list (stored PUBLISH).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MessageFilter {
    /// Text in the topic or the client identifier (never the payload).
    pub q: Option<String>,
    /// A topic name (resolved or short).
    pub topic: Option<String>,
    /// `normal`, `predefined`, `short`.
    pub topic_type: Option<&'static str>,
    pub topic_id: Option<u16>,
    /// `c` (published by a client) or `g` (delivered by the gateway).
    pub dir: Option<&'static str>,
    pub qos: Option<i8>,
    pub session: Option<i64>,
    pub client: Option<ClientKey>,
    pub gateway: Option<(IpAddr, u16)>,
    pub range: Option<TimeRange>,
}

fn message_conditions(f: &MessageFilter) -> Conditions {
    let mut c = Conditions::new();
    c.push("m.mtype = 12", []);
    if let Some(p) = like_pattern(f.q.as_deref()) {
        c.push(
            "m.topic LIKE ? ESCAPE '\\' OR s.client_id LIKE ? ESCAPE '\\'",
            [Value::Text(p.clone()), Value::Text(p)],
        );
    }
    if let Some(t) = &f.topic {
        c.push("m.topic = ?", [Value::Text(t.clone())]);
    }
    if let Some(t) = f.topic_type {
        c.push("m.topic_type = ?", [Value::Text(t.to_owned())]);
    }
    if let Some(id) = f.topic_id {
        c.push("m.topic_id = ?", [Value::Integer(i64::from(id))]);
    }
    if let Some(d) = f.dir {
        c.push("m.dir = ?", [Value::Text(d.to_owned())]);
    }
    if let Some(q) = f.qos {
        c.push("m.qos = ?", [Value::Integer(i64::from(q))]);
    }
    if let Some(id) = f.session {
        c.push("m.session_id = ?", [Value::Integer(id)]);
    }
    if let Some(k) = &f.client {
        k.push(&mut c);
    }
    if let Some((ip, port)) = f.gateway {
        c.push(
            "s.gateway_ip = ? AND s.gateway_port = ?",
            [Value::Text(ip.to_string()), Value::Integer(i64::from(port))],
        );
    }
    if let Some(r) = f.range {
        r.push_point(&mut c, "m.ts");
    }
    c
}

/// One page of stored messages (PUBLISH), by time then id.
pub fn messages_page(
    conn: &Connection,
    filter: &MessageFilter,
    request: &PageRequest,
) -> Result<Page<MessageEntry>> {
    let c = message_conditions(filter);
    let w = c.sql();
    let query = Keyset {
        from: PEER_FROM,
        select: PEER_SELECT,
        sort: "m.ts",
        tiebreak: "m.id",
        descending: false,
        filter: w.as_deref(),
    };
    keyset_page(conn, &query, &c.params(), request, |r| {
        message_entry(r, true)
    })
}

/// Number of stored messages matching `filter`.
pub fn count_messages(conn: &Connection, filter: &MessageFilter) -> Result<u64> {
    let c = message_conditions(filter);
    count(
        conn,
        &format!(
            "SELECT count(*) FROM mqttsn_messages m JOIN mqttsn_sessions s \
             ON s.id = m.session_id{}",
            where_sql(&c)
        ),
        &c,
    )
}

// ---- clients -----------------------------------------------------------------------------------

/// Sessions of one client (grouped by client key).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientEntry {
    pub key: String,
    /// `None`: sessions without identifier from one address (and wireless node).
    pub client_id: Option<String>,
    /// At most 8 addresses with what the session knows about them.
    pub addresses: Vec<(IpAddr, EndpointInfo)>,
    pub address_count: u64,
    /// At most 4 wireless nodes (hexadecimal).
    pub nodes: Vec<String>,
    pub node_count: u64,
    /// At most 4 gateways.
    pub gateways: Vec<(IpAddr, u16)>,
    pub gateway_count: u64,
    pub sessions: u64,
    pub accepted: u64,
    pub rejected: u64,
    pub sleeps: u64,
    pub publish_c2g: u64,
    pub publish_g2c: u64,
    pub topics_published: u64,
    pub subscriptions: u64,
    pub wildcard: bool,
    pub connectionless: bool,
    pub public_gateway: bool,
    pub first_ts: i64,
    pub last_ts: i64,
}

/// Filters of the client, gateway, topic and discovery lists.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupFilter {
    pub q: Option<String>,
    pub range: Option<TimeRange>,
}

fn group_conditions(f: &GroupFilter) -> Conditions {
    let mut c = Conditions::new();
    if let Some(p) = like_pattern(f.q.as_deref()) {
        c.push(
            "s.client_ip LIKE ? ESCAPE '\\' OR s.gateway_ip LIKE ? ESCAPE '\\' \
             OR s.client_id LIKE ? ESCAPE '\\' OR s.node_id LIKE ? ESCAPE '\\'",
            std::iter::repeat_n(Value::Text(p), 4),
        );
    }
    if let Some(r) = f.range {
        r.push_overlap(&mut c, "s.first_ts", "s.last_ts");
    }
    c
}

/// One page of clients, by key.
#[allow(clippy::too_many_lines, clippy::items_after_statements)] // One grouped query, then the rows.
pub fn clients_page(
    conn: &Connection,
    filter: &GroupFilter,
    request: &PageRequest,
) -> Result<Page<ClientEntry>> {
    let c = group_conditions(filter);
    let cursor = read_group_cursor(request.cursor.as_deref())?;
    let limit = limit_of(request);
    let having = if cursor.is_some() {
        " HAVING ckey > ?"
    } else {
        ""
    };
    let sql = format!(
        "SELECT {CLIENT_KEY} AS ckey, max(nullif(s.client_id, '')), \
         json_group_array(DISTINCT s.client_ip), count(DISTINCT s.client_ip), \
         json_group_array(DISTINCT s.node_id) FILTER (WHERE s.node_id IS NOT NULL), \
         count(DISTINCT s.node_id), \
         json_group_array(DISTINCT s.gateway_ip || ' ' || s.gateway_port), \
         count(DISTINCT s.gateway_ip || ' ' || s.gateway_port), count(*), \
         coalesce(sum(s.result = 'accepted'), 0), coalesce(sum(s.result = 'rejected'), 0), \
         sum(s.sleeps), sum(s.publish_c2g), sum(s.publish_g2c), sum(s.subscribe_count), \
         min(s.first_ts), max(s.last_ts), json_group_array(s.id), \
         max(s.kind = 'connectionless'), max(s.gateway_ip IN {PUBLIC}) \
         FROM mqttsn_sessions s{} GROUP BY ckey{having} ORDER BY ckey LIMIT ?",
        where_sql(&c)
    );
    let fetch = i64::try_from(limit).unwrap_or(i64::MAX).saturating_add(1);
    let mut all: Vec<&dyn ToSql> = c.params();
    if let Some((_, key)) = &cursor {
        all.push(key);
    }
    all.push(&fetch);
    struct Raw {
        key: String,
        client_id: Option<String>,
        ips: String,
        ip_count: i64,
        nodes: Option<String>,
        node_count: i64,
        gateways: String,
        gateway_count: i64,
        sessions: i64,
        accepted: i64,
        rejected: i64,
        sleeps: i64,
        c2g: i64,
        g2c: i64,
        subs: i64,
        first: i64,
        last: i64,
        ids: String,
        connectionless: bool,
        public: bool,
    }
    let raws = conn
        .prepare(&sql)?
        .query_map(all.as_slice(), |r| {
            Ok(Raw {
                key: r.get(0)?,
                client_id: r.get(1)?,
                ips: r.get(2)?,
                ip_count: r.get(3)?,
                nodes: r.get(4)?,
                node_count: r.get(5)?,
                gateways: r.get(6)?,
                gateway_count: r.get(7)?,
                sessions: r.get(8)?,
                accepted: r.get(9)?,
                rejected: r.get(10)?,
                sleeps: r.get(11)?,
                c2g: r.get(12)?,
                g2c: r.get(13)?,
                subs: r.get(14)?,
                first: r.get(15)?,
                last: r.get(16)?,
                ids: r.get(17)?,
                connectionless: r.get::<_, Option<bool>>(18)?.unwrap_or(false),
                public: r.get::<_, Option<bool>>(19)?.unwrap_or(false),
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let more = raws.len() > limit;
    let mut items = Vec::new();
    for raw in raws.into_iter().take(limit) {
        let ips: Vec<String> = serde_json::from_str(&raw.ips)?;
        let mut addresses = Vec::new();
        for text in ips.iter().take(8) {
            addresses.push((parse_ip(text, "client_ip")?, host_info(conn, text)?));
        }
        let mut nodes: Vec<String> = match raw.nodes {
            Some(n) => serde_json::from_str(&n)?,
            None => Vec::new(),
        };
        nodes.truncate(4);
        let gateways: Vec<String> = serde_json::from_str(&raw.gateways)?;
        let gateways = gateways
            .iter()
            .take(4)
            .filter_map(|g| {
                let (a, p) = g.split_once(' ')?;
                Some((a.parse().ok()?, p.parse().ok()?))
            })
            .collect();
        let (topics, wildcard): (i64, bool) = conn.query_row(
            "SELECT (SELECT count(DISTINCT coalesce(topic_type, '') || ' ' || \
             coalesce(topic_id, -1) || ' ' || coalesce(topic, '')) FROM mqttsn_topic_sessions \
             WHERE dir = 'c' AND topic_type IS NOT NULL \
             AND session_id IN (SELECT value FROM json_each(?1))), \
             EXISTS (SELECT 1 FROM mqttsn_subscriptions WHERE wildcard = 1 \
             AND session_id IN (SELECT value FROM json_each(?1)))",
            params![raw.ids],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        items.push(ClientEntry {
            client_id: raw
                .key
                .starts_with("id:")
                .then(|| raw.client_id.clone())
                .flatten(),
            addresses,
            address_count: unsigned(raw.ip_count),
            nodes,
            node_count: unsigned(raw.node_count),
            gateways,
            gateway_count: unsigned(raw.gateway_count),
            sessions: unsigned(raw.sessions),
            accepted: unsigned(raw.accepted),
            rejected: unsigned(raw.rejected),
            sleeps: unsigned(raw.sleeps),
            publish_c2g: unsigned(raw.c2g),
            publish_g2c: unsigned(raw.g2c),
            topics_published: unsigned(topics),
            subscriptions: unsigned(raw.subs),
            wildcard,
            connectionless: raw.connectionless,
            public_gateway: raw.public,
            first_ts: raw.first,
            last_ts: raw.last,
            key: raw.key,
        });
    }
    let next_cursor = match (more, items.last()) {
        (true, Some(last)) => Some(group_cursor(0, &last.key)?),
        _ => None,
    };
    Ok(Page { items, next_cursor })
}

/// Number of clients (client keys) matching `filter`.
pub fn count_clients(conn: &Connection, filter: &GroupFilter) -> Result<u64> {
    let c = group_conditions(filter);
    count(
        conn,
        &format!(
            "SELECT count(DISTINCT {CLIENT_KEY}) FROM mqttsn_sessions s{}",
            where_sql(&c)
        ),
        &c,
    )
}

// ---- gateways ----------------------------------------------------------------------------------

/// One gateway endpoint (address, port), from the sessions and the discovery.
#[allow(clippy::struct_excessive_bools)] // Independent facts about one gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayEntry {
    pub ip: IpAddr,
    pub port: u16,
    pub info: EndpointInfo,
    pub public: bool,
    /// Gateway ids announced (at most 4).
    pub gw_ids: Vec<u8>,
    pub advertise: u64,
    /// Last duration announced by an ADVERTISE.
    pub advertise_duration: Option<u16>,
    pub gwinfo: u64,
    /// SEARCHGW sent to the port of the gateway.
    pub searchgw: u64,
    pub sessions: u64,
    pub clients: u64,
    /// Forwarder addresses (sessions of wireless nodes).
    pub forwarders: u64,
    pub messages: u64,
    pub first_ts: i64,
    pub last_ts: i64,
    /// The address is also the client of an MQTT connection (relays to a broker).
    pub mqtt_client: bool,
    /// A gateway id it announced is announced by another address.
    pub id_conflict: bool,
    /// Non-public, with a session of a public client.
    pub exposed: bool,
}

#[derive(Debug, Clone, Default)]
struct GatewayAgg {
    sessions: u64,
    clients: u64,
    forwarders: u64,
    messages: u64,
    exposed: bool,
    advertise: u64,
    gwinfo: u64,
    searchgw: u64,
    first_ts: Option<i64>,
    last_ts: Option<i64>,
}

impl GatewayAgg {
    fn span(&mut self, first: i64, last: i64) {
        self.first_ts = Some(self.first_ts.map_or(first, |f| f.min(first)));
        self.last_ts = Some(self.last_ts.map_or(last, |l| l.max(last)));
    }
}

/// Every gateway overlapping `filter`, with its aggregates, by sessions (descending) then
/// address and port.
fn gateway_aggs(
    conn: &Connection,
    filter: &GroupFilter,
) -> Result<Vec<((String, u16), GatewayAgg)>> {
    let all = if filter.range.is_none() && super::FINALIZER.done(conn)? {
        stored_gateways(conn)?
    } else {
        compute_gateways(conn, filter.range)?
    };
    let mut out: Vec<((String, u16), GatewayAgg)> = all
        .into_iter()
        .filter(|(k, _)| {
            filter
                .q
                .as_deref()
                .map(str::trim)
                .filter(|q| !q.is_empty())
                .is_none_or(|q| k.0.contains(q) || k.1.to_string() == q)
        })
        .collect();
    out.sort_by(|(ka, a), (kb, b)| b.sessions.cmp(&a.sessions).then_with(|| ka.cmp(kb)));
    Ok(out)
}

/// The gateways of the whole session, as the step `mqttsn` stored them.
fn stored_gateways(conn: &Connection) -> Result<Vec<((String, u16), GatewayAgg)>> {
    Ok(conn
        .prepare(
            "SELECT ip, port, sessions, clients, forwarders, messages, exposed, advertise, gwinfo, \
             searchgw, first_ts, last_ts FROM mqttsn_gateways",
        )?
        .query_map([], |r| {
            Ok((
                (r.get(0)?, r.get(1)?),
                GatewayAgg {
                    sessions: unsigned(r.get(2)?),
                    clients: unsigned(r.get(3)?),
                    forwarders: unsigned(r.get(4)?),
                    messages: unsigned(r.get(5)?),
                    exposed: r.get(6)?,
                    advertise: unsigned(r.get(7)?),
                    gwinfo: unsigned(r.get(8)?),
                    searchgw: unsigned(r.get(9)?),
                    first_ts: Some(r.get(10)?),
                    last_ts: Some(r.get(11)?),
                },
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?)
}

/// The gateways overlapping `range` with their aggregates, from the sessions and the discovery.
#[allow(clippy::type_complexity)] // Rows of the grouped queries.
fn compute_gateways(
    conn: &Connection,
    range: Option<TimeRange>,
) -> Result<Vec<((String, u16), GatewayAgg)>> {
    let filter = GroupFilter { q: None, range };
    let mut map: BTreeMap<(String, u16), GatewayAgg> = BTreeMap::new();
    let c = range_conditions(filter.range, "s.first_ts", "s.last_ts");
    let sql = format!(
        "SELECT s.gateway_ip, s.gateway_port, count(*), count(DISTINCT {CLIENT_KEY}), \
         count(DISTINCT CASE WHEN s.node_id IS NOT NULL THEN s.client_ip END), \
         sum(s.publish_c2g + s.publish_g2c), \
         max(s.client_ip IN {PUBLIC} AND s.gateway_ip NOT IN {PUBLIC}), \
         min(s.first_ts), max(s.last_ts) FROM mqttsn_sessions s{} \
         GROUP BY +s.gateway_ip, +s.gateway_port",
        where_sql(&c)
    );
    let rows: Vec<(String, u16, i64, i64, i64, i64, Option<bool>, i64, i64)> = conn
        .prepare(&sql)?
        .query_map(c.params().as_slice(), |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
                r.get(8)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for (ip, port, n, clients, fwd, msgs, exposed, first, last) in rows {
        let a = map.entry((ip, port)).or_default();
        a.sessions = unsigned(n);
        a.clients = unsigned(clients);
        a.forwarders = unsigned(fwd);
        a.messages = unsigned(msgs);
        a.exposed = exposed.unwrap_or(false);
        a.span(first, last);
    }
    // Announcements sent by the gateway (ADVERTISE, GWINFO of a gateway); SEARCHGW to its port.
    let c = range_conditions(filter.range, "d.first_ts", "d.last_ts");
    let and = c.sql().map_or_else(String::new, |w| format!(" AND {w}"));
    let sql = format!(
        "SELECT d.src_ip, d.src_port, d.mtype, sum(d.messages), min(d.first_ts), max(d.last_ts) \
         FROM mqttsn_discovery d WHERE d.mtype IN (0, 2) AND d.gw_add IS NULL{and} \
         GROUP BY d.src_ip, d.src_port, d.mtype"
    );
    let rows: Vec<(String, u16, u8, i64, i64, i64)> = conn
        .prepare(&sql)?
        .query_map(c.params().as_slice(), |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for (ip, port, mtype, n, first, last) in rows {
        let a = map.entry((ip, port)).or_default();
        if mtype == 0 {
            a.advertise = a.advertise.saturating_add(unsigned(n));
        } else {
            a.gwinfo = a.gwinfo.saturating_add(unsigned(n));
        }
        a.span(first, last);
    }
    let sql = format!(
        "SELECT d.dst_port, sum(d.messages) FROM mqttsn_discovery d WHERE d.mtype = 1{and} \
         GROUP BY d.dst_port"
    );
    let searches: BTreeMap<u16, u64> = conn
        .prepare(&sql)?
        .query_map(c.params().as_slice(), |r| {
            Ok((r.get::<_, u16>(0)?, unsigned(r.get(1)?)))
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(map
        .into_iter()
        .map(|(k, mut a)| {
            a.searchgw = searches.get(&k.1).copied().unwrap_or(0);
            (k, a)
        })
        .collect())
}

/// Text key of a gateway in the cursor (`<ip> <port>`, the port zero-padded for its order).
fn gateway_key(ip: &str, port: u16) -> String {
    format!("{ip} {port:05}")
}

/// One page of gateways, by sessions (descending) then address and port.
pub fn gateways_page(
    conn: &Connection,
    filter: &GroupFilter,
    request: &PageRequest,
) -> Result<Page<GatewayEntry>> {
    gateways_of(conn, &gateway_aggs(conn, filter)?, request)
}

/// [`gateways_page`] and [`count_gateways`] from one computation of the gateways (the list of
/// the view: under a range, the gateways are regrouped from the sessions once per request).
pub fn gateways_page_counted(
    conn: &Connection,
    filter: &GroupFilter,
    request: &PageRequest,
) -> Result<(Page<GatewayEntry>, u64)> {
    let all = gateway_aggs(conn, filter)?;
    let page = gateways_of(conn, &all, request)?;
    Ok((page, u64::try_from(all.len()).unwrap_or(u64::MAX)))
}

/// One page of `all` (ordered as [`gateway_aggs`] returns them).
fn gateways_of(
    conn: &Connection,
    all: &[((String, u16), GatewayAgg)],
    request: &PageRequest,
) -> Result<Page<GatewayEntry>> {
    let cursor = read_group_cursor(request.cursor.as_deref())?;
    let limit = limit_of(request);
    let start = match &cursor {
        None => 0,
        Some((n, key)) => all
            .iter()
            .position(|((ip, port), a)| {
                let sessions = i64::try_from(a.sessions).unwrap_or(i64::MAX);
                sessions < *n || (sessions == *n && gateway_key(ip, *port) > *key)
            })
            .unwrap_or(all.len()),
    };
    let rest = all.get(start..).unwrap_or_default();
    let mut items = Vec::new();
    for ((ip_text, port), a) in rest.iter().take(limit) {
        let info = host_info(conn, ip_text)?;
        let gw_ids: Vec<u8> = conn
            .prepare(
                "SELECT DISTINCT gw_id FROM mqttsn_discovery WHERE src_ip = ?1 AND src_port = ?2 \
                 AND mtype IN (0, 2) AND gw_add IS NULL AND gw_id IS NOT NULL ORDER BY gw_id \
                 LIMIT 4",
            )?
            .query_map(params![ip_text, port], |r| r.get::<_, u8>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let advertise_duration: Option<u16> = conn
            .query_row(
                "SELECT duration FROM mqttsn_discovery WHERE src_ip = ?1 AND src_port = ?2 \
                 AND mtype = 0 ORDER BY last_ts DESC LIMIT 1",
                params![ip_text, port],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        let (mqtt_client, id_conflict): (bool, bool) = conn.query_row(
            &format!(
                "SELECT EXISTS (SELECT 1 FROM mqtt_connections WHERE client_ip = ?1), \
                 ?1 IN {CONFLICT_ADDRS}"
            ),
            params![ip_text],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        items.push(GatewayEntry {
            ip: parse_ip(ip_text, "gateway_ip")?,
            port: *port,
            public: info.category.as_deref() == Some("public"),
            info,
            gw_ids,
            advertise: a.advertise,
            advertise_duration,
            gwinfo: a.gwinfo,
            searchgw: a.searchgw,
            sessions: a.sessions,
            clients: a.clients,
            forwarders: a.forwarders,
            messages: a.messages,
            first_ts: a.first_ts.unwrap_or(0),
            last_ts: a.last_ts.unwrap_or(0),
            mqtt_client,
            id_conflict,
            exposed: a.exposed,
        });
    }
    let next_cursor = match (rest.len() > limit, items.last()) {
        (true, Some(last)) => Some(group_cursor(
            i64::try_from(last.sessions).unwrap_or(i64::MAX),
            &gateway_key(&last.ip.to_string(), last.port),
        )?),
        _ => None,
    };
    Ok(Page { items, next_cursor })
}

/// Number of gateways matching `filter`.
pub fn count_gateways(conn: &Connection, filter: &GroupFilter) -> Result<u64> {
    Ok(u64::try_from(gateway_aggs(conn, filter)?.len()).unwrap_or(u64::MAX))
}

// ---- discovery ---------------------------------------------------------------------------------

/// One discovery aggregate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryEntry {
    pub flow_id: i64,
    pub mtype: u8,
    pub src_ip: IpAddr,
    pub src_port: u16,
    pub src: EndpointInfo,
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

/// Filters of the discovery list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiscoveryFilter {
    /// Aggregates sent by this address (and port).
    pub gateway: Option<(IpAddr, u16)>,
    pub range: Option<TimeRange>,
}

fn discovery_conditions(f: &DiscoveryFilter) -> Conditions {
    let mut c = Conditions::new();
    if let Some((ip, port)) = f.gateway {
        c.push(
            "d.src_ip = ? AND d.src_port = ?",
            [Value::Text(ip.to_string()), Value::Integer(i64::from(port))],
        );
    }
    if let Some(r) = f.range {
        r.push_overlap(&mut c, "d.first_ts", "d.last_ts");
    }
    c
}

/// One page of discovery aggregates, by start then (flow, type, gateway id).
pub fn discovery_page(
    conn: &Connection,
    filter: &DiscoveryFilter,
    request: &PageRequest,
) -> Result<Page<DiscoveryEntry>> {
    let c = discovery_conditions(filter);
    let w = c.sql();
    let query = Keyset {
        from: "mqttsn_discovery d LEFT JOIN hosts hs ON hs.ip = d.src_ip",
        select: "d.*, hs.names AS hs_names, hs.category AS hs_category, \
                 hs.country AS hs_country",
        sort: "d.first_ts",
        // Unique: (flow, type, gateway id) packed in one integer (type < 3, id < 256).
        tiebreak: "(d.flow_id * 1024 + d.mtype * 257 + coalesce(d.gw_id, -1) + 1)",
        descending: false,
        filter: w.as_deref(),
    };
    keyset_page(conn, &query, &c.params(), request, |r| {
        let src: String = r.get("src_ip")?;
        let dst: String = r.get("dst_ip")?;
        Ok(DiscoveryEntry {
            flow_id: r.get("flow_id")?,
            mtype: r.get("mtype")?,
            src_ip: ip(&src, 0)?,
            src_port: r.get("src_port")?,
            src: endpoint_info(r, "hs")?,
            dst_ip: ip(&dst, 0)?,
            dst_port: r.get("dst_port")?,
            broadcast: r.get("broadcast")?,
            gw_id: r.get("gw_id")?,
            duration: r.get("duration")?,
            radius: r.get("radius")?,
            gw_add: r.get("gw_add")?,
            messages: unsigned(r.get("messages")?),
            first_ts: r.get("first_ts")?,
            last_ts: r.get("last_ts")?,
        })
    })
}

/// Number of discovery aggregates matching `filter`.
pub fn count_discovery(conn: &Connection, filter: &DiscoveryFilter) -> Result<u64> {
    let c = discovery_conditions(filter);
    count(
        conn,
        &format!("SELECT count(*) FROM mqttsn_discovery d{}", where_sql(&c)),
        &c,
    )
}

// ---- topics ------------------------------------------------------------------------------------

/// Kind filter of the topic list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TopicKind {
    /// Registered ids with a name.
    Registered,
    Short,
    Predefined,
    Unresolved,
}

/// Filters of the topic list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TopicFilter {
    pub q: Option<String>,
    pub kind: Option<TopicKind>,
    pub range: Option<TimeRange>,
}

/// One topic over its sessions: a name (registered or short), or a predefined or unresolved id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopicEntry {
    /// `normal`, `short`, `predefined`.
    pub topic_type: String,
    pub topic: Option<String>,
    /// The id of a predefined or unresolved topic (`None` for a name).
    pub topic_id: Option<u16>,
    pub messages_c2g: u64,
    pub messages_g2c: u64,
    pub qos_m1: u64,
    pub sessions: u64,
    pub clients: u64,
    pub payload_bytes: u64,
    pub last_ts: i64,
    /// The same name is in the MQTT topic tree.
    pub in_mqtt_tree: bool,
}

/// Order of the topic list: names (registered and short) by name, then predefined ids, then
/// unresolved ids; the stored key (`super::topic_key`) keeps that order.
const TOPIC_KEY: &str = "t.tkey";

fn topic_conditions(f: &TopicFilter) -> Conditions {
    let mut c = Conditions::new();
    c.push("t.tkey IS NOT NULL", []);
    if let Some(p) = like_pattern(f.q.as_deref()) {
        c.push(
            "t.topic LIKE ? ESCAPE '\\' OR CAST(t.topic_id AS TEXT) LIKE ? ESCAPE '\\'",
            [Value::Text(p.clone()), Value::Text(p)],
        );
    }
    match f.kind {
        Some(TopicKind::Registered) => {
            c.push("t.topic_type = 'normal' AND t.topic IS NOT NULL", []);
        }
        Some(TopicKind::Short) => c.push("t.topic_type = 'short'", []),
        Some(TopicKind::Predefined) => c.push("t.topic_type = 'predefined'", []),
        Some(TopicKind::Unresolved) => c.push("t.topic_type = 'normal' AND t.topic IS NULL", []),
        None => {}
    }
    if let Some(r) = f.range {
        // Checked in the index `(tkey, first_ts, last_ts)` walked in key order, not by the
        // index of the span: a page stops after its first groups.
        c.push(
            "+t.first_ts < ? AND +t.last_ts >= ?",
            [Value::Integer(r.to_ns()), Value::Integer(r.from_ns())],
        );
    }
    c
}

/// Conditions of the topic list on the table of the step (`t`, whole session).
fn stored_topic_conditions(f: &TopicFilter) -> Conditions {
    let mut c = Conditions::new();
    if let Some(p) = like_pattern(f.q.as_deref()) {
        c.push(
            "t.topic LIKE ? ESCAPE '\\' OR CAST(t.topic_id AS TEXT) LIKE ? ESCAPE '\\'",
            [Value::Text(p.clone()), Value::Text(p)],
        );
    }
    match f.kind {
        Some(TopicKind::Registered) => {
            c.push("t.topic_type = 'normal' AND t.topic IS NOT NULL", []);
        }
        Some(TopicKind::Short) => c.push("t.topic_type = 'short'", []),
        Some(TopicKind::Predefined) => c.push("t.topic_type = 'predefined'", []),
        Some(TopicKind::Unresolved) => c.push("t.topic_type = 'normal' AND t.topic IS NULL", []),
        None => {}
    }
    c
}

/// The topics of the whole session from the table of the step, by key.
fn stored_topics_page(
    conn: &Connection,
    filter: &TopicFilter,
    request: &PageRequest,
) -> Result<Page<TopicEntry>> {
    let mut c2 = stored_topic_conditions(filter);
    let cursor = read_group_cursor(request.cursor.as_deref())?;
    let limit = limit_of(request);
    if let Some((_, key)) = &cursor {
        c2.push("t.tkey > ?", [Value::Text(key.clone())]);
    }
    let sql = format!(
        "SELECT t.tkey, t.topic_type, t.topic, t.topic_id, t.messages_c2g, t.messages_g2c, t.qos_m1, \
         t.sessions, t.clients, t.payload_bytes, t.last_ts, t.topic IS NOT NULL AND EXISTS \
         (SELECT 1 FROM mqtt_topics m WHERE m.path = t.topic AND m.is_topic = 1) \
         FROM mqttsn_topics t{} ORDER BY t.tkey LIMIT ?",
        where_sql(&c2)
    );
    let fetch = i64::try_from(limit).unwrap_or(i64::MAX).saturating_add(1);
    let mut all: Vec<&dyn ToSql> = c2.params();
    all.push(&fetch);
    let rows: Vec<(String, TopicEntry)> = conn
        .prepare(&sql)?
        .query_map(all.as_slice(), |r| {
            Ok((
                r.get(0)?,
                TopicEntry {
                    topic_type: r.get(1)?,
                    topic: r.get(2)?,
                    topic_id: r.get(3)?,
                    messages_c2g: unsigned(r.get(4)?),
                    messages_g2c: unsigned(r.get(5)?),
                    qos_m1: unsigned(r.get(6)?),
                    sessions: unsigned(r.get(7)?),
                    clients: unsigned(r.get(8)?),
                    payload_bytes: unsigned(r.get(9)?),
                    last_ts: r.get(10)?,
                    in_mqtt_tree: r.get(11)?,
                },
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let more = rows.len() > limit;
    let mut items = Vec::new();
    let mut last_key = None;
    for (key, entry) in rows.into_iter().take(limit) {
        items.push(entry);
        last_key = Some(key);
    }
    let next_cursor = match (more, last_key) {
        (true, Some(key)) => Some(group_cursor(0, &key)?),
        _ => None,
    };
    Ok(Page { items, next_cursor })
}

/// One page of topics, by class then name or id.
#[allow(clippy::items_after_statements)] // The row type next to its query.
pub fn topics_page(
    conn: &Connection,
    filter: &TopicFilter,
    request: &PageRequest,
) -> Result<Page<TopicEntry>> {
    if filter.range.is_none() && super::FINALIZER.done(conn)? {
        return stored_topics_page(conn, filter, request);
    }
    let mut c = topic_conditions(filter);
    let cursor = read_group_cursor(request.cursor.as_deref())?;
    let limit = limit_of(request);
    if let Some((_, key)) = &cursor {
        c.push("t.tkey > ?", [Value::Text(key.clone())]);
    }
    let sql = format!(
        "SELECT {TOPIC_KEY} AS tkey, t.topic_type, t.topic, \
         CASE WHEN t.topic IS NULL THEN t.topic_id END, \
         coalesce(sum(CASE WHEN t.dir = 'c' THEN t.messages END), 0), \
         coalesce(sum(CASE WHEN t.dir = 'g' THEN t.messages END), 0), sum(t.qos_m1), \
         count(DISTINCT t.session_id), sum(t.payload_bytes), max(t.last_ts), \
         json_group_array(DISTINCT t.session_id) \
         FROM mqttsn_topic_sessions t{} GROUP BY t.tkey ORDER BY t.tkey LIMIT ?",
        where_sql(&c)
    );
    let fetch = i64::try_from(limit).unwrap_or(i64::MAX).saturating_add(1);
    let mut all: Vec<&dyn ToSql> = c.params();
    all.push(&fetch);
    type Raw = (
        String,
        String,
        Option<String>,
        Option<u16>,
        i64,
        i64,
        i64,
        i64,
        i64,
        i64,
        String,
    );
    let raws: Vec<Raw> = conn
        .prepare(&sql)?
        .query_map(all.as_slice(), |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
                r.get(8)?,
                r.get(9)?,
                r.get(10)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let more = raws.len() > limit;
    let mut items = Vec::new();
    let mut last_key = None;
    for (key, topic_type, topic, topic_id, c2g, g2c, qm1, sessions, bytes, last, ids) in
        raws.into_iter().take(limit)
    {
        let (clients, in_tree): (i64, bool) = conn.query_row(
            &format!(
                "SELECT (SELECT count(DISTINCT {CLIENT_KEY}) FROM mqttsn_sessions s \
                 WHERE s.id IN (SELECT value FROM json_each(?1))), \
                 ?2 IS NOT NULL AND EXISTS (SELECT 1 FROM mqtt_topics WHERE path = ?2 \
                 AND is_topic = 1)"
            ),
            params![ids, topic],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        items.push(TopicEntry {
            topic_type,
            topic,
            topic_id,
            messages_c2g: unsigned(c2g),
            messages_g2c: unsigned(g2c),
            qos_m1: unsigned(qm1),
            sessions: unsigned(sessions),
            clients: unsigned(clients),
            payload_bytes: unsigned(bytes),
            last_ts: last,
            in_mqtt_tree: in_tree,
        });
        last_key = Some(key);
    }
    let next_cursor = match (more, last_key) {
        (true, Some(key)) => Some(group_cursor(0, &key)?),
        _ => None,
    };
    Ok(Page { items, next_cursor })
}

/// Number of topics matching `filter`.
pub fn count_topics(conn: &Connection, filter: &TopicFilter) -> Result<u64> {
    if filter.range.is_none() && super::FINALIZER.done(conn)? {
        let c = stored_topic_conditions(filter);
        return count(
            conn,
            &format!("SELECT count(*) FROM mqttsn_topics t{}", where_sql(&c)),
            &c,
        );
    }
    let c = topic_conditions(filter);
    count(
        conn,
        &format!(
            "SELECT count(DISTINCT {TOPIC_KEY}) FROM mqttsn_topic_sessions t{}",
            where_sql(&c)
        ),
        &c,
    )
}

// ---- statistics and signals --------------------------------------------------------------------

/// Counters of the sub-tab (sessions and aggregates overlapping `range` when set).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StatsRow {
    pub sessions: u64,
    pub connected: u64,
    pub partial: u64,
    pub connectionless: u64,
    pub clients: u64,
    /// Clients behind a forwarder (address and wireless node).
    pub forwarded_clients: u64,
    pub gateways: u64,
    pub gateways_announced: u64,
    pub public_gateways: u64,
    /// Sessions asleep at their end (end of capture, or deadline of a sleep).
    pub asleep: u64,
    pub sleeps: u64,
    pub wakeups: u64,
    pub publish_c2g: u64,
    pub publish_g2c: u64,
    pub qos_m1: u64,
    pub payload_bytes: u64,
    pub registered: u64,
    pub topics: u64,
    pub unresolved: u64,
    pub rejections: u64,
    pub advertise: u64,
    pub searchgw: u64,
    pub gwinfo: u64,
    /// Sessions not followed, over the whole session (the count is not dated).
    pub unfollowed: u64,
}

/// Counters for the sub-tab.
pub fn stats(conn: &Connection, range: Option<TimeRange>) -> Result<StatsRow> {
    let c = range_conditions(range, "s.first_ts", "s.last_ts");
    let sql = format!(
        "SELECT count(*), coalesce(sum(s.kind = 'connected'), 0), \
         coalesce(sum(s.kind = 'partial'), 0), coalesce(sum(s.kind = 'connectionless'), 0), \
         count(DISTINCT {CLIENT_KEY}), \
         count(DISTINCT CASE WHEN s.node_id IS NOT NULL THEN s.client_ip || '/' || s.node_id END), \
         count(DISTINCT s.gateway_ip || ' ' || s.gateway_port), \
         coalesce(sum(s.last_state = 'asleep' AND s.end_kind IN ('capture', 'asleep')), 0), \
         coalesce(sum(s.sleeps), 0), coalesce(sum(s.wakeups), 0), \
         coalesce(sum(s.publish_c2g), 0), coalesce(sum(s.publish_g2c), 0), \
         coalesce(sum(s.qos_m1), 0), coalesce(sum(s.payload_bytes_c2g + s.payload_bytes_g2c), 0), \
         coalesce(sum(s.registered), 0), coalesce(sum(s.unresolved), 0), \
         coalesce(sum(s.rejections), 0) FROM mqttsn_sessions s{}",
        where_sql(&c)
    );
    let mut st = conn.query_row(&sql, c.params().as_slice(), |r| {
        let u = |i: usize| -> rusqlite::Result<u64> { Ok(unsigned(r.get(i)?)) };
        Ok(StatsRow {
            sessions: u(0)?,
            connected: u(1)?,
            partial: u(2)?,
            connectionless: u(3)?,
            clients: u(4)?,
            forwarded_clients: u(5)?,
            gateways: u(6)?,
            asleep: u(7)?,
            sleeps: u(8)?,
            wakeups: u(9)?,
            publish_c2g: u(10)?,
            publish_g2c: u(11)?,
            qos_m1: u(12)?,
            payload_bytes: u(13)?,
            registered: u(14)?,
            unresolved: u(15)?,
            rejections: u(16)?,
            ..StatsRow::default()
        })
    })?;
    let dc = range_conditions(range, "d.first_ts", "d.last_ts");
    let sql = format!(
        "SELECT coalesce(sum(CASE WHEN d.mtype = 0 THEN d.messages END), 0), \
         coalesce(sum(CASE WHEN d.mtype = 1 THEN d.messages END), 0), \
         coalesce(sum(CASE WHEN d.mtype = 2 THEN d.messages END), 0), \
         count(DISTINCT CASE WHEN d.mtype IN (0, 2) AND d.gw_add IS NULL \
               THEN d.src_ip || ' ' || d.src_port END) FROM mqttsn_discovery d{}",
        where_sql(&dc)
    );
    let (adv, search, info, announced) = conn.query_row(&sql, dc.params().as_slice(), |r| {
        Ok((
            unsigned(r.get(0)?),
            unsigned(r.get(1)?),
            unsigned(r.get(2)?),
            unsigned(r.get(3)?),
        ))
    })?;
    st.advertise = adv;
    st.searchgw = search;
    st.gwinfo = info;
    st.gateways_announced = announced;
    st.public_gateways = u64::try_from(public_gateways(conn, range)?.len()).unwrap_or(0);
    st.topics = count_topics(
        conn,
        &TopicFilter {
            range,
            ..TopicFilter::default()
        },
    )?;
    let unfollowed: Option<i64> = conn
        .query_row(
            "SELECT CAST(value AS INTEGER) FROM meta WHERE key = ?1",
            params![super::META_UNFOLLOWED],
            |r| r.get(0),
        )
        .optional()?;
    st.unfollowed = unsigned(unfollowed.unwrap_or(0));
    Ok(st)
}

/// Gateways of public address (side of a session, or sender of an ADVERTISE) with their
/// sessions, by sessions (descending) then address and port.
fn public_gateways(conn: &Connection, range: Option<TimeRange>) -> Result<Vec<(String, u16, u64)>> {
    let sc = range_conditions(range, "s.first_ts", "s.last_ts");
    let dc = range_conditions(range, "d.first_ts", "d.last_ts");
    let and_s = sc.sql().map_or_else(String::new, |w| format!(" AND {w}"));
    let and_d = dc.sql().map_or_else(String::new, |w| format!(" AND {w}"));
    let sql = format!(
        "SELECT ip, port, sum(n) AS total FROM (\
         SELECT s.gateway_ip AS ip, s.gateway_port AS port, 1 AS n FROM mqttsn_sessions s \
         WHERE s.gateway_ip IN {PUBLIC}{and_s} \
         UNION ALL SELECT d.src_ip, d.src_port, 0 FROM mqttsn_discovery d \
         WHERE d.mtype = 0 AND d.src_ip IN {PUBLIC}{and_d}) \
         GROUP BY ip, port ORDER BY total DESC, ip, port"
    );
    let mut params: Vec<&dyn ToSql> = sc.params();
    params.extend(dc.params());
    Ok(conn
        .prepare(&sql)?
        .query_map(params.as_slice(), |r| {
            Ok((r.get(0)?, r.get(1)?, unsigned(r.get(2)?)))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?)
}

/// Raw row of a signal grouped by session columns: client, gateway, port, filter, sessions.
type SignalRow = (Option<String>, String, u16, Option<String>, i64);

/// One row of a signal: a gateway, a client, a gateway id, or a subscribed filter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignalItem {
    pub client: Option<(IpAddr, EndpointInfo)>,
    pub gateway: Option<(IpAddr, u16, EndpointInfo)>,
    pub gw_id: Option<u8>,
    pub filter: Option<String>,
    pub sessions: u64,
}

/// Count of one signal and its rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignalGroup {
    pub signal: Signal,
    /// Gateways (`public-gateway`), addresses (`gateway-id-conflict`), else sessions.
    pub count: u64,
    pub items: Vec<SignalItem>,
}

/// Count of a signal (see [`SignalGroup::count`]).
pub fn signal_count(conn: &Connection, signal: Signal, range: Option<TimeRange>) -> Result<u64> {
    match signal {
        Signal::PublicGateway => {
            Ok(u64::try_from(public_gateways(conn, range)?.len()).unwrap_or(0))
        }
        Signal::GatewayIdConflict => {
            let dc = range_conditions(range, "d.first_ts", "d.last_ts");
            let and = dc.sql().map_or_else(String::new, |w| format!(" AND {w}"));
            count(
                conn,
                &format!(
                    "SELECT count(DISTINCT d.src_ip) FROM mqttsn_discovery d \
                     WHERE d.mtype IN (0, 2) AND d.gw_add IS NULL \
                     AND d.gw_id IN {CONFLICT_IDS}{and}"
                ),
                &dc,
            )
        }
        _ => count_sessions(
            conn,
            &SessionFilter {
                signal: Some(signal),
                range,
                ..SessionFilter::default()
            },
        ),
    }
}

fn gateway_item(
    conn: &Connection,
    ip_text: &str,
    port: u16,
) -> Result<(IpAddr, u16, EndpointInfo)> {
    Ok((
        parse_ip(ip_text, "gateway_ip")?,
        port,
        host_info(conn, ip_text)?,
    ))
}

/// Signals with at least one row (sessions and aggregates overlapping `range` when set).
#[allow(clippy::too_many_lines)] // One query per signal.
pub fn signals(conn: &Connection, range: Option<TimeRange>) -> Result<Vec<SignalGroup>> {
    let mut out = Vec::new();
    for signal in Signal::ALL {
        let n = signal_count(conn, signal, range)?;
        if n == 0 {
            continue;
        }
        let mut items = Vec::new();
        match signal {
            Signal::PublicGateway => {
                for (ip_text, port, sessions) in public_gateways(conn, range)?
                    .into_iter()
                    .take(MAX_SIGNAL_ITEMS)
                {
                    items.push(SignalItem {
                        client: None,
                        gateway: Some(gateway_item(conn, &ip_text, port)?),
                        gw_id: None,
                        filter: None,
                        sessions,
                    });
                }
            }
            Signal::GatewayIdConflict => {
                let dc = range_conditions(range, "d.first_ts", "d.last_ts");
                let and = dc.sql().map_or_else(String::new, |w| format!(" AND {w}"));
                let sql = format!(
                    "SELECT d.gw_id, d.src_ip, d.src_port FROM mqttsn_discovery d \
                     WHERE d.mtype IN (0, 2) AND d.gw_add IS NULL AND d.gw_id IN {CONFLICT_IDS}{and} \
                     GROUP BY d.gw_id, d.src_ip, d.src_port ORDER BY d.gw_id, d.src_ip, d.src_port \
                     LIMIT {MAX_SIGNAL_ITEMS}"
                );
                let rows: Vec<(u8, String, u16)> = conn
                    .prepare(&sql)?
                    .query_map(dc.params().as_slice(), |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                for (gw_id, ip_text, port) in rows {
                    let sessions = count_sessions(
                        conn,
                        &SessionFilter {
                            gateway: Some((parse_ip(&ip_text, "src_ip")?, port)),
                            range,
                            ..SessionFilter::default()
                        },
                    )?;
                    items.push(SignalItem {
                        client: None,
                        gateway: Some(gateway_item(conn, &ip_text, port)?),
                        gw_id: Some(gw_id),
                        filter: None,
                        sessions,
                    });
                }
            }
            Signal::ExposedGateway | Signal::Connectionless | Signal::Wildcard => {
                let filter = SessionFilter {
                    signal: Some(signal),
                    range,
                    ..SessionFilter::default()
                };
                let c = session_conditions(&filter);
                let (group, columns, from) = match signal {
                    Signal::Wildcard => (
                        "s.client_ip, s.gateway_ip, s.gateway_port, w2.filter",
                        "s.client_ip, s.gateway_ip, s.gateway_port, w2.filter",
                        "mqttsn_sessions s JOIN mqttsn_subscriptions w2 \
                         ON w2.session_id = s.id AND w2.wildcard = 1",
                    ),
                    Signal::Connectionless => (
                        "s.gateway_ip, s.gateway_port",
                        "NULL, s.gateway_ip, s.gateway_port, NULL",
                        "mqttsn_sessions s",
                    ),
                    _ => (
                        "s.client_ip, s.gateway_ip, s.gateway_port",
                        "s.client_ip, s.gateway_ip, s.gateway_port, NULL",
                        "mqttsn_sessions s",
                    ),
                };
                let sql = format!(
                    "SELECT {columns}, count(DISTINCT s.id) AS n FROM {from}{} GROUP BY {group} \
                     ORDER BY n DESC, {group} LIMIT {MAX_SIGNAL_ITEMS}",
                    where_sql(&c)
                );
                let rows: Vec<SignalRow> = conn
                    .prepare(&sql)?
                    .query_map(c.params().as_slice(), |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                for (client, gw, port, filter, sessions) in rows {
                    let client = match client {
                        Some(t) => Some((parse_ip(&t, "client_ip")?, host_info(conn, &t)?)),
                        None => None,
                    };
                    items.push(SignalItem {
                        client,
                        gateway: Some(gateway_item(conn, &gw, port)?),
                        gw_id: None,
                        filter,
                        sessions: unsigned(sessions),
                    });
                }
            }
        }
        out.push(SignalGroup {
            signal,
            count: n,
            items,
        });
    }
    Ok(out)
}

/// Addresses announcing a gateway id that another address announces too (whole session).
pub fn conflict_addresses(conn: &Connection) -> Result<Vec<IpAddr>> {
    let texts: Vec<String> = conn
        .prepare(&format!(
            "SELECT DISTINCT src_ip FROM mqttsn_discovery WHERE src_ip IN {CONFLICT_ADDRS} \
             ORDER BY src_ip"
        ))?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    texts.iter().map(|t| parse_ip(t, "src_ip")).collect()
}

/// Tables of the whole session filled by the step `mqttsn`: topics and gateways. Idempotent.
pub(crate) fn materialize(conn: &Connection) -> Result<()> {
    conn.execute("DELETE FROM mqttsn_gateways", [])?;
    conn.execute("DELETE FROM mqttsn_topics", [])?;
    let mut insert = conn.prepare(
        "INSERT INTO mqttsn_gateways (ip, port, sessions, clients, forwarders, messages, exposed, \
         advertise, gwinfo, searchgw, first_ts, last_ts) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
    )?;
    let sat = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
    for ((ip, port), a) in compute_gateways(conn, None)? {
        insert.execute(params![
            ip,
            port,
            sat(a.sessions),
            sat(a.clients),
            sat(a.forwarders),
            sat(a.messages),
            a.exposed,
            sat(a.advertise),
            sat(a.gwinfo),
            sat(a.searchgw),
            a.first_ts.unwrap_or(0),
            a.last_ts.unwrap_or(0),
        ])?;
    }
    conn.execute(
        &format!(
            "INSERT INTO mqttsn_topics (tkey, topic_type, topic, topic_id, messages_c2g, \
             messages_g2c, qos_m1, sessions, clients, payload_bytes, first_ts, last_ts) \
             SELECT {TOPIC_KEY} AS tkey, t.topic_type, t.topic, \
             CASE WHEN t.topic IS NULL THEN t.topic_id END, \
             coalesce(sum(CASE WHEN t.dir = 'c' THEN t.messages END), 0), \
             coalesce(sum(CASE WHEN t.dir = 'g' THEN t.messages END), 0), sum(t.qos_m1), \
             count(DISTINCT t.session_id), count(DISTINCT {CLIENT_KEY}), sum(t.payload_bytes), \
             min(t.first_ts), max(t.last_ts) FROM mqttsn_topic_sessions t \
             JOIN mqttsn_sessions s ON s.id = t.session_id WHERE t.tkey IS NOT NULL \
             GROUP BY t.tkey"
        ),
        [],
    )?;
    Ok(())
}

/// Sources followed back to recompose an inherited topic table.
const MAX_INHERIT_HOPS: usize = 64;
/// Entries of a recomposed topic table.
const MAX_REGISTRY: usize = 1024;

/// The topic table of a session: its own registrations, then the entries it took from its
/// source session (CONNECT without clean session, ADR-038), recomposed from the chain of sources
/// (newest first: an id registered again later wins), shown as `inherited` at the CONNECT.
fn with_inherited(
    conn: &Connection,
    entry: &SessionEntry,
    own: Vec<RegistryEntry>,
) -> Result<Vec<RegistryEntry>> {
    let out = own;
    if entry.inherited_topics == 0 {
        return Ok(out);
    }
    let mut seen: std::collections::HashSet<u16> = out.iter().map(|r| r.topic_id).collect();
    let mut from = entry.inherited_from;
    let mut inherited = Vec::new();
    let mut rows = conn.prepare_cached(
        "SELECT topic_id, topic FROM mqttsn_registry WHERE session_id = ?1 \
         AND NOT (source = 'client' AND coalesce(return_code, 0) != 0) ORDER BY ts DESC, topic_id",
    )?;
    let mut parent = conn.prepare_cached(
        "SELECT inherited_from, inherited_topics FROM mqttsn_sessions WHERE id = ?1",
    )?;
    for _ in 0..MAX_INHERIT_HOPS {
        let Some(source) = from else { break };
        let entries: Vec<(u16, String)> = rows
            .query_map(params![source], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for (topic_id, topic) in entries {
            if out.len() + inherited.len() >= MAX_REGISTRY {
                break;
            }
            if seen.insert(topic_id) {
                inherited.push(RegistryEntry {
                    topic_id,
                    topic,
                    source: "inherited".to_owned(),
                    ts: entry.first_ts,
                    return_code: None,
                });
            }
        }
        from = parent
            .query_row(params![source], |r| {
                Ok((r.get::<_, Option<i64>>(0)?, r.get::<_, u32>(1)?))
            })
            .optional()?
            .and_then(|(next, n)| (n > 0).then_some(next).flatten());
    }
    inherited.sort_by_key(|r| r.topic_id);
    inherited.extend(out);
    Ok(inherited)
}
