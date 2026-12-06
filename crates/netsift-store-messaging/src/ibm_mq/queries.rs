//! Read queries of the IBM MQ view. Time range (ADR-030): connections, queue managers and
//! signals are folded rows (overlap, counters of whole connections), the object aggregates of
//! `/queues` too (rows that overlap); stored operations, messages and TLS sessions are point
//! records (`ts`).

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

/// Refused connections (`MQRC_NOT_AUTHORIZED`, `MQRC_SECURITY_ERROR`) of one address to one queue
/// manager from which the pair is signalled.
pub const AUTH_FAILURES: u64 = 5;
/// Rows per signal of [`signals`].
pub const MAX_SIGNAL_ITEMS: usize = 50;
/// Channels listed per queue manager.
pub const MAX_QMGR_CHANNELS: usize = 8;
/// Applications listed per queue.
pub const MAX_QUEUE_APPLICATIONS: usize = 4;
/// Reason codes of the statistics.
pub const MAX_REASONS: usize = 10;
/// Objects of a connection detail.
pub const MAX_DETAIL_OBJECTS: usize = 200;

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

// ---- signals and filters -----------------------------------------------------------------------

/// A signal of `docs/specs/ibm-mq.md` (« Signalements »).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Signal {
    /// User ID data with a password.
    CleartextPassword,
    /// Accepted on a `SYSTEM.*` channel other than `SYSTEM.ADMIN.SVRCONN`.
    SystemChannel,
    /// On `SYSTEM.ADMIN.SVRCONN`.
    AdminChannel,
    /// User `mqm` or `MUSR_MQADMIN`.
    PrivilegedUser,
    /// Queue manager of public address, in clear text.
    PublicQmgr,
    /// At least [`AUTH_FAILURES`] refused authentications of one address to one queue manager.
    AuthFailures,
}

impl Signal {
    pub const ALL: [Self; 6] = [
        Self::CleartextPassword,
        Self::SystemChannel,
        Self::AdminChannel,
        Self::PrivilegedUser,
        Self::PublicQmgr,
        Self::AuthFailures,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CleartextPassword => "cleartext-password",
            Self::SystemChannel => "system-channel",
            Self::AdminChannel => "admin-channel",
            Self::PrivilegedUser => "privileged-user",
            Self::PublicQmgr => "public-qmgr",
            Self::AuthFailures => "auth-failures",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|x| x.as_str() == s)
    }

    /// Condition on a connection `c` (the failures are counted over the whole session).
    fn sql(self) -> &'static str {
        match self {
            Self::CleartextPassword => "c.has_password = 1",
            Self::SystemChannel => {
                "c.login = 'accepted' AND substr(c.channel, 1, 7) = 'SYSTEM.' \
                 AND c.channel != 'SYSTEM.ADMIN.SVRCONN'"
            }
            Self::AdminChannel => "c.channel = 'SYSTEM.ADMIN.SVRCONN'",
            Self::PrivilegedUser => {
                "(lower(c.user_id) IN ('mqm', 'musr_mqadmin') \
                 OR lower(c.long_user_id) IN ('mqm', 'musr_mqadmin'))"
            }
            Self::PublicQmgr => "c.server_ip IN (SELECT ip FROM hosts WHERE category = 'public')",
            Self::AuthFailures => {
                "c.login = 'rejected' AND c.conn_rc IN (2035, 2063) \
                 AND (SELECT count(*) FROM mq_connections r WHERE r.login = 'rejected' \
                 AND r.client_ip = c.client_ip AND r.server_ip = c.server_ip \
                 AND r.server_port = c.server_port AND r.conn_rc IN (2035, 2063)) >= 5"
            }
        }
    }
}

/// Result filter of the connection list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginFilter {
    Accepted,
    Rejected,
    /// An MQCONN without reply.
    None,
}

/// Filters of the connection list (all optional, combined with AND).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConnectionFilter {
    /// Text in the addresses, channel, queue managers, users or application.
    pub q: Option<String>,
    /// `client`, `message`, `unknown`.
    pub kind: Option<&'static str>,
    pub login: Option<LoginFilter>,
    /// Queue manager name (answered, else requested).
    pub qmgr: Option<String>,
    /// Queue manager endpoint.
    pub server: Option<(IpAddr, u16)>,
    pub channel: Option<String>,
    /// Short or long user ID.
    pub user: Option<String>,
    pub signal: Option<Signal>,
    pub flow: Option<i64>,
    pub range: Option<TimeRange>,
}

/// SQL of the queue manager name of a connection `c`.
const QMGR: &str = "coalesce(c.qmgr, c.qmgr_requested, '')";

fn connection_conditions(f: &ConnectionFilter) -> Conditions {
    let mut c = Conditions::new();
    if let Some(p) = like_pattern(f.q.as_deref()) {
        c.push(
            "c.client_ip LIKE ? ESCAPE '\\' OR c.server_ip LIKE ? ESCAPE '\\' \
             OR c.channel LIKE ? ESCAPE '\\' OR c.qmgr LIKE ? ESCAPE '\\' \
             OR c.qmgr_requested LIKE ? ESCAPE '\\' OR c.user_id LIKE ? ESCAPE '\\' \
             OR c.long_user_id LIKE ? ESCAPE '\\' OR c.appl_name LIKE ? ESCAPE '\\'",
            std::iter::repeat_n(Value::Text(p), 8),
        );
    }
    if let Some(k) = f.kind {
        c.push("c.kind = ?", [Value::Text(k.to_owned())]);
    }
    match f.login {
        Some(LoginFilter::Accepted) => c.push("c.login = 'accepted'", []),
        Some(LoginFilter::Rejected) => c.push("c.login = 'rejected'", []),
        Some(LoginFilter::None) => c.push("c.login IS NULL AND c.appl_type IS NOT NULL", []),
        None => {}
    }
    if let Some(q) = &f.qmgr {
        c.push(
            "coalesce(c.qmgr, c.qmgr_requested, '') = ?",
            [Value::Text(q.clone())],
        );
    }
    if let Some((ip, port)) = f.server {
        c.push(
            "c.server_ip = ? AND c.server_port = ?",
            [Value::Text(ip.to_string()), Value::Integer(i64::from(port))],
        );
    }
    if let Some(ch) = &f.channel {
        c.push("c.channel = ?", [Value::Text(ch.clone())]);
    }
    if let Some(u) = &f.user {
        c.push(
            "c.user_id = ? OR c.long_user_id = ?",
            [Value::Text(u.clone()), Value::Text(u.clone())],
        );
    }
    if let Some(s) = f.signal {
        c.push(s.sql(), []);
    }
    if let Some(flow) = f.flow {
        c.push("c.flow_id = ?", [Value::Integer(flow)]);
    }
    if let Some(r) = f.range {
        r.push_overlap(&mut c, "c.first_ts", "c.last_ts");
    }
    c
}

/// Overlap conditions alone (aggregates).
fn range_conditions(range: Option<TimeRange>) -> Conditions {
    let mut c = Conditions::new();
    if let Some(r) = range {
        r.push_overlap(&mut c, "c.first_ts", "c.last_ts");
    }
    c
}

// ---- connections -------------------------------------------------------------------------------

/// A stored connection (without its password) with what the session knows about both ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionEntry {
    pub flow_id: i64,
    pub first_ts: i64,
    pub last_ts: i64,
    pub client_ip: IpAddr,
    pub client_port: u16,
    pub server_ip: IpAddr,
    pub server_port: u16,
    pub kind: String,
    pub detected_by: String,
    pub partial: bool,
    pub channel: Option<String>,
    pub qmgr_requested: Option<String>,
    pub qmgr: Option<String>,
    pub fap_level: Option<u8>,
    pub client_product: Option<String>,
    pub client_version: Option<String>,
    pub server_product: Option<String>,
    pub server_version: Option<String>,
    pub max_trans_size: Option<u32>,
    pub max_msg_size: Option<u32>,
    pub heartbeat: Option<u32>,
    pub sharecnv: Option<u32>,
    pub negotiation_error: Option<String>,
    pub byte_order: Option<String>,
    pub encoding: Option<u32>,
    pub ccsid: Option<u16>,
    pub user_id: Option<String>,
    pub long_user_id: Option<String>,
    pub has_password: bool,
    pub password_len: Option<u32>,
    pub appl_name: Option<String>,
    pub appl_type: Option<i32>,
    pub appl_type_name: Option<String>,
    pub platform: Option<String>,
    pub csp_auth_type: Option<i32>,
    pub conn_ts: Option<i64>,
    pub conn_cc: Option<u32>,
    pub conn_rc: Option<u32>,
    pub conn_rc_name: Option<String>,
    pub login: Option<String>,
    pub conversations: u32,
    pub calls: u64,
    pub puts: u64,
    pub gets: u64,
    pub put_bytes: u64,
    pub get_bytes: u64,
    pub failed_calls: u64,
    pub other_segments: Vec<(u8, u64)>,
    pub bytes_c2s: u64,
    pub bytes_s2c: u64,
    pub stored_operations: u32,
    pub operations_truncated: bool,
    pub malformed: u32,
    pub gaps: u32,
    pub end_kind: String,
    pub client: EndpointInfo,
    pub server: EndpointInfo,
    /// Signals of this connection.
    pub signals: Vec<Signal>,
}

const CONNECTION_FROM: &str = "mq_connections c \
    LEFT JOIN hosts hc ON hc.ip = c.client_ip LEFT JOIN hosts hs ON hs.ip = c.server_ip";

/// Columns of a connection, with one column per signal (`sig<i>`, order of [`Signal::ALL`]).
fn connection_select() -> &'static str {
    static SELECT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    SELECT.get_or_init(|| {
        let mut s = String::from(
            "c.*, hc.names AS hc_names, hc.category AS hc_category, hc.country AS hc_country, \
         hs.names AS hs_names, hs.category AS hs_category, hs.country AS hs_country",
        );
        for (i, sig) in Signal::ALL.iter().enumerate() {
            s.push_str(&format!(", ({}) AS sig{i}", sig.sql()));
        }
        s
    })
}

fn connection_entry(r: &Row<'_>) -> rusqlite::Result<ConnectionEntry> {
    let client: String = r.get("client_ip")?;
    let server: String = r.get("server_ip")?;
    let other: String = r.get("other_segments")?;
    let u = |name: &str| -> rusqlite::Result<u64> { Ok(unsigned(r.get(name)?)) };
    let mut signals = Vec::new();
    for (i, sig) in Signal::ALL.iter().enumerate() {
        if r.get::<_, Option<bool>>(format!("sig{i}").as_str())?
            .unwrap_or(false)
        {
            signals.push(*sig);
        }
    }
    Ok(ConnectionEntry {
        flow_id: r.get("flow_id")?,
        first_ts: r.get("first_ts")?,
        last_ts: r.get("last_ts")?,
        client_ip: ip(&client, 0)?,
        client_port: r.get("client_port")?,
        server_ip: ip(&server, 0)?,
        server_port: r.get("server_port")?,
        kind: r.get("kind")?,
        detected_by: r.get("detected_by")?,
        partial: r.get("partial")?,
        channel: r.get("channel")?,
        qmgr_requested: r.get("qmgr_requested")?,
        qmgr: r.get("qmgr")?,
        fap_level: r.get("fap_level")?,
        client_product: r.get("client_product")?,
        client_version: r.get("client_version")?,
        server_product: r.get("server_product")?,
        server_version: r.get("server_version")?,
        max_trans_size: r.get("max_trans_size")?,
        max_msg_size: r.get("max_msg_size")?,
        heartbeat: r.get("heartbeat")?,
        sharecnv: r.get("sharecnv")?,
        negotiation_error: r.get("negotiation_error")?,
        byte_order: r.get("byte_order")?,
        encoding: r.get("encoding")?,
        ccsid: r.get("ccsid")?,
        user_id: r.get("user_id")?,
        long_user_id: r.get("long_user_id")?,
        has_password: r.get("has_password")?,
        password_len: r.get("password_len")?,
        appl_name: r.get("appl_name")?,
        appl_type: r.get("appl_type")?,
        appl_type_name: r.get("appl_type_name")?,
        platform: r.get("platform")?,
        csp_auth_type: r.get("csp_auth_type")?,
        conn_ts: r.get("conn_ts")?,
        conn_cc: r.get("conn_cc")?,
        conn_rc: r.get("conn_rc")?,
        conn_rc_name: r.get("conn_rc_name")?,
        login: r.get("login")?,
        conversations: r.get("conversations")?,
        calls: u("calls")?,
        puts: u("puts")?,
        gets: u("gets")?,
        put_bytes: u("put_bytes")?,
        get_bytes: u("get_bytes")?,
        failed_calls: u("failed_calls")?,
        other_segments: serde_json::from_str(&other).map_err(|e| conversion(0, e))?,
        bytes_c2s: u("bytes_c2s")?,
        bytes_s2c: u("bytes_s2c")?,
        stored_operations: r.get("stored_operations")?,
        operations_truncated: r.get("operations_truncated")?,
        malformed: r.get("malformed")?,
        gaps: r.get("gaps")?,
        end_kind: r.get("end_kind")?,
        client: endpoint_info(r, "hc")?,
        server: endpoint_info(r, "hs")?,
        signals,
    })
}

/// One page of connections, by start time then flow id.
pub fn connections_page(
    conn: &Connection,
    filter: &ConnectionFilter,
    request: &PageRequest,
) -> Result<Page<ConnectionEntry>> {
    let c = connection_conditions(filter);
    let w = c.sql();
    let query = Keyset {
        from: CONNECTION_FROM,
        select: connection_select(),
        sort: "c.first_ts",
        tiebreak: "c.flow_id",
        descending: false,
        filter: w.as_deref(),
    };
    keyset_page(conn, &query, &c.params(), request, connection_entry)
}

/// Number of connections matching `filter`.
pub fn count_connections(conn: &Connection, filter: &ConnectionFilter) -> Result<u64> {
    let c = connection_conditions(filter);
    count(
        conn,
        &format!("SELECT count(*) FROM mq_connections c{}", where_sql(&c)),
        &c,
    )
}

/// Activity of one object of a connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionObject {
    /// `None`: the other objects (beyond the bound).
    pub name: Option<String>,
    pub qmgr: String,
    pub object_type: Option<i32>,
    pub opens: u64,
    pub puts: u64,
    pub gets: u64,
    pub put_bytes: u64,
    pub get_bytes: u64,
    pub failures: u64,
}

/// A connection with its password (sensitive: detail route only) and objects. `Debug` hides the
/// password.
#[derive(Clone, PartialEq, Eq)]
pub struct ConnectionDetail {
    pub entry: ConnectionEntry,
    pub password: Option<String>,
    pub objects: Vec<ConnectionObject>,
    /// Alternate users of the objects opened by the connection.
    pub alt_users: Vec<String>,
}

impl std::fmt::Debug for ConnectionDetail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionDetail")
            .field("entry", &self.entry)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("objects", &self.objects.len())
            .finish_non_exhaustive()
    }
}

/// The connection of flow `flow_id`, `None` when unknown.
pub fn connection_detail(conn: &Connection, flow_id: i64) -> Result<Option<ConnectionDetail>> {
    let sql = format!(
        "SELECT {}, x.password AS secret FROM {CONNECTION_FROM} \
         LEFT JOIN mq_connect_secrets x ON x.flow_id = c.flow_id WHERE c.flow_id = ?1",
        connection_select()
    );
    let row = conn
        .query_row(&sql, params![flow_id], |r| {
            Ok((connection_entry(r)?, r.get::<_, Option<String>>("secret")?))
        })
        .optional()?;
    let Some((entry, password)) = row else {
        return Ok(None);
    };
    let objects = conn
        .prepare(
            "SELECT object_name, object_qmgr, object_type, opens, puts, gets, put_bytes, \
             get_bytes, failures FROM mq_objects WHERE flow_id = ?1 \
             ORDER BY object_name = '', object_qmgr, object_name LIMIT ?2",
        )?
        .query_map(params![flow_id, MAX_DETAIL_OBJECTS], |r| {
            let name: String = r.get(0)?;
            Ok(ConnectionObject {
                name: (!name.is_empty()).then_some(name),
                qmgr: r.get(1)?,
                object_type: r.get(2)?,
                opens: unsigned(r.get(3)?),
                puts: unsigned(r.get(4)?),
                gets: unsigned(r.get(5)?),
                put_bytes: unsigned(r.get(6)?),
                get_bytes: unsigned(r.get(7)?),
                failures: unsigned(r.get(8)?),
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let alt_users = conn
        .prepare(
            "SELECT DISTINCT alt_user FROM mq_operations WHERE flow_id = ?1 \
             AND alt_user IS NOT NULL ORDER BY alt_user LIMIT 20",
        )?
        .query_map(params![flow_id], |r| r.get(0))?
        .collect::<rusqlite::Result<Vec<String>>>()?;
    Ok(Some(ConnectionDetail {
        entry,
        password,
        objects,
        alt_users,
    }))
}

// ---- operations and messages -------------------------------------------------------------------

/// A stored operation, with its connection's ends (messages list).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationEntry {
    pub id: i64,
    pub flow_id: i64,
    pub seq: u32,
    pub conversation: u32,
    pub request_id: Option<u32>,
    pub ts: i64,
    pub reply_ts: Option<i64>,
    pub call: u8,
    pub call_name: Option<String>,
    pub hobj: Option<u32>,
    pub object_name: Option<String>,
    pub object_qmgr: Option<String>,
    pub object_type: Option<i32>,
    pub object_type_name: Option<String>,
    pub object_source: Option<String>,
    pub alt_user: Option<String>,
    pub cc: Option<u32>,
    pub rc: Option<u32>,
    pub rc_name: Option<String>,
    pub msg_dir: Option<String>,
    pub msg_len: Option<u64>,
    pub msg_len_known: bool,
    pub msg_seen: Option<u64>,
    pub msg_format: Option<String>,
    pub msg_type: Option<i32>,
    pub persistence: Option<i32>,
    pub priority: Option<i32>,
    pub expiry: Option<i32>,
    pub msg_ccsid: Option<i32>,
    pub msg_encoding: Option<i32>,
    pub msg_id: Option<String>,
    pub correl_id: Option<String>,
    pub reply_to_q: Option<String>,
    pub reply_to_qmgr: Option<String>,
    pub md_user: Option<String>,
    pub put_appl_name: Option<String>,
    pub put_appl_type: Option<i32>,
    pub put_appl_type_name: Option<String>,
    pub put_datetime: Option<String>,
    pub remote_q: Option<String>,
    pub remote_qmgr: Option<String>,
    pub excerpt: Option<Vec<u8>>,
    pub excerpt_text: Option<String>,
    pub options: Option<i32>,
    /// From the connection (messages list only; `None` in a transcript).
    pub peer: Option<OperationPeer>,
}

/// Connection of a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationPeer {
    pub client_ip: IpAddr,
    pub client: EndpointInfo,
    pub server_ip: IpAddr,
    pub server_port: u16,
    pub server: EndpointInfo,
    pub channel: Option<String>,
    pub appl_name: Option<String>,
}

const OPERATION_SELECT: &str = "m.id, m.flow_id, m.seq, m.conversation, m.request_id, m.ts, \
    m.reply_ts, m.call, m.call_name, m.hobj, m.object_name, m.object_qmgr, m.object_type, \
    m.object_type_name, m.object_source, m.alt_user, m.cc, m.rc, m.rc_name, m.msg_dir, m.msg_len, \
    m.msg_len_known, m.msg_seen, m.msg_format, m.msg_type, m.persistence, m.priority, m.expiry, \
    m.msg_ccsid, m.msg_encoding, m.msg_id, m.correl_id, m.reply_to_q, m.reply_to_qmgr, m.md_user, \
    m.put_appl_name, m.put_appl_type, m.put_appl_type_name, m.put_datetime, m.remote_q, \
    m.remote_qmgr, m.excerpt, m.excerpt_text, m.options";
const MESSAGE_SELECT: &str = "m.id, m.flow_id, m.seq, m.conversation, m.request_id, m.ts, \
    m.reply_ts, m.call, m.call_name, m.hobj, m.object_name, m.object_qmgr, m.object_type, \
    m.object_type_name, m.object_source, m.alt_user, m.cc, m.rc, m.rc_name, m.msg_dir, m.msg_len, \
    m.msg_len_known, m.msg_seen, m.msg_format, m.msg_type, m.persistence, m.priority, m.expiry, \
    m.msg_ccsid, m.msg_encoding, m.msg_id, m.correl_id, m.reply_to_q, m.reply_to_qmgr, m.md_user, \
    m.put_appl_name, m.put_appl_type, m.put_appl_type_name, m.put_datetime, m.remote_q, \
    m.remote_qmgr, m.excerpt, m.excerpt_text, m.options, c.client_ip AS peer_client_ip, \
    c.server_ip AS peer_server_ip, c.server_port AS peer_server_port, \
    c.channel AS peer_channel, c.appl_name AS peer_appl_name, hc.names AS hc_names, \
    hc.category AS hc_category, hc.country AS hc_country, hs.names AS hs_names, \
    hs.category AS hs_category, hs.country AS hs_country";
const MESSAGE_FROM: &str = "mq_operations m JOIN mq_connections c ON c.flow_id = m.flow_id \
    LEFT JOIN hosts hc ON hc.ip = c.client_ip LEFT JOIN hosts hs ON hs.ip = c.server_ip";

fn operation_entry(r: &Row<'_>, with_peer: bool) -> rusqlite::Result<OperationEntry> {
    let peer = if with_peer {
        let client: String = r.get("peer_client_ip")?;
        let server: String = r.get("peer_server_ip")?;
        Some(OperationPeer {
            client_ip: ip(&client, 0)?,
            client: endpoint_info(r, "hc")?,
            server_ip: ip(&server, 0)?,
            server_port: r.get("peer_server_port")?,
            server: endpoint_info(r, "hs")?,
            channel: r.get("peer_channel")?,
            appl_name: r.get("peer_appl_name")?,
        })
    } else {
        None
    };
    let opt_u = |name: &str| -> rusqlite::Result<Option<u64>> {
        Ok(r.get::<_, Option<i64>>(name)?.map(unsigned))
    };
    Ok(OperationEntry {
        id: r.get("id")?,
        flow_id: r.get("flow_id")?,
        seq: r.get("seq")?,
        conversation: r.get("conversation")?,
        request_id: r.get("request_id")?,
        ts: r.get("ts")?,
        reply_ts: r.get("reply_ts")?,
        call: r.get("call")?,
        call_name: r.get("call_name")?,
        hobj: r.get("hobj")?,
        object_name: r.get("object_name")?,
        object_qmgr: r.get("object_qmgr")?,
        object_type: r.get("object_type")?,
        object_type_name: r.get("object_type_name")?,
        object_source: r.get("object_source")?,
        alt_user: r.get("alt_user")?,
        cc: r.get("cc")?,
        rc: r.get("rc")?,
        rc_name: r.get("rc_name")?,
        msg_dir: r.get("msg_dir")?,
        msg_len: opt_u("msg_len")?,
        msg_len_known: r.get("msg_len_known")?,
        msg_seen: opt_u("msg_seen")?,
        msg_format: r.get("msg_format")?,
        msg_type: r.get("msg_type")?,
        persistence: r.get("persistence")?,
        priority: r.get("priority")?,
        expiry: r.get("expiry")?,
        msg_ccsid: r.get("msg_ccsid")?,
        msg_encoding: r.get("msg_encoding")?,
        msg_id: r.get("msg_id")?,
        correl_id: r.get("correl_id")?,
        reply_to_q: r.get("reply_to_q")?,
        reply_to_qmgr: r.get("reply_to_qmgr")?,
        md_user: r.get("md_user")?,
        put_appl_name: r.get("put_appl_name")?,
        put_appl_type: r.get("put_appl_type")?,
        put_appl_type_name: r.get("put_appl_type_name")?,
        put_datetime: r.get("put_datetime")?,
        remote_q: r.get("remote_q")?,
        remote_qmgr: r.get("remote_qmgr")?,
        excerpt: r.get("excerpt")?,
        excerpt_text: r.get("excerpt_text")?,
        options: r.get("options")?,
        peer,
    })
}

/// Filters of a transcript.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OperationFilter {
    /// Segment type of the request.
    pub call: Option<u8>,
    pub range: Option<TimeRange>,
}

fn operation_conditions(flow_id: i64, filter: &OperationFilter) -> Conditions {
    let mut c = Conditions::new();
    c.push("m.flow_id = ?", [Value::Integer(flow_id)]);
    if let Some(call) = filter.call {
        c.push("m.call = ?", [Value::Integer(i64::from(call))]);
    }
    if let Some(r) = filter.range {
        r.push_point_scan(&mut c, "m.ts");
    }
    c
}

/// One page of the stored operations of a connection, by `seq`.
pub fn operations_page(
    conn: &Connection,
    flow_id: i64,
    filter: &OperationFilter,
    request: &PageRequest,
) -> Result<Page<OperationEntry>> {
    let c = operation_conditions(flow_id, filter);
    let w = c.sql();
    let query = Keyset {
        from: "mq_operations m",
        select: OPERATION_SELECT,
        sort: "m.seq",
        tiebreak: "m.id",
        descending: false,
        filter: w.as_deref(),
    };
    keyset_page(conn, &query, &c.params(), request, |r| {
        operation_entry(r, false)
    })
}

/// Number of stored operations of a connection matching `filter`.
pub fn count_operations(conn: &Connection, flow_id: i64, filter: &OperationFilter) -> Result<u64> {
    let c = operation_conditions(flow_id, filter);
    count(
        conn,
        &format!("SELECT count(*) FROM mq_operations m{}", where_sql(&c)),
        &c,
    )
}

/// Filters of the message list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MessageFilter {
    /// Text in the queue, the user of the descriptor or the application (never the data).
    pub q: Option<String>,
    pub queue: Option<String>,
    pub qmgr: Option<String>,
    /// `put`, `get`, `transmit`.
    pub dir: Option<&'static str>,
    pub user: Option<String>,
    pub flow: Option<i64>,
    pub range: Option<TimeRange>,
}

fn message_conditions(f: &MessageFilter) -> Conditions {
    let mut c = Conditions::new();
    c.push("m.msg_dir IS NOT NULL", []);
    if let Some(p) = like_pattern(f.q.as_deref()) {
        c.push(
            "m.object_name LIKE ? ESCAPE '\\' OR m.md_user LIKE ? ESCAPE '\\' \
             OR m.put_appl_name LIKE ? ESCAPE '\\'",
            std::iter::repeat_n(Value::Text(p), 3),
        );
    }
    if let Some(q) = &f.queue {
        c.push("m.object_name = ?", [Value::Text(q.clone())]);
    }
    if let Some(q) = &f.qmgr {
        c.push("m.object_qmgr = ?", [Value::Text(q.clone())]);
    }
    if let Some(d) = f.dir {
        c.push("m.msg_dir = ?", [Value::Text(d.to_owned())]);
    }
    if let Some(u) = &f.user {
        c.push("m.md_user = ?", [Value::Text(u.clone())]);
    }
    if let Some(flow) = f.flow {
        c.push("m.flow_id = ?", [Value::Integer(flow)]);
    }
    if let Some(r) = f.range {
        r.push_point(&mut c, "m.ts");
    }
    c
}

/// One page of stored messages, by time then id.
pub fn messages_page(
    conn: &Connection,
    filter: &MessageFilter,
    request: &PageRequest,
) -> Result<Page<OperationEntry>> {
    let c = message_conditions(filter);
    let w = c.sql();
    let query = Keyset {
        from: MESSAGE_FROM,
        select: MESSAGE_SELECT,
        sort: "m.ts",
        tiebreak: "m.id",
        descending: false,
        filter: w.as_deref(),
    };
    keyset_page(conn, &query, &c.params(), request, |r| {
        operation_entry(r, true)
    })
}

/// Number of stored messages matching `filter`.
pub fn count_messages(conn: &Connection, filter: &MessageFilter) -> Result<u64> {
    let c = message_conditions(filter);
    count(
        conn,
        &format!("SELECT count(*) FROM mq_operations m{}", where_sql(&c)),
        &c,
    )
}

// ---- grouped pages (queue managers, queues) ----------------------------------------------------

fn group_cursor(a: Value, b: &str) -> Result<String> {
    encode_cursor(&a, &Value::Text(b.to_owned()))
}

/// Filters of the queue manager list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupFilter {
    pub q: Option<String>,
    pub range: Option<TimeRange>,
}

fn group_conditions(f: &GroupFilter) -> Conditions {
    let mut c = Conditions::new();
    if let Some(p) = like_pattern(f.q.as_deref()) {
        c.push(
            "c.server_ip LIKE ? ESCAPE '\\' OR c.qmgr LIKE ? ESCAPE '\\' \
             OR c.qmgr_requested LIKE ? ESCAPE '\\' OR c.channel LIKE ? ESCAPE '\\'",
            std::iter::repeat_n(Value::Text(p), 4),
        );
    }
    if let Some(r) = f.range {
        r.push_overlap(&mut c, "c.first_ts", "c.last_ts");
    }
    c
}

/// Connections of one queue manager endpoint (address, port, name).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueManagerEntry {
    pub ip: IpAddr,
    pub port: u16,
    /// Empty when no initial data named it.
    pub qmgr: String,
    pub info: EndpointInfo,
    pub versions: Vec<String>,
    /// At most [`MAX_QMGR_CHANNELS`].
    pub channels: Vec<String>,
    pub channel_count: u64,
    pub clients: u64,
    pub connections: u64,
    pub rejected: u64,
    pub messages: u64,
    pub first_ts: i64,
    pub last_ts: i64,
}

/// Text key of a queue manager row (cursor of the list).
const QMGR_KEY: &str =
    "c.server_ip || ' ' || c.server_port || ' ' || coalesce(c.qmgr, c.qmgr_requested, '')";
/// Grouping of the queue managers, the columns of the index `mq_connections_qmgr` (walked in
/// order, without sort, over the whole session).
const QMGR_GROUP: &str = "c.server_ip, c.server_port, coalesce(c.qmgr, c.qmgr_requested, '')";
/// Same grouping under a range: `+` keeps the planner on the span index of the range (a few rows)
/// rather than walking every row in the order of `mq_connections_qmgr`.
const QMGR_GROUP_RANGED: &str =
    "+c.server_ip, c.server_port, coalesce(c.qmgr, c.qmgr_requested, '')";

fn qmgr_group(range: Option<TimeRange>) -> &'static str {
    if range.is_some() {
        QMGR_GROUP_RANGED
    } else {
        QMGR_GROUP
    }
}

/// One page of queue managers, by connections (descending) then key: the counters of every
/// group first (in the order of `mq_connections_qmgr` over the whole session), then the distinct
/// values (versions, channels, clients) of the groups of the page only.
#[allow(clippy::items_after_statements)] // The row type next to its query.
pub fn queue_managers_page(
    conn: &Connection,
    filter: &GroupFilter,
    request: &PageRequest,
) -> Result<Page<QueueManagerEntry>> {
    let c = group_conditions(filter);
    let cursor = match request.cursor.as_deref() {
        None => None,
        Some(s) => match decode_cursor(s)? {
            (Value::Integer(n), Value::Text(k)) => Some((n, k)),
            _ => return Err(StoreError::InvalidCursor),
        },
    };
    let limit = request.effective_limit();
    let having = if cursor.is_some() {
        " HAVING (count(*) < ? OR (count(*) = ? AND qkey > ?))"
    } else {
        ""
    };
    let sql = format!(
        "SELECT {QMGR_KEY} AS qkey, c.server_ip, c.server_port, {QMGR}, count(*), \
         coalesce(sum(c.login = 'rejected'), 0), sum(c.puts + c.gets), min(c.first_ts), \
         max(c.last_ts) FROM mq_connections c{} GROUP BY {}{having} \
         ORDER BY count(*) DESC, qkey LIMIT ?",
        where_sql(&c),
        qmgr_group(filter.range)
    );
    let fetch = i64::from(limit) + 1;
    let mut all: Vec<&dyn ToSql> = c.params();
    if let Some((n, key)) = &cursor {
        all.push(n);
        all.push(n);
        all.push(key);
    }
    all.push(&fetch);
    type Raw = (String, String, u16, String, i64, i64, i64, i64, i64);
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
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let take = usize::try_from(limit).unwrap_or(usize::MAX);
    let more = raws.len() > take;
    // Distinct values of one group, through the equality prefix of `mq_connections_qmgr`.
    let mut distinct = conn.prepare(&format!(
        "SELECT json_group_array(DISTINCT c.server_version) FILTER (WHERE c.server_version IS NOT NULL), \
         json_group_array(DISTINCT c.channel) FILTER (WHERE c.channel IS NOT NULL), \
         count(DISTINCT c.channel), count(DISTINCT c.client_ip) FROM mq_connections c \
         WHERE c.server_ip = ? AND c.server_port = ? AND {QMGR} = ?{}",
        c.sql().map_or_else(String::new, |w| format!(" AND {w}"))
    ))?;
    let mut items = Vec::new();
    let mut last = None;
    for (key, server, port, qmgr, n, rejected, messages, first, last_ts) in
        raws.into_iter().take(take)
    {
        let mut params: Vec<&dyn ToSql> = vec![&server, &port, &qmgr];
        params.extend(c.params());
        let (versions, channels, channel_count, clients): (
            Option<String>,
            Option<String>,
            i64,
            i64,
        ) = distinct.query_row(params.as_slice(), |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })?;
        let mut versions: Vec<String> = json_strings(versions, 0)?;
        versions.sort();
        let mut channels: Vec<String> = json_strings(channels, 0)?;
        channels.sort();
        channels.truncate(MAX_QMGR_CHANNELS);
        items.push(QueueManagerEntry {
            ip: parse_ip(&server, "server_ip")?,
            port,
            info: host_info(conn, &server)?,
            qmgr,
            versions,
            channels,
            channel_count: unsigned(channel_count),
            clients: unsigned(clients),
            connections: unsigned(n),
            rejected: unsigned(rejected),
            messages: unsigned(messages),
            first_ts: first,
            last_ts,
        });
        last = Some((n, key));
    }
    let next_cursor = match (more, last) {
        (true, Some((n, key))) => Some(group_cursor(Value::Integer(n), &key)?),
        _ => None,
    };
    Ok(Page { items, next_cursor })
}

/// Number of queue managers matching `filter`.
pub fn count_queue_managers(conn: &Connection, filter: &GroupFilter) -> Result<u64> {
    let c = group_conditions(filter);
    count(
        conn,
        &format!(
            "SELECT count(*) FROM (SELECT 1 FROM mq_connections c{} GROUP BY {})",
            where_sql(&c),
            qmgr_group(filter.range)
        ),
        &c,
    )
}

/// Filters of the queue list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QueueFilter {
    /// Text in the object name.
    pub q: Option<String>,
    pub qmgr: Option<String>,
    pub range: Option<TimeRange>,
}

fn queue_conditions(f: &QueueFilter) -> Conditions {
    let mut c = Conditions::new();
    c.push("o.object_name != ''", []);
    if let Some(p) = like_pattern(f.q.as_deref()) {
        c.push("o.object_name LIKE ? ESCAPE '\\'", [Value::Text(p)]);
    }
    if let Some(q) = &f.qmgr {
        c.push("o.object_qmgr = ?", [Value::Text(q.clone())]);
    }
    push_object_range(&mut c, f.range);
    c
}

/// Object aggregates `o` overlapping `range`: their connection first (the narrow
/// `mq_connections` is read by its span index), then the rows of these connections.
fn push_object_range(c: &mut Conditions, range: Option<TimeRange>) {
    if let Some(r) = range {
        // Through the narrow connections first (their span index), then the rows of these
        // connections by their flow index.
        c.push(
            "o.flow_id IN (SELECT r.flow_id FROM mq_connections r WHERE r.first_ts < ? \
             AND r.last_ts >= ?) AND o.first_ts < ? AND o.last_ts >= ?",
            [
                Value::Integer(r.to_ns()),
                Value::Integer(r.from_ns()),
                Value::Integer(r.to_ns()),
                Value::Integer(r.from_ns()),
            ],
        );
    }
}

/// One object (queue, topic...) of one queue manager, over its connections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueEntry {
    pub qmgr: String,
    pub name: String,
    pub object_type: Option<i32>,
    pub connections: u64,
    /// At most [`MAX_QUEUE_APPLICATIONS`].
    pub applications: Vec<String>,
    pub opens: u64,
    pub puts: u64,
    pub gets: u64,
    pub put_bytes: u64,
    pub get_bytes: u64,
    pub failures: u64,
    /// Formats with their count, most frequent first (at most 8).
    pub formats: Vec<(String, u64)>,
    pub first_ts: i64,
    pub last_ts: i64,
}

/// Aggregates of a queue page, over the rows `o` (joined to their connection `x`).
const QUEUE_TOTALS: &str = "o.object_qmgr, o.object_name, max(o.object_type), count(*), \
    json_group_array(DISTINCT x.appl_name) FILTER (WHERE x.appl_name IS NOT NULL), \
    sum(o.opens), sum(o.puts), sum(o.gets), sum(o.put_bytes), sum(o.get_bytes), sum(o.failures), \
    group_concat(o.formats, ','), min(o.first_ts), max(o.last_ts)";

/// A row of [`QUEUE_TOTALS`]. One row of `mq_objects` per connection and key (primary key):
/// `count(*)` counts the connections; the format lists of the rows are joined into one JSON
/// array, parsed once.
fn queue_entry(r: &Row<'_>) -> rusqlite::Result<QueueEntry> {
    let mut applications = json_strings(r.get(4)?, 4)?;
    applications.sort();
    applications.truncate(MAX_QUEUE_APPLICATIONS);
    let lists: String = r.get(11)?;
    let lists: Vec<Vec<(String, u64)>> =
        serde_json::from_str(&format!("[{lists}]")).map_err(|e| conversion(11, e))?;
    let mut merged: BTreeMap<String, u64> = BTreeMap::new();
    for (f, n) in lists.into_iter().flatten() {
        let e = merged.entry(f).or_insert(0);
        *e = e.saturating_add(n);
    }
    let mut formats: Vec<(String, u64)> = merged.into_iter().collect();
    formats.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    formats.truncate(8);
    Ok(QueueEntry {
        qmgr: r.get(0)?,
        name: r.get(1)?,
        object_type: r.get(2)?,
        connections: unsigned(r.get(3)?),
        applications,
        opens: unsigned(r.get(5)?),
        puts: unsigned(r.get(6)?),
        gets: unsigned(r.get(7)?),
        put_bytes: unsigned(r.get(8)?),
        get_bytes: unsigned(r.get(9)?),
        failures: unsigned(r.get(10)?),
        formats,
        first_ts: r.get(12)?,
        last_ts: r.get(13)?,
    })
}

/// One page of queues, by queue manager then name. Under a range, the rows of the connections
/// of the range are aggregated (cost of the rows of the range). Over the whole session, the keys
/// of the page come first, in the order of the index `mq_objects_name`, then the totals of these
/// keys only (cost of the rows of the keys of the page).
pub fn queues_page(
    conn: &Connection,
    filter: &QueueFilter,
    request: &PageRequest,
) -> Result<Page<QueueEntry>> {
    let mut c = queue_conditions(filter);
    if let Some(s) = request.cursor.as_deref() {
        match decode_cursor(s)? {
            (Value::Text(q), Value::Text(n)) => c.push(
                "(o.object_qmgr, o.object_name) > (?, ?)",
                [Value::Text(q), Value::Text(n)],
            ),
            _ => return Err(StoreError::InvalidCursor),
        }
    }
    let limit = request.effective_limit();
    let take = usize::try_from(limit).unwrap_or(usize::MAX);
    let fetch = i64::from(limit) + 1;
    let mut items: Vec<QueueEntry> = if filter.range.is_some() {
        let mut all: Vec<&dyn ToSql> = c.params();
        all.push(&fetch);
        conn.prepare(&format!(
            "SELECT {QUEUE_TOTALS} FROM mq_objects o \
             LEFT JOIN mq_connections x ON x.flow_id = o.flow_id{} \
             GROUP BY o.object_qmgr, o.object_name ORDER BY o.object_qmgr, o.object_name LIMIT ?",
            where_sql(&c)
        ))?
        .query_map(all.as_slice(), queue_entry)?
        .collect::<rusqlite::Result<Vec<_>>>()?
    } else {
        let mut all: Vec<&dyn ToSql> = c.params();
        all.push(&fetch);
        let keys: Vec<(String, String)> = conn
            .prepare(&format!(
                "SELECT o.object_qmgr, o.object_name FROM mq_objects o{} \
                 GROUP BY o.object_qmgr, o.object_name ORDER BY o.object_qmgr, o.object_name \
                 LIMIT ?",
                where_sql(&c)
            ))?
            .query_map(all.as_slice(), |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if keys.is_empty() {
            Vec::new()
        } else {
            // One index lookup per key; the keys already passed the name filters.
            let values = vec!["(?, ?)"; keys.len()].join(", ");
            let mut params: Vec<&dyn ToSql> = Vec::with_capacity(keys.len() * 2);
            for (q, n) in &keys {
                params.push(q);
                params.push(n);
            }
            conn.prepare(&format!(
                "SELECT {QUEUE_TOTALS} FROM (VALUES {values}) k JOIN mq_objects o \
                 ON o.object_qmgr = k.column1 AND o.object_name = k.column2 \
                 LEFT JOIN mq_connections x ON x.flow_id = o.flow_id \
                 GROUP BY o.object_qmgr, o.object_name ORDER BY o.object_qmgr, o.object_name"
            ))?
            .query_map(params.as_slice(), queue_entry)?
            .collect::<rusqlite::Result<Vec<_>>>()?
        }
    };
    let more = items.len() > take;
    items.truncate(take);
    let next_cursor = match (more, items.last()) {
        (true, Some(last)) => Some(group_cursor(Value::Text(last.qmgr.clone()), &last.name)?),
        _ => None,
    };
    Ok(Page { items, next_cursor })
}

/// Number of queues matching `filter`.
pub fn count_queues(conn: &Connection, filter: &QueueFilter) -> Result<u64> {
    let c = queue_conditions(filter);
    count(
        conn,
        &format!(
            "SELECT count(*) FROM (SELECT 1 FROM mq_objects o{} \
             GROUP BY o.object_qmgr, o.object_name)",
            where_sql(&c)
        ),
        &c,
    )
}

/// Queue managers named by the objects (filter list of the queues).
pub fn object_qmgrs(conn: &Connection) -> Result<Vec<String>> {
    Ok(conn
        .prepare(
            "SELECT DISTINCT object_qmgr FROM mq_objects WHERE object_name != '' \
             ORDER BY object_qmgr LIMIT 200",
        )?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<Vec<String>>>()?)
}

// ---- TLS sessions ------------------------------------------------------------------------------

/// A TLS session to port 1414 or announcing an IBM MQ channel by its server name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsEntry {
    pub id: i64,
    pub ts: i64,
    pub client_ip: IpAddr,
    pub client_port: u16,
    pub server_ip: IpAddr,
    pub server_port: u16,
    pub sni: Option<String>,
    pub mq_channel: Option<String>,
    pub version: Option<u16>,
    pub offered_version: Option<u16>,
    pub cipher_suite: Option<u16>,
    pub cipher_name: Option<String>,
    pub cipher_weak: Option<String>,
    pub alpn_offered: Vec<String>,
    pub alpn: Option<String>,
    pub ja3: Option<String>,
    pub ja3_hash: Option<String>,
    pub ja4: Option<String>,
    pub resumed: bool,
    pub outcome: String,
    /// First plaintext alert: level, description, sender (`client`, `server`).
    pub alert: Option<(u8, u8, String)>,
    pub cert_status: String,
    pub cert_count: u32,
    pub leaf_sha256: Option<String>,
    /// Bits of `netsift_store_web::tls::cert_issue` (stored contract of `tls_sessions`).
    pub cert_issues: u32,
    pub leaf_cn: Option<String>,
    pub client: EndpointInfo,
    pub server: EndpointInfo,
}

const TLS_WHERE: &str = "(t.server_port = 1414 OR t.mq_channel IS NOT NULL)";

fn tls_conditions(q: Option<&str>, range: Option<TimeRange>) -> Conditions {
    let mut c = Conditions::new();
    c.push(TLS_WHERE, []);
    if let Some(p) = like_pattern(q) {
        c.push(
            "t.client_ip LIKE ? ESCAPE '\\' OR t.server_ip LIKE ? ESCAPE '\\' \
             OR t.sni LIKE ? ESCAPE '\\' OR t.mq_channel LIKE ? ESCAPE '\\'",
            std::iter::repeat_n(Value::Text(p), 4),
        );
    }
    if let Some(r) = range {
        r.push_point(&mut c, "t.ts");
    }
    c
}

/// One page of the TLS sessions of the view, by time then id (partial index
/// `tls_sessions_ibm_mq`).
pub fn tls_page(
    conn: &Connection,
    q: Option<&str>,
    range: Option<TimeRange>,
    request: &PageRequest,
) -> Result<Page<TlsEntry>> {
    let c = tls_conditions(q, range);
    let w = c.sql();
    let query = Keyset {
        from: "tls_sessions t INDEXED BY tls_sessions_ibm_mq \
               LEFT JOIN tls_certificates lc ON lc.sha256 = t.leaf_sha256 \
               LEFT JOIN hosts hc ON hc.ip = t.client_ip LEFT JOIN hosts hs ON hs.ip = t.server_ip",
        select: "t.id, t.ts, t.client_ip, t.client_port, t.server_ip, t.server_port, t.sni, \
                 t.mq_channel, t.version, t.offered_version, t.cipher_name, t.ja4, t.outcome, \
                 t.cert_status, t.cert_issues, lc.subject_cn, t.cipher_suite, t.cipher_weak, \
                 t.alpn_offered, t.alpn, t.ja3, t.ja3_hash, t.resumed, t.alert_level, \
                 t.alert_desc, t.alert_from, t.cert_count, t.leaf_sha256, hc.names AS hc_names, \
                 hc.category AS hc_category, hc.country AS hc_country, hs.names AS hs_names, \
                 hs.category AS hs_category, hs.country AS hs_country",
        sort: "t.ts",
        tiebreak: "t.id",
        descending: false,
        filter: w.as_deref(),
    };
    keyset_page(conn, &query, &c.params(), request, |r| {
        let client: String = r.get(2)?;
        let server: String = r.get(4)?;
        let alpn: String = r.get(18)?;
        let alert = match (r.get::<_, Option<u8>>(23)?, r.get::<_, Option<u8>>(24)?) {
            (Some(level), Some(desc)) => Some((
                level,
                desc,
                r.get::<_, Option<String>>(25)?.unwrap_or_default(),
            )),
            _ => None,
        };
        Ok(TlsEntry {
            id: r.get(0)?,
            ts: r.get(1)?,
            client_ip: ip(&client, 2)?,
            client_port: r.get(3)?,
            server_ip: ip(&server, 4)?,
            server_port: r.get(5)?,
            sni: r.get(6)?,
            mq_channel: r.get(7)?,
            version: r.get(8)?,
            offered_version: r.get(9)?,
            cipher_suite: r.get(16)?,
            cipher_name: r.get(10)?,
            cipher_weak: r.get(17)?,
            alpn_offered: serde_json::from_str(&alpn).map_err(|e| conversion(18, e))?,
            alpn: r.get(19)?,
            ja3: r.get(20)?,
            ja3_hash: r.get(21)?,
            ja4: r.get(11)?,
            resumed: r.get(22)?,
            outcome: r.get(12)?,
            alert,
            cert_status: r.get(13)?,
            cert_count: r.get(26)?,
            leaf_sha256: r.get(27)?,
            cert_issues: r.get(14)?,
            leaf_cn: r.get(15)?,
            client: endpoint_info(r, "hc")?,
            server: endpoint_info(r, "hs")?,
        })
    })
}

/// Number of TLS sessions of the view.
pub fn count_tls(conn: &Connection, q: Option<&str>, range: Option<TimeRange>) -> Result<u64> {
    let c = tls_conditions(q, range);
    count(
        conn,
        &format!(
            "SELECT count(*) FROM tls_sessions t INDEXED BY tls_sessions_ibm_mq{}",
            where_sql(&c)
        ),
        &c,
    )
}

// ---- statistics and signals --------------------------------------------------------------------

/// Counters of the IBM MQ view (connections overlapping `range` when set; messages and TLS
/// sessions within it).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StatsRow {
    pub connections: u64,
    pub client_connections: u64,
    pub message_connections: u64,
    pub queue_managers: u64,
    pub channels: u64,
    pub clients: u64,
    pub queues: u64,
    pub messages_put: u64,
    pub messages_get: u64,
    pub messages_transmit: u64,
    pub message_bytes: u64,
    pub accepted: u64,
    pub rejected: u64,
    pub no_answer: u64,
    /// Over the whole session (not dated).
    pub unfollowed: u64,
    pub encrypted: u64,
    /// Reason codes of the failed or warned operations `(code, label, operations)`, most
    /// frequent first (at most [`MAX_REASONS`]).
    pub reasons: Vec<(u32, Option<String>, u64)>,
}

/// Counters for the view.
pub fn stats(conn: &Connection, range: Option<TimeRange>) -> Result<StatsRow> {
    let c = range_conditions(range);
    let sql = format!(
        "SELECT count(*), coalesce(sum(c.kind = 'client'), 0), \
         coalesce(sum(c.kind = 'message'), 0), 0, 0, 0, \
         coalesce(sum(c.login = 'accepted'), 0), coalesce(sum(c.login = 'rejected'), 0), \
         coalesce(sum(c.login IS NULL AND c.appl_type IS NOT NULL), 0) \
         FROM mq_connections c{}",
        where_sql(&c)
    );
    let mut s = conn.query_row(&sql, c.params().as_slice(), |r| {
        let u = |i: usize| -> rusqlite::Result<u64> { Ok(unsigned(r.get(i)?)) };
        Ok(StatsRow {
            connections: u(0)?,
            client_connections: u(1)?,
            message_connections: u(2)?,
            queue_managers: u(3)?,
            channels: u(4)?,
            clients: u(5)?,
            accepted: u(6)?,
            rejected: u(7)?,
            no_answer: u(8)?,
            ..StatsRow::default()
        })
    })?;
    // Distinct channels and clients alone: through their index over the whole session.
    let w = where_sql(&c);
    s.channels = count(
        conn,
        &format!("SELECT count(DISTINCT c.channel) FROM mq_connections c{w}"),
        &c,
    )?;
    s.clients = count(
        conn,
        &format!("SELECT count(DISTINCT c.client_ip) FROM mq_connections c{w}"),
        &c,
    )?;
    s.queue_managers = count_queue_managers(conn, &GroupFilter { q: None, range })?;
    s.queues = count_queues(
        conn,
        &QueueFilter {
            range,
            ..QueueFilter::default()
        },
    )?;
    let mut m = Conditions::new();
    m.push("m.msg_dir IS NOT NULL", []);
    if let Some(r) = range {
        r.push_point(&mut m, "m.ts");
    }
    let (put, get, transmit, bytes): (i64, i64, i64, i64) = conn.query_row(
        &format!(
            "SELECT coalesce(sum(m.msg_dir = 'put'), 0), coalesce(sum(m.msg_dir = 'get'), 0), \
             coalesce(sum(m.msg_dir = 'transmit'), 0), coalesce(sum(m.msg_len), 0) \
             FROM mq_operations m{}",
            where_sql(&m)
        ),
        m.params().as_slice(),
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    s.messages_put = unsigned(put);
    s.messages_get = unsigned(get);
    s.messages_transmit = unsigned(transmit);
    s.message_bytes = unsigned(bytes);
    let mut rc = Conditions::new();
    rc.push("m.rc != 0", []);
    if let Some(r) = range {
        r.push_point_scan(&mut rc, "m.ts");
    }
    s.reasons = conn
        .prepare(&format!(
            "SELECT m.rc, max(m.rc_name), count(*) AS n FROM mq_operations m{} GROUP BY m.rc \
             ORDER BY n DESC, m.rc LIMIT {MAX_REASONS}",
            where_sql(&rc)
        ))?
        .query_map(rc.params().as_slice(), |r| {
            Ok((r.get(0)?, r.get(1)?, unsigned(r.get(2)?)))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let unfollowed: Option<i64> = conn
        .query_row(
            "SELECT CAST(value AS INTEGER) FROM meta WHERE key = ?1",
            params![super::META_UNFOLLOWED],
            |r| r.get(0),
        )
        .optional()?;
    s.unfollowed = unsigned(unfollowed.unwrap_or(0));
    s.encrypted = count_tls(conn, None, range)?;
    Ok(s)
}

/// One row of a signal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignalItem {
    pub client: Option<(IpAddr, EndpointInfo)>,
    pub server: (IpAddr, u16, EndpointInfo),
    pub qmgr: String,
    pub channel: Option<String>,
    pub user: Option<String>,
    pub connections: u64,
}

/// Connections of one signal and its rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignalGroup {
    pub signal: Signal,
    pub connections: u64,
    pub items: Vec<SignalItem>,
}

/// Signals with at least one connection (connections overlapping `range` when set).
#[allow(clippy::items_after_statements)] // The row type next to its query.
pub fn signals(conn: &Connection, range: Option<TimeRange>) -> Result<Vec<SignalGroup>> {
    let mut out = Vec::new();
    for signal in Signal::ALL {
        let filter = ConnectionFilter {
            signal: Some(signal),
            range,
            ..ConnectionFilter::default()
        };
        let connections = count_connections(conn, &filter)?;
        if connections == 0 {
            continue;
        }
        let c = connection_conditions(&filter);
        // Rows: the pair for refusals, the queue manager and channel for channels and public
        // queue managers, the user for users and passwords.
        let (client, user, channel) = match signal {
            Signal::AuthFailures => ("c.client_ip", "NULL", "NULL"),
            Signal::SystemChannel | Signal::AdminChannel | Signal::PublicQmgr => {
                ("NULL", "NULL", "c.channel")
            }
            Signal::PrivilegedUser | Signal::CleartextPassword => {
                ("NULL", "coalesce(c.long_user_id, c.user_id)", "c.channel")
            }
        };
        let sql = format!(
            "SELECT {client} AS sc, c.server_ip, c.server_port, {QMGR} AS sq, {channel} AS sch, \
             {user} AS su, count(*) AS n FROM mq_connections c{} \
             GROUP BY sc, c.server_ip, c.server_port, sq, sch, su \
             ORDER BY n DESC, c.server_ip, c.server_port, sq, sch, su, sc \
             LIMIT {MAX_SIGNAL_ITEMS}",
            where_sql(&c)
        );
        type Raw = (
            Option<String>,
            String,
            u16,
            String,
            Option<String>,
            Option<String>,
            i64,
        );
        let raws: Vec<Raw> = conn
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
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut items = Vec::new();
        for (client, server, port, qmgr, channel, user, n) in raws {
            let client = match client {
                Some(text) => Some((parse_ip(&text, "client_ip")?, host_info(conn, &text)?)),
                None => None,
            };
            items.push(SignalItem {
                client,
                server: (
                    parse_ip(&server, "server_ip")?,
                    port,
                    host_info(conn, &server)?,
                ),
                qmgr,
                channel,
                user,
                connections: unsigned(n),
            });
        }
        out.push(SignalGroup {
            signal,
            connections,
            items,
        });
    }
    Ok(out)
}
