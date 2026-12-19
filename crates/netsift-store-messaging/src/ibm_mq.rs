//! Rows and read queries of the IBM MQ analyzer (`docs/specs/ibm-mq.md`).
//!
//! Every row of a connection is written once by the shard of its TCP connection
//! (`ON CONFLICT DO NOTHING`): the tables do not depend on the arrival order nor on the number of
//! shards. The password of the user ID data is stored apart (`mq_connect_secrets`) and only read by
//! [`queries::connection_detail`]. The step `ibm_mq` ([`FINALIZER`]) stores the queue managers
//! and the queues of the whole session (`2501_messaging_ibm_mq.sql`); under a range they are
//! grouped at read time through the indexes of `1900_ibm_mq.sql`.

pub mod queries;

use std::fmt;
use std::net::IpAddr;

use rusqlite::{Connection, params};

use crate::error::Result;
use crate::records::sat;

pub use queries::*;

/// End-of-import step `ibm_mq` (P6.5): the queue managers and the queues of the whole session
/// (`mq_queue_managers`, `mq_queues`), read by the lists without range. Registered in
/// `netsift_store::finalize::SESSION_FINALIZERS` (ADR-014, ADR-036).
pub const FINALIZER: crate::finalize::Finalizer = crate::finalize::Finalizer {
    id: "ibm_mq",
    version: 1,
    // Groups in the order of `mq_connections_qmgr` and `mq_objects_name`.
    after: &["indexes"],
    fills: &["mq_queue_managers", "mq_queues"],
    reads: &["mq_connections", "mq_objects"],
    run: queries::build_tables,
    // Over the whole session after an append (P6.7).
    incremental: None,
};

/// `meta` key: IBM MQ connections detected but not followed (connection maximum or state budget
/// reached), summed over the shards; a minimum (connections not probed are not detected).
pub const META_UNFOLLOWED: &str = "ibm_mq.connections_unfollowed";

/// One IBM MQ connection. `Debug` hides the password.
#[derive(Clone, PartialEq, Eq)]
pub struct MqConnectionRow {
    pub flow_id: i64,
    pub first_ts: i64,
    pub last_ts: i64,
    pub client_ip: IpAddr,
    pub client_port: u16,
    pub server_ip: IpAddr,
    pub server_port: u16,
    pub kind: &'static str,
    pub detected_by: &'static str,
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
    pub byte_order: Option<&'static str>,
    pub encoding: Option<u32>,
    pub ccsid: Option<u16>,
    pub user_id: Option<String>,
    pub long_user_id: Option<String>,
    pub has_password: bool,
    /// Sensitive: stored in `mq_connect_secrets`.
    pub password: Option<String>,
    pub password_len: Option<u32>,
    pub appl_name: Option<String>,
    pub appl_type: Option<i32>,
    pub appl_type_name: Option<&'static str>,
    pub platform: Option<&'static str>,
    pub csp_auth_type: Option<i32>,
    pub conn_ts: Option<i64>,
    pub conn_cc: Option<u32>,
    pub conn_rc: Option<u32>,
    pub conn_rc_name: Option<&'static str>,
    pub login: Option<&'static str>,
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
    pub end_kind: &'static str,
}

impl fmt::Debug for MqConnectionRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MqConnectionRow")
            .field("flow_id", &self.flow_id)
            .field("client_ip", &self.client_ip)
            .field("server_ip", &self.server_ip)
            .field("channel", &self.channel)
            .field("user_id", &self.user_id)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("login", &self.login)
            .finish_non_exhaustive()
    }
}

/// One stored operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MqOperationRow {
    pub flow_id: i64,
    pub seq: u32,
    pub conversation: u32,
    pub request_id: Option<u32>,
    pub ts: i64,
    pub reply_ts: Option<i64>,
    pub call: u8,
    pub call_name: Option<&'static str>,
    pub hobj: Option<u32>,
    pub object_name: Option<String>,
    pub object_qmgr: Option<String>,
    pub object_type: Option<i32>,
    pub object_type_name: Option<&'static str>,
    pub object_source: Option<&'static str>,
    pub alt_user: Option<String>,
    pub cc: Option<u32>,
    pub rc: Option<u32>,
    pub rc_name: Option<&'static str>,
    pub msg_dir: Option<&'static str>,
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
    pub put_appl_type_name: Option<&'static str>,
    pub put_datetime: Option<String>,
    pub remote_q: Option<String>,
    pub remote_qmgr: Option<String>,
    pub excerpt: Option<Vec<u8>>,
    pub excerpt_text: Option<String>,
    pub options: Option<i32>,
}

/// Activity of one object on one connection (`object_name` empty: other objects).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MqObjectRow {
    pub flow_id: i64,
    pub object_qmgr: String,
    pub object_name: String,
    pub object_type: Option<i32>,
    pub appl_name: Option<String>,
    pub opens: u64,
    pub puts: u64,
    pub gets: u64,
    pub put_bytes: u64,
    pub get_bytes: u64,
    pub failures: u64,
    pub first_ts: i64,
    pub last_ts: i64,
    pub formats: Vec<(String, u64)>,
}

/// A row of the IBM MQ tables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IbmMqRow {
    Connection(Box<MqConnectionRow>),
    Operation(Box<MqOperationRow>),
    Object(Box<MqObjectRow>),
    /// Connections a shard did not follow, added to [`META_UNFOLLOWED`].
    Unfollowed(u64),
}

netsift_store_core::write_record!(IbmMqRow, dynamic);

impl IbmMqRow {
    /// Name of the record type (`WriterStats::rows` of the writer).
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Connection(_) => "mq_connections",
            Self::Operation(_) => "mq_operations",
            Self::Object(_) => "mq_objects",
            Self::Unfollowed(_) => "mq_unfollowed",
        }
    }

    /// Rough heap size, for the writer's batch accounting.
    pub fn approx_size(&self) -> usize {
        let opt = |v: &Option<String>| v.as_ref().map_or(0, String::len);
        match self {
            Self::Connection(c) => {
                640 + opt(&c.channel)
                    + opt(&c.qmgr)
                    + opt(&c.qmgr_requested)
                    + opt(&c.user_id)
                    + opt(&c.long_user_id)
                    + opt(&c.appl_name)
                    + 24 * c.other_segments.len()
            }
            Self::Operation(o) => {
                512 + opt(&o.object_name)
                    + opt(&o.object_qmgr)
                    + opt(&o.msg_id)
                    + opt(&o.correl_id)
                    + opt(&o.reply_to_q)
                    + o.excerpt.as_ref().map_or(0, Vec::len)
                    + opt(&o.excerpt_text)
            }
            Self::Object(o) => {
                192 + o.object_name.len()
                    + o.object_qmgr.len()
                    + o.formats.iter().map(|(f, _)| f.len() + 32).sum::<usize>()
            }
            Self::Unfollowed(_) => 64,
        }
    }

    pub(crate) fn insert(&self, conn: &Connection) -> Result<()> {
        match self {
            Self::Connection(c) => insert_connection(conn, c),
            Self::Operation(o) => insert_operation(conn, o),
            Self::Object(o) => {
                conn.prepare_cached(
                    "INSERT INTO mq_objects (flow_id, object_qmgr, object_name, object_type, \
                     appl_name, opens, puts, gets, put_bytes, get_bytes, failures, first_ts, \
                     last_ts, formats) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14) \
                     ON CONFLICT DO NOTHING",
                )?
                .execute(params![
                    o.flow_id,
                    o.object_qmgr,
                    o.object_name,
                    o.object_type,
                    o.appl_name,
                    sat(o.opens),
                    sat(o.puts),
                    sat(o.gets),
                    sat(o.put_bytes),
                    sat(o.get_bytes),
                    sat(o.failures),
                    o.first_ts,
                    o.last_ts,
                    serde_json::to_string(&o.formats)?,
                ])?;
                Ok(())
            }
            Self::Unfollowed(n) => {
                conn.prepare_cached(
                    "INSERT INTO meta (key, value) VALUES (?1, ?2) ON CONFLICT (key) DO UPDATE \
                     SET value = CAST(CAST(value AS INTEGER) + CAST(excluded.value AS INTEGER) \
                     AS TEXT)",
                )?
                .execute(params![META_UNFOLLOWED, n.to_string()])?;
                Ok(())
            }
        }
    }
}

fn insert_connection(conn: &Connection, c: &MqConnectionRow) -> Result<()> {
    let inserted = conn
        .prepare_cached(
            "INSERT INTO mq_connections (flow_id, first_ts, last_ts, client_ip, client_port, \
             server_ip, server_port, kind, detected_by, partial, channel, qmgr_requested, qmgr, \
             fap_level, client_product, client_version, server_product, server_version, \
             max_trans_size, max_msg_size, heartbeat, sharecnv, negotiation_error, byte_order, \
             encoding, ccsid, user_id, long_user_id, has_password, password_len, appl_name, \
             appl_type, appl_type_name, platform, csp_auth_type, conn_ts, conn_cc, conn_rc, \
             conn_rc_name, login, conversations, calls, puts, gets, put_bytes, get_bytes, \
             failed_calls, other_segments, bytes_c2s, bytes_s2c, stored_operations, \
             operations_truncated, malformed, gaps, end_kind) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, \
             ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31, ?32, ?33, ?34, \
             ?35, ?36, ?37, ?38, ?39, ?40, ?41, ?42, ?43, ?44, ?45, ?46, ?47, ?48, ?49, ?50, ?51, \
             ?52, ?53, ?54, ?55) ON CONFLICT (flow_id) DO NOTHING",
        )?
        .execute(params![
            c.flow_id,
            c.first_ts,
            c.last_ts,
            c.client_ip.to_string(),
            c.client_port,
            c.server_ip.to_string(),
            c.server_port,
            c.kind,
            c.detected_by,
            c.partial,
            c.channel,
            c.qmgr_requested,
            c.qmgr,
            c.fap_level,
            c.client_product,
            c.client_version,
            c.server_product,
            c.server_version,
            c.max_trans_size,
            c.max_msg_size,
            c.heartbeat,
            c.sharecnv,
            c.negotiation_error,
            c.byte_order,
            c.encoding,
            c.ccsid,
            c.user_id,
            c.long_user_id,
            c.has_password,
            c.password_len,
            c.appl_name,
            c.appl_type,
            c.appl_type_name,
            c.platform,
            c.csp_auth_type,
            c.conn_ts,
            c.conn_cc,
            c.conn_rc,
            c.conn_rc_name,
            c.login,
            c.conversations,
            sat(c.calls),
            sat(c.puts),
            sat(c.gets),
            sat(c.put_bytes),
            sat(c.get_bytes),
            sat(c.failed_calls),
            serde_json::to_string(&c.other_segments)?,
            sat(c.bytes_c2s),
            sat(c.bytes_s2c),
            c.stored_operations,
            c.operations_truncated,
            c.malformed,
            c.gaps,
            c.end_kind,
        ])?;
    if inserted > 0
        && let Some(password) = &c.password
    {
        conn.prepare_cached(
            "INSERT INTO mq_connect_secrets (flow_id, password) VALUES (?1, ?2) \
             ON CONFLICT (flow_id) DO NOTHING",
        )?
        .execute(params![c.flow_id, password])?;
    }
    Ok(())
}

fn insert_operation(conn: &Connection, o: &MqOperationRow) -> Result<()> {
    conn.prepare_cached(
        "INSERT INTO mq_operations (flow_id, seq, conversation, request_id, ts, reply_ts, call, \
         call_name, hobj, object_name, object_qmgr, object_type, object_type_name, object_source, \
         alt_user, cc, rc, rc_name, msg_dir, msg_len, msg_len_known, msg_seen, msg_format, \
         msg_type, persistence, priority, expiry, msg_ccsid, msg_encoding, msg_id, correl_id, \
         reply_to_q, reply_to_qmgr, md_user, put_appl_name, put_appl_type, put_appl_type_name, \
         put_datetime, remote_q, remote_qmgr, excerpt, excerpt_text, options) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, \
         ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31, ?32, ?33, ?34, ?35, ?36, \
         ?37, ?38, ?39, ?40, ?41, ?42, ?43) ON CONFLICT DO NOTHING",
    )?
    .execute(params![
        o.flow_id,
        o.seq,
        o.conversation,
        o.request_id,
        o.ts,
        o.reply_ts,
        o.call,
        o.call_name,
        o.hobj,
        o.object_name,
        o.object_qmgr,
        o.object_type,
        o.object_type_name,
        o.object_source,
        o.alt_user,
        o.cc,
        o.rc,
        o.rc_name,
        o.msg_dir,
        o.msg_len.map(sat),
        o.msg_len_known,
        o.msg_seen.map(sat),
        o.msg_format,
        o.msg_type,
        o.persistence,
        o.priority,
        o.expiry,
        o.msg_ccsid,
        o.msg_encoding,
        o.msg_id,
        o.correl_id,
        o.reply_to_q,
        o.reply_to_qmgr,
        o.md_user,
        o.put_appl_name,
        o.put_appl_type,
        o.put_appl_type_name,
        o.put_datetime,
        o.remote_q,
        o.remote_qmgr,
        o.excerpt,
        o.excerpt_text,
        o.options,
    ])?;
    Ok(())
}

#[cfg(test)]
mod tests;
