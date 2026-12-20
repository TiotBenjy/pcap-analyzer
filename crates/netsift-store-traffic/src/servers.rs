//! Servers (`0800_servers.sql`, ADR-017): rows of the `servers` analyzer (DHCP messages, NTP
//! responses, KDC replies), the end-of-import step that feeds DHCP host names into
//! `hosts.names`, and the read query of the Servers view.
//!
//! The roles are derived from these tables and from those of the DNS, ports, SMB and HTTP
//! analyzers by the `server_evidence_source` and `server_roles_source` views (ADR-017), copied by
//! the end-of-import step into the `server_evidence` and `server_roles` tables that the views
//! read (`0801_servers_materialized.sql`, P4.2). A session upgraded after its import lists
//! `server_evidence` in `meta.schema.tables_added_after_import` (ADR-013): [`analyzed`] is then
//! false and the view is shown as not run, not as empty.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use rusqlite::types::Value;
use rusqlite::{Connection, OptionalExtension, params};

use crate::connections::EndpointInfo;
use crate::error::Result;
use crate::records::{MAX_HOST_NAMES, conversion, format_mac};
use crate::session::tables_added_after_import;

/// Table of the derived roles (a view before migration 0801).
pub const EVIDENCE_VIEW: &str = "server_evidence";

/// Relations to read the roles from, `(evidence, roles)`: the tables filled by the step `servers`
/// (since version 2), or their source views while it has not run (a session served read-only
/// before its steps, a failed step): slower, never empty by mistake (ADR-023).
pub fn role_relations(conn: &Connection) -> Result<(&'static str, &'static str)> {
    // Version 4 added the MQTT and IBM MQ roles (2800): an older copy would miss them.
    Ok(if crate::finalize::step_done_since(conn, "servers", 4)? {
        ("server_evidence", "server_roles")
    } else {
        ("server_evidence_source", "server_roles_source")
    })
}

/// Relation to read the signals from: the table filled by the step `servers` (since version 4),
/// or its source view while it has not run (ADR-023).
pub fn signal_relation(conn: &Connection) -> Result<&'static str> {
    Ok(if crate::finalize::step_done_since(conn, "servers", 4)? {
        "server_signals"
    } else {
        "server_signals_source"
    })
}

/// A row of the `servers` analyzer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerRow {
    /// New DHCP message (boxed: much larger than the others).
    Dhcp(Box<DhcpRow>),
    /// New DHCPv6 message, in `dhcp_messages` too (migration 3901).
    Dhcpv6(Box<Dhcpv6Row>),
    /// Commutative merging upsert of an NTP response.
    Ntp(NtpRow),
    /// Commutative merging upsert of a KDC reply.
    Kerberos(KerberosRow),
}

netsift_store_core::write_record!(ServerRow, dynamic);

impl ServerRow {
    /// Table written, key of the writer statistics.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Dhcp(_) | Self::Dhcpv6(_) => "dhcp_messages",
            Self::Ntp(_) => "ntp_responses",
            Self::Kerberos(_) => "kerberos_replies",
        }
    }

    pub(crate) fn insert(&self, conn: &Connection) -> Result<()> {
        match self {
            Self::Dhcp(r) => r.insert(conn),
            Self::Dhcpv6(r) => r.insert(conn),
            Self::Ntp(r) => r.insert(conn),
            Self::Kerberos(r) => r.insert(conn),
        }
    }

    /// Approximate heap footprint, for the batch size bound of the engine.
    pub fn heap_size(&self) -> usize {
        match self {
            Self::Dhcp(d) => {
                256 + d.hostname.as_ref().map_or(0, String::len)
                    + 16 * (d.routers.len() + d.dns_servers.len())
            }
            Self::Dhcpv6(d) => {
                256 + d.fqdn.as_ref().map_or(0, String::len)
                    + d.client_duid.as_ref().map_or(0, Vec::len) * 2
                    + d.server_duid.as_ref().map_or(0, Vec::len) * 2
                    + 40 * d.dns_servers.len()
            }
            Self::Ntp(n) => n.reference.len(),
            Self::Kerberos(k) => k.realm.as_ref().map_or(0, String::len),
        }
    }
}

fn text(ip: Option<Ipv4Addr>) -> Option<String> {
    ip.map(|a| a.to_string())
}

fn json_ips(list: &[Ipv4Addr]) -> Result<String> {
    let v: Vec<String> = list.iter().map(Ipv4Addr::to_string).collect();
    Ok(serde_json::to_string(&v)?)
}

/// One DHCP / BOOTP message (`dhcp_messages`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpRow {
    pub ts: i64,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub op: u8,
    pub msg_type: Option<String>,
    pub xid: u32,
    pub client_mac: Option<[u8; 6]>,
    pub ciaddr: Option<Ipv4Addr>,
    pub yiaddr: Option<Ipv4Addr>,
    pub siaddr: Option<Ipv4Addr>,
    pub giaddr: Option<Ipv4Addr>,
    pub server_id: Option<Ipv4Addr>,
    pub requested_ip: Option<Ipv4Addr>,
    pub subnet_mask: Option<Ipv4Addr>,
    pub routers: Vec<Ipv4Addr>,
    pub dns_servers: Vec<Ipv4Addr>,
    pub lease_s: Option<u32>,
    pub hostname: Option<String>,
}

impl DhcpRow {
    fn insert(&self, conn: &Connection) -> Result<()> {
        conn.prepare_cached(
            "INSERT INTO dhcp_messages (ts, src_ip, dst_ip, op, msg_type, xid, client_mac, \
             ciaddr, yiaddr, siaddr, giaddr, server_id, requested_ip, subnet_mask, routers, \
             dns_servers, lease_s, hostname) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
        )?
        .execute(params![
            self.ts,
            self.src_ip.to_string(),
            self.dst_ip.to_string(),
            self.op,
            self.msg_type,
            self.xid,
            self.client_mac.map(format_mac),
            text(self.ciaddr),
            text(self.yiaddr),
            text(self.siaddr),
            text(self.giaddr),
            text(self.server_id),
            text(self.requested_ip),
            text(self.subnet_mask),
            json_ips(&self.routers)?,
            json_ips(&self.dns_servers)?,
            self.lease_s,
            self.hostname,
        ])?;
        Ok(())
    }
}

/// One DHCPv6 message (`dhcp_messages`): `op` 2 for a server message, `yiaddr` the first
/// leased address, `giaddr` the link address of the outermost relay, `lease_s` the valid
/// lifetime of the address, `hostname` the client FQDN; DUIDs in hexadecimal and the first
/// delegated prefix (`2001:db8::/56`) in the columns of migration 3901.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dhcpv6Row {
    pub ts: i64,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub from_server: bool,
    pub msg_type: String,
    pub xid: u32,
    pub client_mac: Option<[u8; 6]>,
    pub client_duid: Option<Vec<u8>>,
    pub server_duid: Option<Vec<u8>>,
    pub address: Option<Ipv6Addr>,
    pub valid_s: Option<u32>,
    pub prefix: Option<(Ipv6Addr, u8)>,
    pub dns_servers: Vec<Ipv6Addr>,
    pub fqdn: Option<String>,
    pub relay_link: Option<Ipv6Addr>,
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(2 * bytes.len()), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

impl Dhcpv6Row {
    fn insert(&self, conn: &Connection) -> Result<()> {
        let dns: Vec<String> = self.dns_servers.iter().map(Ipv6Addr::to_string).collect();
        conn.prepare_cached(
            "INSERT INTO dhcp_messages (ts, src_ip, dst_ip, op, msg_type, xid, client_mac, \
             yiaddr, giaddr, dns_servers, lease_s, hostname, client_duid, server_duid, prefix) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        )?
        .execute(params![
            self.ts,
            self.src_ip.to_string(),
            self.dst_ip.to_string(),
            if self.from_server { 2 } else { 1 },
            self.msg_type,
            self.xid,
            self.client_mac.map(format_mac),
            self.address.map(|a| a.to_string()),
            self.relay_link.map(|a| a.to_string()),
            serde_json::to_string(&dns)?,
            self.valid_s,
            self.fqdn,
            self.client_duid.as_deref().map(hex),
            self.server_duid.as_deref().map(hex),
            self.prefix.map(|(p, len)| format!("{p}/{len}")),
        ])?;
        Ok(())
    }
}

/// One NTP server response or broadcast (folded into `ntp_responses`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NtpRow {
    pub ts: i64,
    pub server_ip: IpAddr,
    /// The client, or the destination of a broadcast.
    pub client_ip: IpAddr,
    /// Mode 5 broadcast (`ntp_responses.broadcast`, migration 3901).
    pub broadcast: bool,
    pub version: u8,
    pub stratum: u8,
    pub reference: String,
}

/// The incoming response wins: more recent, or same time and greater values (deterministic).
const NTP_NEWER: &str = "(excluded.last_ts > ntp_responses.last_ts OR (excluded.last_ts = \
    ntp_responses.last_ts AND (excluded.stratum, excluded.version, excluded.reference) > \
    (ntp_responses.stratum, ntp_responses.version, ntp_responses.reference)))";

impl NtpRow {
    fn insert(&self, conn: &Connection) -> Result<()> {
        let n = NTP_NEWER;
        conn.prepare_cached(&format!(
            "INSERT INTO ntp_responses (server_ip, client_ip, responses, version, stratum, \
             reference, first_ts, last_ts, broadcast) VALUES (?1, ?2, 1, ?3, ?4, ?5, ?6, ?6, ?7) \
             ON CONFLICT (server_ip, client_ip) DO UPDATE SET \
             broadcast = max(ntp_responses.broadcast, excluded.broadcast), \
             responses = ntp_responses.responses + 1, \
             version = iif({n}, excluded.version, ntp_responses.version), \
             stratum = iif({n}, excluded.stratum, ntp_responses.stratum), \
             reference = iif({n}, excluded.reference, ntp_responses.reference), \
             first_ts = min(ntp_responses.first_ts, excluded.first_ts), \
             last_ts = max(ntp_responses.last_ts, excluded.last_ts)"
        ))?
        .execute(params![
            self.server_ip.to_string(),
            self.client_ip.to_string(),
            self.version,
            self.stratum,
            self.reference,
            self.ts,
            self.broadcast,
        ])?;
        Ok(())
    }
}

/// One KDC reply (folded into `kerberos_replies`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KerberosRow {
    pub ts: i64,
    pub server_ip: IpAddr,
    pub client_ip: IpAddr,
    /// `as_rep`, `tgs_rep` or `error`.
    pub kind: String,
    pub realm: Option<String>,
    pub error_code: Option<i32>,
}

/// Same rule as [`NTP_NEWER`]; NULL realm and code compare as empty and -1.
const KRB_NEWER: &str = "(excluded.last_ts > kerberos_replies.last_ts OR (excluded.last_ts = \
    kerberos_replies.last_ts AND (coalesce(excluded.realm, ''), coalesce(excluded.error_code, -1)) \
    > (coalesce(kerberos_replies.realm, ''), coalesce(kerberos_replies.error_code, -1))))";

impl KerberosRow {
    fn insert(&self, conn: &Connection) -> Result<()> {
        let n = KRB_NEWER;
        conn.prepare_cached(&format!(
            "INSERT INTO kerberos_replies (server_ip, client_ip, kind, replies, realm, \
             error_code, first_ts, last_ts) VALUES (?1, ?2, ?3, 1, ?4, ?5, ?6, ?6) \
             ON CONFLICT (server_ip, client_ip, kind) DO UPDATE SET \
             replies = kerberos_replies.replies + 1, \
             realm = iif({n}, excluded.realm, kerberos_replies.realm), \
             error_code = iif({n}, excluded.error_code, kerberos_replies.error_code), \
             first_ts = min(kerberos_replies.first_ts, excluded.first_ts), \
             last_ts = max(kerberos_replies.last_ts, excluded.last_ts)"
        ))?
        .execute(params![
            self.server_ip.to_string(),
            self.client_ip.to_string(),
            self.kind,
            self.realm,
            self.error_code,
            self.ts,
        ])?;
        Ok(())
    }
}

// --- End of import ----------------------------------------------------------------------------

/// End-of-import step `servers` ([`finalize`]), registered in
/// `netsift_store::finalize::SESSION_FINALIZERS` (ADR-014, ADR-036).
pub const FINALIZER: crate::finalize::Finalizer = crate::finalize::Finalizer {
    id: "servers",
    // 2: materializes the roles (0801). 3: ranks the servers of each role (0802). 4: MQTT and
    // IBM MQ roles, DHCP signals (2800). 5: DHCPv6 servers and NTP broadcasts (3901).
    version: 5,
    // After `dns`: when a host reaches MAX_HOST_NAMES, DNS names are kept first, always.
    after: &["indexes", "dns"],
    fills: &[
        "server_evidence",
        "server_roles",
        "server_ranks",
        "server_signals",
    ],
    reads: &["dhcp_messages"],
    run: finalize,
    // Over the whole session after an append: roles and ranks of every server (P6.7).
    incremental: None,
};

/// End-of-import step `servers` (ADR-014): adds the DHCP host names to `hosts.names`, then
/// materializes the derived roles (they read the host names).
///
/// A name sent by a client (option 12, usually in a broadcast DISCOVER or REQUEST) is paired
/// with the address of the ACK of the same transaction (xid, client MAC): the two messages travel
/// on different flows, hence different shards. A name in the ACK itself counts too. Only hosts
/// already present get a name (as for DNS); names from other sources are kept and the DHCP ones
/// fill the room left, smallest first. Idempotent, independent of the arrival order.
pub fn finalize(conn: &Connection) -> Result<()> {
    let rows: Vec<(String, String, String)> = conn
        .prepare(
            "WITH leased AS (
                 SELECT DISTINCT a.yiaddr AS ip, coalesce(a.hostname, (
                     SELECT min(c.hostname) FROM dhcp_messages c
                     WHERE c.xid = a.xid AND c.client_mac IS a.client_mac AND c.op = 1
                       AND c.hostname IS NOT NULL)) AS name
                 FROM dhcp_messages a
                 WHERE a.op = 2 AND a.msg_type IN ('ack', 'reply') AND a.yiaddr IS NOT NULL)
             SELECT l.ip, h.names, json_group_array(l.name ORDER BY l.name)
             FROM leased l JOIN hosts h ON h.ip = l.ip
             WHERE l.name IS NOT NULL AND length(CAST(l.name AS BLOB)) <= 255
             GROUP BY l.ip",
        )?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let mut update = conn.prepare("UPDATE hosts SET names = ?2 WHERE ip = ?1")?;
    for (ip, existing, learned) in rows {
        let mut names: Vec<String> = serde_json::from_str(&existing)?;
        let learned: Vec<String> = serde_json::from_str(&learned)?;
        let before = names.len();
        for name in learned {
            if names.len() >= MAX_HOST_NAMES {
                break;
            }
            if !names.contains(&name) {
                names.push(name);
            }
        }
        if names.len() != before {
            names.sort_unstable();
            update.execute(params![ip, serde_json::to_string(&names)?])?;
        }
    }
    materialize_roles(conn)
}

/// Replaces the content of `server_evidence`, `server_roles` and `server_signals` with their
/// source views (P4.2): one evaluation per import instead of one per read.
fn materialize_roles(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "DELETE FROM server_evidence;
         INSERT INTO server_evidence (role, ip, kind, count, clients, first_ts, last_ts, example)
             SELECT role, ip, kind, count, clients, first_ts, last_ts, example
             FROM server_evidence_source;
         DELETE FROM server_roles;
         INSERT INTO server_roles (role, ip) SELECT role, ip FROM server_roles_source;
         DELETE FROM server_signals;
         INSERT INTO server_signals (role, ip, kind, count, first_ts, last_ts, other)
             SELECT role, ip, kind, count, first_ts, last_ts, other FROM server_signals_source;
",
    )?;
    rank_servers(conn)
}

/// Ranks of the servers of each role from `server_evidence` into `server_ranks` (also used by the
/// time range databases, `ranges`).
pub(crate) fn rank_servers(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "DELETE FROM server_ranks;
         INSERT INTO server_ranks (role, rank, ip, servers)
             SELECT role,
                    row_number() OVER (PARTITION BY role ORDER BY sum(count) DESC, ip),
                    ip, count(*) OVER (PARTITION BY role)
             FROM server_evidence WHERE role IS NOT NULL AND ip IS NOT NULL
             GROUP BY role, ip;",
    )?;
    Ok(())
}

// --- Read queries -----------------------------------------------------------------------------

/// True when the roles of this session were analyzed: the view exists and was not added by an
/// upgrade after the import (its analyzers did not run).
pub fn analyzed(conn: &Connection) -> Result<bool> {
    let exists = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type IN ('table', 'view') AND name = ?1",
            [EVIDENCE_VIEW],
            |_| Ok(()),
        )
        .optional()?
        .is_some();
    Ok(exists && !tables_added_after_import(conn)?.contains(EVIDENCE_VIEW))
}

/// Roles whose analyzer did not run in this session: its table was added by an upgrade after the
/// import (ADR-013). The other roles are analyzed when [`analyzed`] is true.
pub fn unanalyzed_roles(conn: &Connection) -> Result<Vec<&'static str>> {
    let added = tables_added_after_import(conn)?;
    Ok([("mqtt", "mqtt_connections"), ("ibm_mq", "mq_connections")]
        .into_iter()
        .filter(|(_, table)| added.contains(*table))
        .map(|(role, _)| role)
        .collect())
}

/// One piece of evidence of a role, with what `hosts` knows about the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceEntry {
    pub role: String,
    pub ip: IpAddr,
    pub kind: String,
    pub count: u64,
    pub clients: Option<u64>,
    pub first_ts: i64,
    pub last_ts: i64,
    pub example: Option<String>,
    pub host: EndpointInfo,
}

fn json_strings(raw: Option<String>, col: usize) -> rusqlite::Result<Vec<String>> {
    match raw {
        None => Ok(Vec::new()),
        Some(raw) => serde_json::from_str(&raw).map_err(|e| conversion(col, e)),
    }
}

fn unsigned(v: Option<i64>) -> Option<u64> {
    v.map(|n| u64::try_from(n).unwrap_or(0))
}

/// What [`evidence`] reads.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EvidenceQuery<'a> {
    /// Only this role (`server_evidence.role`).
    pub role: Option<&'a str>,
    /// Stored address categories (`hosts.category`); `None`: every category. A server absent from
    /// `hosts` (no stored category) always passes: the caller decides from its address.
    pub categories: Option<&'a [String]>,
    /// Servers kept per role, strongest first (clamped to `1..=MAX_SERVERS_PER_ROLE`).
    pub limit: u32,
    /// Only the servers whose address starts with this text or whose names contain it (any
    /// case), as the search of the host list; `None`: every server.
    pub search: Option<&'a str>,
}

/// Longest search text of [`EvidenceQuery::search`], in bytes.
pub const MAX_SEARCH_LEN: usize = 256;

/// Largest number of servers read per role.
pub const MAX_SERVERS_PER_ROLE: u32 = 1000;

/// Evidence of the strongest servers of each role, and the number of servers of each role.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoleEvidence {
    /// Every piece of evidence of the kept servers, by role, then server rank (decreasing sum of
    /// counts, then address text), then decreasing count, kind and example.
    pub entries: Vec<EvidenceEntry>,
    /// Servers per role after the category filter (kept or not), for the roles with servers.
    pub totals: Vec<(String, u64)>,
}

/// Evidence of the `limit` strongest servers of each role (or of `role` only), after the
/// category filter: the bound applies per role in SQL, so a role with many servers (an HTTP scan)
/// never hides another one. Rows whose address does not parse (never written by NetSift) are
/// skipped.
pub fn evidence(conn: &Connection, q: &EvidenceQuery<'_>) -> Result<RoleEvidence> {
    let limit = q.limit.clamp(1, MAX_SERVERS_PER_ROLE);
    if q.categories.is_none() && q.search.is_none() && FINALIZER.done(conn)? {
        return ranked_evidence(conn, q.role, limit);
    }
    ranking_evidence(conn, q, limit)
}

/// Query of [`ranked_evidence`] over `server_ranks r` read with `ranks` (index choice), then
/// the condition.
fn ranked_sql(ranks: &str, condition: &str) -> String {
    format!(
        "SELECT e.role, e.ip, e.kind, e.count, e.clients, e.first_ts, e.last_ts, e.example,
                h.names, h.category, h.country, r.servers, r.rank
         FROM {ranks}
         JOIN server_evidence e INDEXED BY server_evidence_role_ip
              ON e.role = r.role AND e.ip = r.ip
         LEFT JOIN hosts h ON h.ip = e.ip
         WHERE {condition}"
    )
}

/// [`evidence`] without category filter, from the ranks stored by the step `servers` (P4.8): the
/// `limit` first ranks of every role by the rank index (of one role by primary key), their
/// evidence by index, then sorted here (`limit` servers per role, a few rows each). No list of
/// roles: a role added to the source views is read like the others.
fn ranked_evidence(conn: &Connection, role: Option<&str>, limit: u32) -> Result<RoleEvidence> {
    let mut stmt;
    let mut query = if let Some(role) = role {
        stmt = conn.prepare_cached(&ranked_sql(
            "server_ranks r",
            "r.role = ?1 AND r.rank <= ?2",
        ))?;
        stmt.query(params![role, limit])?
    } else {
        stmt = conn.prepare_cached(&ranked_sql(
            "server_ranks r INDEXED BY server_ranks_rank",
            "r.rank <= ?1",
        ))?;
        stmt.query(params![limit])?
    };
    let mut rows: Vec<(i64, Option<IpAddr>, u64, EvidenceEntry)> = Vec::new();
    while let Some(r) = query.next()? {
        let (ip, servers, entry) = evidence_row(r)?;
        rows.push((r.get(12)?, ip, servers, entry));
    }
    // In the order of the ranking query: role, rank, then the evidence of each server.
    rows.sort_by(|a, b| {
        a.3.role
            .cmp(&b.3.role)
            .then(a.0.cmp(&b.0))
            .then(b.3.count.cmp(&a.3.count))
            .then_with(|| a.3.kind.cmp(&b.3.kind))
            .then_with(|| a.3.example.cmp(&b.3.example))
    });
    Ok(collect_evidence(
        rows.into_iter().map(|(_, ip, servers, e)| (ip, servers, e)),
    ))
}

/// One row of the evidence queries: `(address, servers of the role, entry)`; the entry address is
/// a placeholder, set from the first value by [`collect_evidence`].
fn evidence_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<(Option<IpAddr>, u64, EvidenceEntry)> {
    let ip: String = r.get(1)?;
    Ok((
        ip.parse::<IpAddr>().ok(),
        unsigned(r.get(11)?).unwrap_or(0),
        EvidenceEntry {
            role: r.get(0)?,
            ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            kind: r.get(2)?,
            count: unsigned(r.get(3)?).unwrap_or(0),
            clients: unsigned(r.get(4)?),
            first_ts: r.get::<_, Option<i64>>(5)?.unwrap_or(0),
            last_ts: r.get::<_, Option<i64>>(6)?.unwrap_or(0),
            example: r.get(7)?,
            host: EndpointInfo {
                names: json_strings(r.get(8)?, 8)?,
                category: r.get(9)?,
                country: r.get(10)?,
            },
        },
    ))
}

/// Entries and totals from rows sorted by role (see [`RoleEvidence`]).
fn collect_evidence(
    rows: impl Iterator<Item = (Option<IpAddr>, u64, EvidenceEntry)>,
) -> RoleEvidence {
    let mut out = RoleEvidence::default();
    for (ip, servers, mut entry) in rows {
        if out
            .totals
            .last()
            .is_none_or(|(role, _)| *role != entry.role)
        {
            out.totals.push((entry.role.clone(), servers));
        }
        if let Some(ip) = ip {
            entry.ip = ip;
            out.entries.push(entry);
        }
    }
    out
}

/// [`evidence`] ranking the servers at read time: with a category filter or a search, or before
/// the step `servers` stored the ranks.
fn ranking_evidence(conn: &Connection, q: &EvidenceQuery<'_>, limit: u32) -> Result<RoleEvidence> {
    let categories = q.categories.map(serde_json::to_string).transpose()?;
    let (evidence_from, _) = role_relations(conn)?;
    // The search: an address prefix (stored in lower case), or a name folded beyond ASCII (P7.7).
    // Every placeholder of `names_contain` binds the same pattern, `?5`.
    let (search_sql, search_params) = match q.search {
        Some(text) => {
            let (names, params) = crate::query::names_contain("h.names", text);
            (
                format!(
                    "AND (substr(lower(e.ip), 1, length(?4)) = ?4 OR {})",
                    names.replace('?', "?5")
                ),
                vec![
                    Value::Text(text.to_lowercase()),
                    params.into_iter().next().unwrap_or(Value::Null),
                ],
            )
        }
        None => ("AND ?4 IS NULL".to_owned(), vec![Value::Null]),
    };
    let mut stmt = conn.prepare(&format!(
        "WITH e AS MATERIALIZED (
             SELECT e.role, e.ip, e.kind, e.count, e.clients, e.first_ts, e.last_ts, e.example,
                    h.names, h.category, h.country
             FROM {evidence_from} e LEFT JOIN hosts h ON h.ip = e.ip
             WHERE e.ip IS NOT NULL AND (?1 IS NULL OR e.role = ?1)
               AND (?2 IS NULL OR h.category IS NULL
                    OR h.category IN (SELECT value FROM json_each(?2)))
               {search_sql}),
         r AS (
             SELECT role, ip,
                    row_number() OVER (PARTITION BY role ORDER BY sum(count) DESC, ip) AS rank,
                    count(*) OVER (PARTITION BY role) AS servers
             FROM e GROUP BY role, ip)
         SELECT e.role, e.ip, e.kind, e.count, e.clients, e.first_ts, e.last_ts, e.example,
                e.names, e.category, e.country, r.servers
         FROM e JOIN r ON r.role = e.role AND r.ip = e.ip
         WHERE r.rank <= ?3
         ORDER BY e.role, r.rank, e.count DESC, e.kind, e.example"
    ))?;
    let rows = stmt
        .query_map(
            rusqlite::params_from_iter(
                [
                    q.role.map_or(Value::Null, |r| Value::Text(r.to_owned())),
                    categories.map_or(Value::Null, Value::Text),
                    Value::Integer(i64::from(limit)),
                ]
                .into_iter()
                .chain(search_params),
            ),
            evidence_row,
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(collect_evidence(rows.into_iter()))
}

/// A signal of a server (`server_signals`, ADR-053): what deserves a check, apart from the
/// evidence of its role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignalEntry {
    pub role: String,
    pub ip: IpAddr,
    /// `dhcp_id_mismatch` or `dhcp_competing` (see `2800_servers_brokers.sql`).
    pub kind: String,
    pub count: u64,
    pub first_ts: i64,
    pub last_ts: i64,
    /// The other address of the signal (sender of the replies, competing server), with what
    /// `hosts` knows about it.
    pub other: Option<(IpAddr, EndpointInfo)>,
    pub host: EndpointInfo,
}

/// Signals read by [`signals`], and how many match the filters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Signals {
    /// By decreasing count, then role, address, kind and other address.
    pub entries: Vec<SignalEntry>,
    pub total: u64,
}

/// Largest number of signals read.
pub const MAX_SIGNALS: u32 = 200;

/// Signals of the servers of `role` (all roles when `None`) whose stored category is one of
/// `categories` (a server absent from `hosts` always passes, as in [`evidence`]), at most `limit`
/// (clamped to `1..=MAX_SIGNALS`). Rows whose address does not parse are skipped.
pub fn signals(
    conn: &Connection,
    role: Option<&str>,
    categories: Option<&[String]>,
    limit: u32,
) -> Result<Signals> {
    let limit = limit.clamp(1, MAX_SIGNALS);
    let categories = categories.map(serde_json::to_string).transpose()?;
    let relation = signal_relation(conn)?;
    let mut stmt = conn.prepare(&format!(
        "SELECT s.role, s.ip, s.kind, s.count, s.first_ts, s.last_ts, s.other,
                h.names, h.category, h.country, o.names, o.category, o.country,
                count(*) OVER () AS total
         FROM {relation} s
         LEFT JOIN hosts h ON h.ip = s.ip
         LEFT JOIN hosts o ON o.ip = s.other
         WHERE s.ip IS NOT NULL AND (?1 IS NULL OR s.role = ?1)
           AND (?2 IS NULL OR h.category IS NULL
                OR h.category IN (SELECT value FROM json_each(?2)))
         ORDER BY s.count DESC, s.role, s.ip, s.kind, s.other
         LIMIT ?3"
    ))?;
    let mut rows = stmt.query(params![role, categories, limit])?;
    let mut out = Signals::default();
    while let Some(r) = rows.next()? {
        out.total = unsigned(r.get(13)?).unwrap_or(0);
        let ip: String = r.get(1)?;
        let Ok(ip) = ip.parse::<IpAddr>() else {
            continue;
        };
        let other = r
            .get::<_, Option<String>>(6)?
            .and_then(|o| o.parse::<IpAddr>().ok())
            .map(|o| -> rusqlite::Result<_> {
                Ok((
                    o,
                    EndpointInfo {
                        names: json_strings(r.get(10)?, 10)?,
                        category: r.get(11)?,
                        country: r.get(12)?,
                    },
                ))
            })
            .transpose()?;
        out.entries.push(SignalEntry {
            role: r.get(0)?,
            ip,
            kind: r.get(2)?,
            count: unsigned(r.get(3)?).unwrap_or(0),
            first_ts: r.get::<_, Option<i64>>(4)?.unwrap_or(0),
            last_ts: r.get::<_, Option<i64>>(5)?.unwrap_or(0),
            other,
            host: EndpointInfo {
                names: json_strings(r.get(7)?, 7)?,
                category: r.get(8)?,
                country: r.get(9)?,
            },
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
