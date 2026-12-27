//! Risk rules: explicit, testable conditions over the tables of a session. Each rule has a stable
//! id, a fixed severity, a count query (every item that matches) and an evidence query (the first
//! [`MAX_EVIDENCE`] items, each tied to a frame or a flow of the capture). A rule never guesses:
//! its condition is written in SQL below and described in the appendix of the technical report
//! ([`crate::i18n`], `rule_logic`).
//!
//! Period (ADR-030): `?1` start, `?2` end (exclusive); point records by timestamp, folded items by
//! overlap. A rule whose table was not analyzed (session older than its analyzer) is skipped.

use netsift_store::Connection;
use netsift_store::query::table_analyzed;

use crate::Result;
use crate::collect::{Window, count, endpoint, label, text, unsigned};
use crate::model::{Evidence, Fact, FactKey, Finding, MAX_EVIDENCE, RuleId, Severity};

/// Failed TCP attempts to distinct `(host, port)` pairs from one source that make a scan.
pub const SCAN_MIN_TARGETS: u64 = 25;
/// Packets sent by the source in a failed attempt at most: the SYN and its retransmissions, or a
/// SYN and the RST of a half-open probe.
pub const SCAN_MAX_SENT: u64 = 3;
/// Packets sent back by the target at most: none, one RST, or one SYN-ACK left unanswered.
pub const SCAN_MAX_REPLIES: u64 = 1;

/// Extensions of programs and scripts that rule `smb-executable-write` looks for (lower case,
/// without the dot). Shortcuts (`lnk`) are left out: roaming profiles and folder redirection
/// write them all day.
pub const EXECUTABLE_EXTENSIONS: [&str; 17] = [
    "bat", "cmd", "com", "cpl", "dll", "exe", "hta", "jar", "js", "msi", "ps1", "psm1", "scr",
    "sh", "sys", "vbe", "vbs",
];

/// Characters at the end of a path in which rule `smb-executable-write` looks for the extension:
/// longer than any of [`EXECUTABLE_EXTENSIONS`] with its dot, and short enough to bound the cost
/// of the extraction (quadratic in the length of the text it reads).
pub const EXTENSION_TAIL: usize = 16;

type Eval = fn(&Connection, Window) -> Result<(u64, Vec<Evidence>)>;
type Tokens = fn(&Connection, Window) -> Result<u64>;

pub struct Rule {
    pub id: RuleId,
    pub severity: Severity,
    /// Tables read by the rule: it runs when the analyzer of at least one of them ran (a table
    /// created after the import is empty and counts nothing).
    pub tables: &'static [&'static str],
    eval: Eval,
    /// Items whose secret is an access token, for the rules that tell them apart.
    tokens: Option<Tokens>,
}

impl Rule {
    /// Count and evidence of the rule for the period.
    pub fn run(&self, conn: &Connection, w: Window) -> Result<(u64, Vec<Evidence>)> {
        (self.eval)(conn, w)
    }
}

/// Every rule, in the order of the appendix.
pub static RULES: &[Rule] = &[
    Rule {
        id: RuleId::CleartextCredentials,
        severity: Severity::High,
        tables: &["credentials"],
        eval: cleartext_credentials,
        tokens: Some(cleartext_tokens),
    },
    Rule {
        id: RuleId::CrackableHashes,
        severity: Severity::Medium,
        tables: &["credentials"],
        eval: crackable_hashes,
        tokens: None,
    },
    Rule {
        id: RuleId::CleartextRemoteAccess,
        severity: Severity::Medium,
        tables: &["telnet_sessions", "ftp_sessions", "mq_connections"],
        eval: cleartext_remote_access,
        tokens: None,
    },
    Rule {
        id: RuleId::ObsoleteTls,
        severity: Severity::Medium,
        tables: &["tls_sessions"],
        eval: obsolete_tls,
        tokens: None,
    },
    Rule {
        id: RuleId::WeakCipher,
        severity: Severity::Medium,
        tables: &["tls_sessions"],
        eval: weak_cipher,
        tokens: None,
    },
    Rule {
        id: RuleId::CertificateIssues,
        severity: Severity::Low,
        tables: &["tls_sessions"],
        eval: certificate_issues,
        tokens: None,
    },
    Rule {
        id: RuleId::PortScan,
        severity: Severity::High,
        tables: &["flows"],
        eval: port_scan,
        tokens: None,
    },
    Rule {
        id: RuleId::SipScanner,
        severity: Severity::Medium,
        tables: &["sip_messages"],
        eval: sip_scanner,
        tokens: None,
    },
    Rule {
        id: RuleId::UnusualPort,
        severity: Severity::Low,
        tables: &["open_ports"],
        eval: unusual_port,
        tokens: None,
    },
    Rule {
        id: RuleId::MqttNoAuth,
        severity: Severity::Medium,
        tables: &["mqtt_connections"],
        eval: mqtt_no_auth,
        tokens: None,
    },
    Rule {
        id: RuleId::MqttSnPublic,
        severity: Severity::Medium,
        tables: &["mqttsn_sessions"],
        eval: mqtt_sn_public,
        tokens: None,
    },
    Rule {
        id: RuleId::IbmMqSystemChannel,
        severity: Severity::Medium,
        tables: &["mq_connections"],
        eval: ibm_mq_system_channel,
        tokens: None,
    },
    Rule {
        id: RuleId::MisleadingDocument,
        severity: Severity::Medium,
        tables: &["documents"],
        eval: misleading_document,
        tokens: None,
    },
    Rule {
        id: RuleId::Smb1,
        severity: Severity::Medium,
        tables: &["smb_sessions"],
        eval: smb1,
        tokens: None,
    },
    Rule {
        id: RuleId::SmbExecutableWrite,
        severity: Severity::Medium,
        tables: &["smb_files"],
        eval: smb_executable_write,
        tokens: None,
    },
    Rule {
        id: RuleId::ArpConflict,
        severity: Severity::Medium,
        tables: &["arp_bindings"],
        eval: arp_conflict,
        tokens: None,
    },
];

/// Runs every rule; findings with at least one item, most severe first, then by count.
pub fn evaluate(conn: &Connection, w: Window) -> Result<Vec<Finding>> {
    let mut out = Vec::new();
    for rule in RULES {
        let mut analyzed = false;
        for table in rule.tables {
            analyzed |= table_analyzed(conn, table)?;
        }
        if !analyzed {
            continue;
        }
        let (total, evidence) = (rule.eval)(conn, w)?;
        if total > 0 {
            let tokens = match rule.tokens {
                Some(tokens) => tokens(conn, w)?,
                None => 0,
            };
            out.push(Finding {
                rule: rule.id,
                severity: rule.severity,
                total,
                tokens,
                evidence,
            });
        }
    }
    out.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then(b.total.cmp(&a.total))
            .then(a.rule.cmp(&b.rule))
    });
    Ok(out)
}

/// Severity of a rule.
pub fn severity(id: RuleId) -> Severity {
    RULES
        .iter()
        .find(|r| r.id == id)
        .map_or(Severity::Low, |r| r.severity)
}

/// Rows of an evidence query (it carries its own `ORDER BY`; the limit is added here).
fn evidence(
    conn: &Connection,
    sql: &str,
    w: Window,
    map: impl Fn(&rusqlite::Row<'_>) -> rusqlite::Result<Evidence>,
) -> Result<Vec<Evidence>> {
    crate::collect::rows(conn, &format!("{sql} LIMIT {MAX_EVIDENCE}"), w, map)
}

fn fact(key: FactKey, value: Option<String>) -> Option<Fact> {
    value
        .filter(|v| !v.is_empty())
        .map(|value| Fact { key, value })
}

fn facts(list: impl IntoIterator<Item = Option<Fact>>) -> Vec<Fact> {
    list.into_iter().flatten().collect()
}

fn flow_of(row: &rusqlite::Row<'_>, i: usize) -> rusqlite::Result<Option<u64>> {
    Ok(row.get::<_, Option<i64>>(i)?.map(unsigned))
}

/// `ip:port` of two columns, `None` when the address is absent.
fn end(row: &rusqlite::Row<'_>, ip: usize, port: usize) -> rusqlite::Result<Option<String>> {
    let addr = label(row, ip)?;
    Ok((!addr.is_empty()).then(|| endpoint(&addr, row.get(port).ok().flatten())))
}

// ---------------------------------------------------------------------------------------------
// Credentials

const CREDENTIAL_COLUMNS: &str = "flow_id, first_ts, client_ip, client_port, server_ip, \
     server_port, protocol, kind, username";

fn credential_rule(conn: &Connection, w: Window, state: &str) -> Result<(u64, Vec<Evidence>)> {
    let filter = format!("secret_state = '{state}' AND first_ts < ?2 AND last_ts >= ?1");
    let total = count(
        conn,
        &format!("SELECT count(*) FROM credentials WHERE {filter}"),
        w,
    )?;
    let ev = evidence(
        conn,
        &format!(
            "SELECT {CREDENTIAL_COLUMNS} FROM credentials WHERE {filter} ORDER BY first_ts, id"
        ),
        w,
        |r| {
            Ok(Evidence {
                frame: None,
                flow: flow_of(r, 0)?,
                ts_ns: r.get(1)?,
                source: end(r, 2, 3)?,
                target: end(r, 4, 5)?,
                facts: facts([
                    fact(FactKey::Protocol, text(r, 6)?),
                    fact(FactKey::Kind, text(r, 7)?),
                    fact(FactKey::User, text(r, 8)?),
                ]),
            })
        },
    )?;
    Ok((total, ev))
}

fn cleartext_credentials(conn: &Connection, w: Window) -> Result<(u64, Vec<Evidence>)> {
    credential_rule(conn, w, "plaintext")
}

/// Plain-text credentials whose secret is an access token (SIP bearer, OAuth, MQTT user name):
/// the SIP analyzer only reads unencrypted SIP (UDP, TCP, WebSocket), and the others unencrypted
/// HTTP or MQTT, so each one crossed the network in clear.
fn cleartext_tokens(conn: &Connection, w: Window) -> Result<u64> {
    count(
        conn,
        &format!(
            "SELECT count(*) FROM credentials WHERE secret_state = 'plaintext' AND {} \
             AND first_ts < ?2 AND last_ts >= ?1",
            crate::collect::credentials::token_secret()
        ),
        w,
    )
}

fn crackable_hashes(conn: &Connection, w: Window) -> Result<(u64, Vec<Evidence>)> {
    credential_rule(conn, w, "recoverable")
}

/// Telnet sessions, FTP sessions that never switched to TLS, and IBM MQ connections read in clear
/// (the analyzer only reads unencrypted connections: the TLS sessions of IBM MQ are in
/// `tls_sessions`).
fn cleartext_remote_access(conn: &Connection, w: Window) -> Result<(u64, Vec<Evidence>)> {
    let total = count(
        conn,
        "SELECT (SELECT count(*) FROM telnet_sessions WHERE first_ts < ?2 AND last_ts >= ?1) \
              + (SELECT count(*) FROM ftp_sessions WHERE tls = 0 AND first_ts < ?2 AND last_ts >= ?1) \
              + (SELECT count(*) FROM mq_connections WHERE first_ts < ?2 AND last_ts >= ?1)",
        w,
    )?;
    let ev = evidence(
        conn,
        "SELECT flow_id, first_ts, client_ip, client_port, server_ip, server_port, 'telnet', \
                username, login, NULL FROM telnet_sessions WHERE first_ts < ?2 AND last_ts >= ?1 \
         UNION ALL \
         SELECT flow_id, first_ts, client_ip, client_port, server_ip, server_port, 'ftp', \
                username, login, NULL FROM ftp_sessions WHERE tls = 0 AND first_ts < ?2 AND last_ts >= ?1 \
         UNION ALL \
         SELECT flow_id, first_ts, client_ip, client_port, server_ip, server_port, 'ibm-mq', \
                coalesce(long_user_id, user_id), login, channel FROM mq_connections \
         WHERE first_ts < ?2 AND last_ts >= ?1 \
         ORDER BY 2, 1",
        w,
        |r| {
            Ok(Evidence {
                frame: None,
                flow: flow_of(r, 0)?,
                ts_ns: r.get(1)?,
                source: end(r, 2, 3)?,
                target: end(r, 4, 5)?,
                facts: facts([
                    fact(FactKey::Protocol, text(r, 6)?),
                    fact(FactKey::User, text(r, 7)?),
                    fact(FactKey::Login, text(r, 8)?),
                    fact(FactKey::Channel, text(r, 9)?),
                ]),
            })
        },
    )?;
    Ok((total, ev))
}

// ---------------------------------------------------------------------------------------------
// TLS

/// Sessions of an obsolete version (`tls_sessions`): below TLS 1.2, or DTLS 1.0 (`0xfeff`).
pub const OBSOLETE_TLS: &str = "version IS NOT NULL AND (version < 771 OR version = 65279)";

/// Label of a TLS protocol version number.
pub fn tls_version(v: i64) -> String {
    match v {
        0x0304 => "TLS 1.3".to_owned(),
        0x0303 => "TLS 1.2".to_owned(),
        0x0302 => "TLS 1.1".to_owned(),
        0x0301 => "TLS 1.0".to_owned(),
        0x0300 => "SSL 3.0".to_owned(),
        0x0002 => "SSL 2.0".to_owned(),
        0xfefc => "DTLS 1.3".to_owned(),
        0xfefd => "DTLS 1.2".to_owned(),
        0xfeff => "DTLS 1.0".to_owned(),
        other => format!("0x{other:04x}"),
    }
}

/// Labels of the bits of `tls_sessions.cert_issues` (`netsift_store::tls::cert_issue`).
pub fn cert_issues(bits: i64) -> String {
    use netsift_store::tls::cert_issue as ci;
    let bits = u32::try_from(bits).unwrap_or(0);
    let mut out = Vec::new();
    for (bit, name) in [
        (ci::EXPIRED, "expired"),
        (ci::NOT_YET_VALID, "not-yet-valid"),
        (ci::SELF_SIGNED, "self-signed"),
        (ci::WEAK_KEY, "weak-key"),
    ] {
        if bits & bit != 0 {
            out.push(name);
        }
    }
    out.join(", ")
}

fn tls_rule(
    conn: &Connection,
    w: Window,
    condition: &str,
    extra: impl Fn(&rusqlite::Row<'_>) -> rusqlite::Result<Option<Fact>>,
) -> Result<(u64, Vec<Evidence>)> {
    let filter = format!("{condition} AND ts >= ?1 AND ts < ?2");
    let total = count(
        conn,
        &format!("SELECT count(*) FROM tls_sessions WHERE {filter}"),
        w,
    )?;
    let ev = evidence(
        conn,
        &format!(
            "SELECT coalesce(flow_id, id), ts, client_ip, client_port, server_ip, server_port, sni, \
             version, cipher_name, cipher_weak, cert_issues FROM tls_sessions WHERE {filter} \
             ORDER BY ts, id"
        ),
        w,
        |r| {
            Ok(Evidence {
                frame: None,
                flow: flow_of(r, 0)?,
                ts_ns: r.get(1)?,
                source: end(r, 2, 3)?,
                target: end(r, 4, 5)?,
                facts: facts([fact(FactKey::ServerName, text(r, 6)?), extra(r)?]),
            })
        },
    )?;
    Ok((total, ev))
}

/// Negotiated version below TLS 1.2 (TLS 1.0, 1.1, SSL 3.0, SSL 2.0) or DTLS 1.0 (RFC 8996).
fn obsolete_tls(conn: &Connection, w: Window) -> Result<(u64, Vec<Evidence>)> {
    tls_rule(conn, w, OBSOLETE_TLS, |r| {
        Ok(fact(
            FactKey::Version,
            r.get::<_, Option<i64>>(7)?.map(tls_version),
        ))
    })
}

/// Negotiated cipher suite flagged weak by the TLS analyzer (RC4, 3DES, NULL, export...).
fn weak_cipher(conn: &Connection, w: Window) -> Result<(u64, Vec<Evidence>)> {
    tls_rule(conn, w, "cipher_weak IS NOT NULL", |r| {
        let name = text(r, 8)?.unwrap_or_default();
        let weak = text(r, 9)?.unwrap_or_default();
        Ok(fact(FactKey::Cipher, Some(format!("{name} ({weak})"))))
    })
}

/// A certificate of the chain expired, not yet valid, self-signed or with a short key.
fn certificate_issues(conn: &Connection, w: Window) -> Result<(u64, Vec<Evidence>)> {
    tls_rule(conn, w, "cert_issues <> 0", |r| {
        Ok(fact(FactKey::Issues, Some(cert_issues(r.get(10)?))))
    })
}

// ---------------------------------------------------------------------------------------------
// Scans and exposed services

/// Sources of at least [`SCAN_MIN_TARGETS`] failed TCP attempts to distinct `(host, port)` pairs. A
/// failed attempt: a TCP flow left in state `syn_sent` or `reset` with at most [`SCAN_MAX_SENT`]
/// packets from the source and [`SCAN_MAX_REPLIES`] from the target, so no data was exchanged.
///
/// One scan of the flows, read in table order (`NOT INDEXED`: grouping through the index of the
/// source address costs one table lookup per flow, 30 times slower on 850 000 flows); every source
/// is counted and the [`MAX_EVIDENCE`] with the most attempts are kept.
fn port_scan(conn: &Connection, w: Window) -> Result<(u64, Vec<Evidence>)> {
    let grouped = format!(
        "SELECT src_ip, count(*), count(DISTINCT dst_ip), count(DISTINCT dst_port), \
                min(first_ts), min(id) \
         FROM flows NOT INDEXED WHERE transport = 6 AND tcp_state IN ('syn_sent', 'reset') \
           AND packets_fwd <= {SCAN_MAX_SENT} AND packets_rev <= {SCAN_MAX_REPLIES} \
           AND first_ts < ?2 AND last_ts >= ?1 \
         GROUP BY src_ip HAVING count(DISTINCT dst_ip || ' ' || dst_port) >= {SCAN_MIN_TARGETS}"
    );
    let mut total = 0u64;
    let mut kept: Vec<(u64, Evidence)> = Vec::new();
    crate::collect::for_each(conn, &grouped, w, |r| {
        total += 1;
        let attempts = unsigned(r.get(1)?);
        let evidence = Evidence {
            frame: None,
            flow: flow_of(r, 5)?,
            ts_ns: r.get(4)?,
            source: Some(label(r, 0)?),
            target: None,
            facts: facts([
                fact(FactKey::Attempts, Some(label(r, 1)?)),
                fact(FactKey::Hosts, Some(label(r, 2)?)),
                fact(FactKey::Ports, Some(label(r, 3)?)),
            ]),
        };
        kept.push((attempts, evidence));
        kept.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.source.cmp(&b.1.source)));
        kept.truncate(MAX_EVIDENCE);
        Ok(())
    })?;
    Ok((total, kept.into_iter().map(|(_, e)| e).collect()))
}

/// SIP messages whose user agent names a scanning tool (`sip_messages.scanner`), per source.
fn sip_scanner(conn: &Connection, w: Window) -> Result<(u64, Vec<Evidence>)> {
    let grouped = "SELECT src_ip, scanner, count(*) AS n, min(ts) AS first, min(flow_id) AS flow \
                   FROM sip_messages WHERE scanner IS NOT NULL AND ts >= ?1 AND ts < ?2 \
                   GROUP BY src_ip, scanner";
    let total = count(conn, &format!("SELECT count(*) FROM ({grouped})"), w)?;
    let ev = evidence(
        conn,
        &format!("SELECT * FROM ({grouped}) ORDER BY n DESC, src_ip, scanner"),
        w,
        |r| {
            Ok(Evidence {
                frame: None,
                flow: flow_of(r, 4)?,
                ts_ns: r.get(3)?,
                source: Some(label(r, 0)?),
                target: None,
                facts: facts([
                    fact(FactKey::Tool, text(r, 1)?),
                    fact(FactKey::Attempts, Some(label(r, 2)?)),
                ]),
            })
        },
    )?;
    Ok((total, ev))
}

/// Standard ports of the services recognized by their content (`open_ports.detected`); TLS runs
/// on too many ports to be judged.
const STANDARD_PORTS: &str = "(detected = 'tls' \
     OR (detected = 'ssh' AND port IN (22, 830)) \
     OR (detected = 'ftp' AND port IN (21, 990, 2121)) \
     OR (detected = 'smtp' AND port IN (25, 465, 587, 2525)) \
     OR (detected = 'pop3' AND port IN (110, 995)) \
     OR (detected = 'imap' AND port IN (143, 993)) \
     OR (detected = 'vnc' AND port BETWEEN 5900 AND 5909) \
     OR (detected = 'smb' AND port IN (139, 445)) \
     OR (detected = 'http' AND port IN (80, 81, 591, 631, 2375, 3000, 3128, 5000, 5601, 5985, 8000, \
                                        8001, 8008, 8080, 8081, 8083, 8088, 8180, 8888, 9000, 9001, 9090, 9200)) \
     OR (detected = 'rtsp' AND port IN (554, 8554)) \
     OR (detected = 'mqtt' AND port = 1883) \
     OR (detected = 'ibm-mq' AND port = 1414))";

/// A service recognized by its content on a port that is not its standard one.
fn unusual_port(conn: &Connection, w: Window) -> Result<(u64, Vec<Evidence>)> {
    let filter = format!(
        "detected IS NOT NULL AND NOT {STANDARD_PORTS} AND first_ts < ?2 AND last_ts >= ?1"
    );
    let total = count(
        conn,
        &format!("SELECT count(*) FROM open_ports WHERE {filter}"),
        w,
    )?;
    let ev = evidence(
        conn,
        &format!(
            "SELECT ip, port, transport, detected, first_ts, \
                    (SELECT min(f.id) FROM flows f WHERE f.dst_ip = o.ip AND f.dst_port = o.port \
                     AND f.transport = o.transport) \
             FROM open_ports o WHERE {filter} ORDER BY first_ts, ip, port"
        ),
        w,
        |r| {
            Ok(Evidence {
                frame: None,
                flow: flow_of(r, 5)?,
                ts_ns: r.get(4)?,
                source: None,
                target: end(r, 0, 1)?,
                facts: facts([
                    fact(FactKey::Service, text(r, 3)?),
                    fact(
                        FactKey::Protocol,
                        Some(crate::collect::transport_name(r.get(2)?)),
                    ),
                ]),
            })
        },
    )?;
    Ok((total, ev))
}

/// MQTT connections accepted by the broker without any credential (`auth = 'none'`).
fn mqtt_no_auth(conn: &Connection, w: Window) -> Result<(u64, Vec<Evidence>)> {
    let filter = "auth = 'none' AND login = 'accepted' AND first_ts < ?2 AND last_ts >= ?1";
    let total = count(
        conn,
        &format!("SELECT count(*) FROM mqtt_connections WHERE {filter}"),
        w,
    )?;
    let ev = evidence(
        conn,
        &format!(
            "SELECT flow_id, first_ts, client_ip, client_port, server_ip, server_port, client_id, \
                    transport FROM mqtt_connections WHERE {filter} ORDER BY first_ts, flow_id"
        ),
        w,
        |r| {
            Ok(Evidence {
                frame: None,
                flow: flow_of(r, 0)?,
                ts_ns: r.get(1)?,
                source: end(r, 2, 3)?,
                target: end(r, 4, 5)?,
                facts: facts([
                    fact(FactKey::ClientId, text(r, 6)?),
                    fact(FactKey::Protocol, text(r, 7)?),
                ]),
            })
        },
    )?;
    Ok((total, ev))
}

/// MQTT-SN sessions whose gateway or client has a public address (`hosts.category`): the protocol
/// has neither authentication nor encryption. The proof is the frame that opened the session.
fn mqtt_sn_public(conn: &Connection, w: Window) -> Result<(u64, Vec<Evidence>)> {
    let filter = "(gateway_ip IN (SELECT ip FROM hosts WHERE category = 'public') \
                  OR client_ip IN (SELECT ip FROM hosts WHERE category = 'public')) \
                  AND first_ts < ?2 AND last_ts >= ?1";
    let total = count(
        conn,
        &format!("SELECT count(*) FROM mqttsn_sessions WHERE {filter}"),
        w,
    )?;
    let ev = evidence(
        conn,
        &format!(
            "SELECT id, first_ts, client_ip, client_port, gateway_ip, gateway_port, client_id, \
                    node_id FROM mqttsn_sessions WHERE {filter} ORDER BY first_ts, id"
        ),
        w,
        |r| {
            Ok(Evidence {
                frame: flow_of(r, 0)?,
                flow: None,
                ts_ns: r.get(1)?,
                source: end(r, 2, 3)?,
                target: end(r, 4, 5)?,
                facts: facts([fact(FactKey::ClientId, text(r, 6)?)]),
            })
        },
    )?;
    Ok((total, ev))
}

/// IBM MQ connections on a predefined `SYSTEM.*` channel (default or administration channel) that
/// the queue manager did not reject.
fn ibm_mq_system_channel(conn: &Connection, w: Window) -> Result<(u64, Vec<Evidence>)> {
    let filter = "upper(channel) LIKE 'SYSTEM.%' AND (login IS NULL OR login <> 'rejected') \
                  AND first_ts < ?2 AND last_ts >= ?1";
    let total = count(
        conn,
        &format!("SELECT count(*) FROM mq_connections WHERE {filter}"),
        w,
    )?;
    let ev = evidence(
        conn,
        &format!(
            "SELECT flow_id, first_ts, client_ip, client_port, server_ip, server_port, channel, \
                    coalesce(qmgr, qmgr_requested), coalesce(long_user_id, user_id) \
             FROM mq_connections WHERE {filter} ORDER BY first_ts, flow_id"
        ),
        w,
        |r| {
            Ok(Evidence {
                frame: None,
                flow: flow_of(r, 0)?,
                ts_ns: r.get(1)?,
                source: end(r, 2, 3)?,
                target: end(r, 4, 5)?,
                facts: facts([
                    fact(FactKey::Channel, text(r, 6)?),
                    fact(FactKey::QueueManager, text(r, 7)?),
                    fact(FactKey::User, text(r, 8)?),
                ]),
            })
        },
    )?;
    Ok((total, ev))
}

/// Documents whose name (extension) and content disagree (`objects.mismatch`, ADR-039).
fn misleading_document(conn: &Connection, w: Window) -> Result<(u64, Vec<Evidence>)> {
    let filter = "mismatch <> 0 AND first_ts < ?2 AND last_ts >= ?1";
    let total = count(
        conn,
        &format!("SELECT count(*) FROM documents WHERE {filter}"),
        w,
    )?;
    let ev = evidence(
        conn,
        &format!(
            "SELECT flow_id, first_ts, client_ip, server_ip, server_port, uri, format, \
                    declared_type, source FROM documents WHERE {filter} ORDER BY first_ts, id"
        ),
        w,
        |r| {
            let uri = label(r, 5)?;
            let path = uri.split(['?', '#']).next().unwrap_or_default();
            let name = path
                .rsplit(['/', '\\'])
                .find(|s| !s.is_empty())
                .map(crate::model::bounded);
            Ok(Evidence {
                frame: None,
                flow: flow_of(r, 0)?,
                ts_ns: r.get(1)?,
                source: text(r, 2)?,
                target: end(r, 3, 4)?,
                facts: facts([
                    fact(FactKey::File, name),
                    fact(FactKey::Format, text(r, 6)?),
                    fact(FactKey::DeclaredType, text(r, 7)?),
                    fact(FactKey::Protocol, text(r, 8)?),
                ]),
            })
        },
    )?;
    Ok((total, ev))
}

/// SMB sessions that negotiated SMB1.
fn smb1(conn: &Connection, w: Window) -> Result<(u64, Vec<Evidence>)> {
    let filter = "protocol = 'smb1' AND first_ts < ?2 AND last_ts >= ?1";
    let total = count(
        conn,
        &format!("SELECT count(*) FROM smb_sessions WHERE {filter}"),
        w,
    )?;
    let ev = evidence(
        conn,
        &format!(
            "SELECT flow_id, first_ts, client_ip, client_port, server_ip, server_port, dialect \
             FROM smb_sessions WHERE {filter} ORDER BY first_ts, flow_id"
        ),
        w,
        |r| {
            Ok(Evidence {
                frame: None,
                flow: flow_of(r, 0)?,
                ts_ns: r.get(1)?,
                source: end(r, 2, 3)?,
                target: end(r, 4, 5)?,
                facts: facts([fact(FactKey::Dialect, text(r, 6)?)]),
            })
        },
    )?;
    Ok((total, ev))
}

/// Condition of rule `smb-executable-write` on `smb_files`: a write the server did not refuse,
/// of a program or script (by the extension of its name or by its content), or to an
/// administrative share (`\\server\ADMIN$`, `\\server\C$`).
fn smb_executable_filter() -> String {
    let extensions = EXECUTABLE_EXTENSIONS
        .iter()
        .map(|e| format!("'{e}'"))
        .collect::<Vec<_>>()
        .join(", ");
    // The extension is what follows the last dot of the end of the path: `rtrim` with every
    // other character of that end strips it back to the dot (one pass per row instead of one
    // `LIKE` per extension, on at most EXTENSION_TAIL characters whatever the length of the path).
    // GLOB: `\\` and `$` are literal, `[A-Za-z]` one drive letter.
    let tail = format!("substr(path, -{EXTENSION_TAIL})");
    format!(
        "direction = 'write' AND status <> 'failed' \
         AND ((instr({tail}, '.') > 0 \
               AND lower(replace({tail}, rtrim({tail}, replace({tail}, '.', '')), '')) \
                   IN ({extensions})) \
         OR mime IN ('application/vnd.microsoft.portable-executable', 'application/x-elf', \
                     'application/x-mach-binary') \
         OR upper(share) GLOB '*\\ADMIN$' OR share GLOB '*\\[A-Za-z]$') \
         AND ts >= ?1 AND ts < ?2"
    )
}

/// Programs and scripts written over SMB, and files written to administrative shares.
fn smb_executable_write(conn: &Connection, w: Window) -> Result<(u64, Vec<Evidence>)> {
    let filter = smb_executable_filter();
    let total = count(
        conn,
        &format!("SELECT count(*) FROM smb_files WHERE {filter}"),
        w,
    )?;
    let ev = evidence(
        conn,
        &format!(
            "SELECT flow_id, ts, client_ip, client_port, server_ip, server_port, share, path, mime \
             FROM smb_files WHERE {filter} ORDER BY ts, id"
        ),
        w,
        |r| {
            Ok(Evidence {
                frame: None,
                flow: flow_of(r, 0)?,
                ts_ns: r.get(1)?,
                source: end(r, 2, 3)?,
                target: end(r, 4, 5)?,
                facts: facts([
                    fact(FactKey::Share, text(r, 6)?),
                    fact(FactKey::File, text(r, 7)?),
                    fact(FactKey::Format, text(r, 8)?),
                ]),
            })
        },
    )?;
    Ok((total, ev))
}

/// IPv4 addresses claimed by several MAC addresses in ARP (bindings that overlap the period).
fn arp_conflict(conn: &Connection, w: Window) -> Result<(u64, Vec<Evidence>)> {
    let grouped = "SELECT ip, group_concat(DISTINCT mac) AS macs, min(first_ts) AS first \
                   FROM arp_bindings WHERE first_ts < ?2 AND last_ts >= ?1 \
                   GROUP BY ip HAVING count(DISTINCT mac) > 1";
    let total = count(conn, &format!("SELECT count(*) FROM ({grouped})"), w)?;
    let ev = evidence(
        conn,
        &format!(
            "SELECT g.ip, g.macs, g.first, \
                    (SELECT min(m.frame) FROM arp_messages m WHERE m.sender_ip = g.ip \
                     AND m.ts >= ?1 AND m.ts < ?2) \
             FROM ({grouped}) g ORDER BY g.first, g.ip"
        ),
        w,
        |r| {
            Ok(Evidence {
                frame: flow_of(r, 3)?,
                flow: None,
                ts_ns: r.get(2)?,
                source: None,
                target: Some(label(r, 0)?),
                facts: facts([fact(
                    FactKey::Mac,
                    text(r, 1)?.map(|m| m.replace(',', ", ")),
                )]),
            })
        },
    )?;
    Ok((total, ev))
}

#[cfg(test)]
mod tests;
