//! Protocol sections, declared as data: for each module, the table that tells whether its analyzer
//! ran on the session, its figures (one integer each) and its top lists (`label, count` grouped).
//!
//! Period placeholders: `?1` start (inclusive), `?2` end (exclusive). Point records by their
//! timestamp (`ts >= ?1 AND ts < ?2`), folded items by overlap (`first_ts < ?2 AND last_ts >= ?1`).
//! A top list query ends with its `GROUP BY`: [`super::top`] sorts and bounds it.

use netsift_store::Connection;
use netsift_store::query::table_analyzed;

use super::{Window, count, top};
use crate::Result;
use crate::model::{ListKey, Metric, MetricKey, Module, ModuleData, Observed, TopList};

/// TLS sessions of MQTT: the expression of the partial index `tls_sessions_mqtt`
/// (`1601_mqtt_tls.sql`), repeated as is so that SQLite reads through it.
macro_rules! mqtt_tls {
    () => {
        "(server_port = 8883 OR alpn IN ('mqtt', 'x-amzn-mqtt-ca') \
         OR instr(alpn_offered, '\"mqtt\"') > 0 OR instr(alpn_offered, '\"x-amzn-mqtt-ca\"') > 0)"
    };
}

/// TLS sessions of IBM MQ: the expression of the partial index `tls_sessions_ibm_mq`
/// (`1901_ibm_mq_tls.sql`).
macro_rules! ibm_mq_tls {
    () => {
        "(server_port = 1414 OR mq_channel IS NOT NULL)"
    };
}

/// `ip:port` of the server of a TLS session (`[ip]:port` for IPv6).
macro_rules! server_endpoint {
    () => {
        "CASE WHEN instr(server_ip, ':') > 0 THEN '[' || server_ip || ']' ELSE server_ip END \
         || ':' || server_port"
    };
}

pub struct Spec {
    pub module: Module,
    /// Main table: absent or added after the import means "not analyzed" (ADR-013).
    pub table: &'static str,
    pub metrics: &'static [(MetricKey, &'static str)],
    pub lists: &'static [(ListKey, &'static str)],
}

/// Every protocol section, in document order (sections, then modules within a section).
pub static SPECS: &[Spec] = &[
    Spec {
        module: Module::Dns,
        table: "dns_messages",
        metrics: &[
            (
                MetricKey::DnsMessages,
                "SELECT count(*) FROM dns_messages WHERE ts >= ?1 AND ts < ?2",
            ),
            (
                MetricKey::DnsNames,
                "SELECT count(DISTINCT lower(qname)) FROM dns_messages \
                 WHERE qname <> '' AND ts >= ?1 AND ts < ?2",
            ),
            (
                MetricKey::DnsErrors,
                "SELECT count(*) FROM dns_messages WHERE rcode IS NOT NULL \
                 AND rcode NOT IN ('NOERROR', 'timeout') AND ts >= ?1 AND ts < ?2",
            ),
            (
                MetricKey::DnsUnanswered,
                "SELECT count(*) FROM dns_messages WHERE rcode = 'timeout' AND ts >= ?1 AND ts < ?2",
            ),
        ],
        lists: &[
            (
                ListKey::DnsNames,
                "SELECT lower(qname), count(*) FROM dns_messages \
                 WHERE qname <> '' AND ts >= ?1 AND ts < ?2 GROUP BY 1",
            ),
            (
                ListKey::DnsServers,
                // Read in table order: through the responder index, one lookup per message.
                "SELECT coalesce(responder_ip, server_ip), count(*) FROM dns_messages NOT INDEXED \
                 WHERE proto = 'dns' AND ts >= ?1 AND ts < ?2 GROUP BY 1",
            ),
            (
                ListKey::DnsCodes,
                "SELECT coalesce(rcode, ''), count(*) FROM dns_messages \
                 WHERE ts >= ?1 AND ts < ?2 GROUP BY 1",
            ),
        ],
    },
    Spec {
        module: Module::Http,
        table: "http_transactions",
        metrics: &[
            (
                MetricKey::HttpTransactions,
                "SELECT count(*) FROM http_transactions WHERE ts >= ?1 AND ts < ?2",
            ),
            (
                MetricKey::HttpHosts,
                "SELECT count(DISTINCT lower(host)) FROM http_transactions \
                 WHERE host IS NOT NULL AND ts >= ?1 AND ts < ?2",
            ),
            (
                MetricKey::HttpClientErrors,
                "SELECT count(*) FROM http_transactions WHERE status_class = '4xx' \
                 AND ts >= ?1 AND ts < ?2",
            ),
            (
                MetricKey::HttpServerErrors,
                "SELECT count(*) FROM http_transactions WHERE status_class = '5xx' \
                 AND ts >= ?1 AND ts < ?2",
            ),
        ],
        lists: &[
            (
                ListKey::HttpHosts,
                "SELECT lower(host), count(*) FROM http_transactions \
                 WHERE host IS NOT NULL AND ts >= ?1 AND ts < ?2 GROUP BY 1",
            ),
            (
                ListKey::HttpUserAgents,
                "SELECT user_agent, count(*) FROM http_transactions \
                 WHERE user_agent IS NOT NULL AND ts >= ?1 AND ts < ?2 GROUP BY 1",
            ),
            (
                ListKey::HttpStatus,
                "SELECT coalesce(CAST(status AS TEXT), ''), count(*) FROM http_transactions \
                 WHERE ts >= ?1 AND ts < ?2 GROUP BY 1",
            ),
        ],
    },
    Spec {
        module: Module::Tls,
        table: "tls_sessions",
        metrics: &[
            (
                MetricKey::TlsSessions,
                "SELECT count(*) FROM tls_sessions WHERE ts >= ?1 AND ts < ?2",
            ),
            (
                MetricKey::TlsServerNames,
                "SELECT count(DISTINCT lower(sni)) FROM tls_sessions \
                 WHERE sni IS NOT NULL AND ts >= ?1 AND ts < ?2",
            ),
            (
                MetricKey::TlsObsolete,
                "SELECT count(*) FROM tls_sessions WHERE version IS NOT NULL \
                 AND (version < 771 OR version = 65279) AND ts >= ?1 AND ts < ?2",
            ),
            (
                MetricKey::TlsWeakCiphers,
                "SELECT count(*) FROM tls_sessions WHERE cipher_weak IS NOT NULL \
                 AND ts >= ?1 AND ts < ?2",
            ),
            (
                MetricKey::TlsCertificateIssues,
                "SELECT count(*) FROM tls_sessions WHERE cert_issues <> 0 AND ts >= ?1 AND ts < ?2",
            ),
        ],
        lists: &[
            (
                ListKey::TlsVersions,
                "SELECT CASE version WHEN 772 THEN 'TLS 1.3' WHEN 771 THEN 'TLS 1.2' \
                 WHEN 770 THEN 'TLS 1.1' WHEN 769 THEN 'TLS 1.0' WHEN 768 THEN 'SSL 3.0' \
                 WHEN 2 THEN 'SSL 2.0' WHEN 65276 THEN 'DTLS 1.3' WHEN 65277 THEN 'DTLS 1.2' \
                 WHEN 65279 THEN 'DTLS 1.0' WHEN 0 THEN '' ELSE coalesce(printf('0x%04x', version), '') END, count(*) \
                 FROM tls_sessions WHERE ts >= ?1 AND ts < ?2 GROUP BY 1",
            ),
            (
                ListKey::TlsServerNames,
                "SELECT lower(sni), count(*) FROM tls_sessions \
                 WHERE sni IS NOT NULL AND ts >= ?1 AND ts < ?2 GROUP BY 1",
            ),
        ],
    },
    Spec {
        module: Module::Smb,
        table: "smb_sessions",
        metrics: &[
            (
                MetricKey::SmbSessions,
                "SELECT count(*) FROM smb_sessions WHERE first_ts < ?2 AND last_ts >= ?1",
            ),
            (
                MetricKey::SmbAccounts,
                "SELECT count(DISTINCT lower(coalesce(domain, '') || '\\' || account)) \
                 FROM smb_sessions WHERE account IS NOT NULL AND first_ts < ?2 AND last_ts >= ?1",
            ),
            (
                MetricKey::SmbUnsigned,
                "SELECT count(*) FROM smb_sessions WHERE signing = 'disabled' \
                 AND first_ts < ?2 AND last_ts >= ?1",
            ),
            (
                MetricKey::SmbAnnouncements,
                "SELECT count(*) FROM smb_announces WHERE first_ts < ?2 AND last_ts >= ?1",
            ),
        ],
        lists: &[
            (
                ListKey::SmbDialects,
                "SELECT coalesce(dialect, ''), count(*) FROM smb_sessions \
                 WHERE first_ts < ?2 AND last_ts >= ?1 GROUP BY 1",
            ),
            (
                ListKey::SmbServers,
                "SELECT server_ip, count(*) FROM smb_sessions \
                 WHERE first_ts < ?2 AND last_ts >= ?1 GROUP BY 1",
            ),
        ],
    },
    Spec {
        module: Module::SmbFiles,
        table: "smb_files",
        metrics: &[
            (
                MetricKey::SmbFiles,
                "SELECT count(*) FROM smb_files WHERE ts >= ?1 AND ts < ?2",
            ),
            (
                MetricKey::SmbFilesRead,
                "SELECT count(*) FROM smb_files WHERE direction = 'read' AND ts >= ?1 AND ts < ?2",
            ),
            (
                MetricKey::SmbFilesWritten,
                "SELECT count(*) FROM smb_files WHERE direction = 'write' AND ts >= ?1 AND ts < ?2",
            ),
            (
                MetricKey::SmbFilesStored,
                "SELECT count(*) FROM smb_files WHERE sha256 IS NOT NULL AND ts >= ?1 AND ts < ?2",
            ),
            (
                MetricKey::SmbFilesIncomplete,
                "SELECT count(*) FROM smb_files WHERE status <> 'complete' AND ts >= ?1 AND ts < ?2",
            ),
            (
                MetricKey::SmbFileBytes,
                "SELECT sum(bytes) FROM smb_files WHERE ts >= ?1 AND ts < ?2",
            ),
            (
                // Same migration as `smb_files` (2300): not analyzed together.
                MetricKey::SmbEncryptedSessions,
                "SELECT count(*) FROM smb_sessions WHERE encrypted <> 0 \
                 AND first_ts < ?2 AND last_ts >= ?1",
            ),
        ],
        lists: &[
            (
                ListKey::SmbFileShares,
                "SELECT coalesce(share, ''), count(*) FROM smb_files \
                 WHERE ts >= ?1 AND ts < ?2 GROUP BY 1",
            ),
            (
                // The same path on two shares is two files: `\\server\share\path`, as the
                // Documents view names them (the path alone when the share was not seen).
                ListKey::SmbFilePaths,
                "SELECT coalesce(share || '\\' || path, path), count(*) FROM smb_files \
                 WHERE ts >= ?1 AND ts < ?2 GROUP BY 1",
            ),
        ],
    },
    Spec {
        module: Module::Ftp,
        table: "ftp_sessions",
        metrics: &[
            (
                MetricKey::FtpSessions,
                "SELECT count(*) FROM ftp_sessions WHERE first_ts < ?2 AND last_ts >= ?1",
            ),
            (
                MetricKey::FtpLogins,
                "SELECT count(*) FROM ftp_sessions WHERE login = 'accepted' \
                 AND first_ts < ?2 AND last_ts >= ?1",
            ),
            (
                MetricKey::FtpDownloads,
                "SELECT count(*) FROM ftp_transfers WHERE direction = 'download' \
                 AND ts >= ?1 AND ts < ?2",
            ),
            (
                MetricKey::FtpUploads,
                "SELECT count(*) FROM ftp_transfers WHERE direction = 'upload' \
                 AND ts >= ?1 AND ts < ?2",
            ),
        ],
        lists: &[
            (
                ListKey::FtpServers,
                "SELECT server_ip, count(*) FROM ftp_sessions \
                 WHERE first_ts < ?2 AND last_ts >= ?1 GROUP BY 1",
            ),
            (
                ListKey::FtpFiles,
                "SELECT path, count(*) FROM ftp_transfers WHERE direction <> 'listing' \
                 AND path IS NOT NULL AND ts >= ?1 AND ts < ?2 GROUP BY 1",
            ),
        ],
    },
    Spec {
        module: Module::Documents,
        table: "documents",
        metrics: &[
            (
                MetricKey::DocumentObjects,
                "SELECT count(*) FROM documents WHERE first_ts < ?2 AND last_ts >= ?1",
            ),
            (
                MetricKey::DocumentBytes,
                "SELECT sum(size) FROM documents WHERE first_ts < ?2 AND last_ts >= ?1",
            ),
            (
                MetricKey::DocumentMismatches,
                "SELECT count(*) FROM documents WHERE mismatch <> 0 \
                 AND first_ts < ?2 AND last_ts >= ?1",
            ),
        ],
        lists: &[
            (
                ListKey::DocumentFormats,
                "SELECT coalesce(format, ''), count(*) FROM documents \
                 WHERE first_ts < ?2 AND last_ts >= ?1 GROUP BY 1",
            ),
            (
                ListKey::DocumentSources,
                "SELECT source, count(*) FROM documents \
                 WHERE first_ts < ?2 AND last_ts >= ?1 GROUP BY 1",
            ),
        ],
    },
    Spec {
        module: Module::Mqtt,
        table: "mqtt_connections",
        metrics: &[
            (
                MetricKey::MqttConnections,
                "SELECT count(*) FROM mqtt_connections WHERE first_ts < ?2 AND last_ts >= ?1",
            ),
            (
                MetricKey::MqttBrokers,
                "SELECT count(DISTINCT server_ip) FROM mqtt_connections \
                 WHERE first_ts < ?2 AND last_ts >= ?1",
            ),
            (
                MetricKey::MqttAnonymous,
                "SELECT count(*) FROM mqtt_connections WHERE auth = 'none' AND login = 'accepted' \
                 AND first_ts < ?2 AND last_ts >= ?1",
            ),
            (
                MetricKey::MqttTopics,
                "SELECT count(DISTINCT topic) FROM mqtt_topic_flows \
                 WHERE first_ts < ?2 AND last_ts >= ?1",
            ),
            (
                MetricKey::MqttWebSocket,
                "SELECT count(*) FROM mqtt_connections WHERE transport = 'ws' \
                 AND first_ts < ?2 AND last_ts >= ?1",
            ),
            (
                MetricKey::MqttTlsSessions,
                concat!(
                    "SELECT count(*) FROM tls_sessions WHERE ",
                    mqtt_tls!(),
                    " AND ts >= ?1 AND ts < ?2"
                ),
            ),
        ],
        lists: &[
            (
                ListKey::MqttBrokers,
                "SELECT CASE WHEN instr(server_ip, ':') > 0 THEN '[' || server_ip || ']' ELSE server_ip END \
                 || ':' || server_port, count(*) FROM mqtt_connections \
                 WHERE first_ts < ?2 AND last_ts >= ?1 GROUP BY 1",
            ),
            (
                ListKey::MqttTopics,
                "SELECT topic, sum(messages) FROM mqtt_topic_flows \
                 WHERE first_ts < ?2 AND last_ts >= ?1 GROUP BY 1",
            ),
            (
                ListKey::MqttTlsBrokers,
                concat!(
                    "SELECT ",
                    server_endpoint!(),
                    " || coalesce(' (' || lower(sni) || ')', ''), count(*) \
                     FROM tls_sessions WHERE ",
                    mqtt_tls!(),
                    " AND ts >= ?1 AND ts < ?2 GROUP BY 1"
                ),
            ),
        ],
    },
    Spec {
        module: Module::MqttSn,
        table: "mqttsn_sessions",
        metrics: &[
            (
                MetricKey::MqttSnSessions,
                "SELECT count(*) FROM mqttsn_sessions WHERE first_ts < ?2 AND last_ts >= ?1",
            ),
            (
                MetricKey::MqttSnGateways,
                "SELECT count(DISTINCT gateway_ip || ':' || gateway_port) FROM mqttsn_sessions \
                 WHERE first_ts < ?2 AND last_ts >= ?1",
            ),
            (
                // A client by its ClientId, else by its address (connectionless, picked up midway).
                MetricKey::MqttSnClients,
                "SELECT count(DISTINCT coalesce('id:' || client_id, 'ip:' || client_ip)) \
                 FROM mqttsn_sessions WHERE first_ts < ?2 AND last_ts >= ?1",
            ),
            (
                MetricKey::MqttSnPublished,
                "SELECT sum(publish_c2g + publish_g2c) FROM mqttsn_sessions \
                 WHERE first_ts < ?2 AND last_ts >= ?1",
            ),
            (
                MetricKey::MqttSnRejected,
                "SELECT count(*) FROM mqttsn_sessions WHERE result = 'rejected' \
                 AND first_ts < ?2 AND last_ts >= ?1",
            ),
            (
                MetricKey::MqttSnConnectionless,
                "SELECT count(*) FROM mqttsn_sessions WHERE kind = 'connectionless' \
                 AND first_ts < ?2 AND last_ts >= ?1",
            ),
        ],
        lists: &[
            (
                ListKey::MqttSnGateways,
                "SELECT CASE WHEN instr(gateway_ip, ':') > 0 THEN '[' || gateway_ip || ']' ELSE gateway_ip END \
                 || ':' || gateway_port, count(*) FROM mqttsn_sessions \
                 WHERE first_ts < ?2 AND last_ts >= ?1 GROUP BY 1",
            ),
            (
                // A topic id without a name (predefined or unresolved) only means something to its
                // gateway: `gateway id n`, never merged with the same id of another gateway. The
                // bucket of the topics beyond the bound (no type) is left out.
                ListKey::MqttSnTopics,
                "SELECT coalesce(topic, (SELECT CASE WHEN instr(s.gateway_ip, ':') > 0 \
                   THEN '[' || s.gateway_ip || ']' ELSE s.gateway_ip END || ':' || s.gateway_port \
                   FROM mqttsn_sessions s WHERE s.id = session_id) || ' id ' || topic_id), \
                   sum(messages) FROM mqttsn_topic_sessions \
                 WHERE topic_type IS NOT NULL AND first_ts < ?2 AND last_ts >= ?1 GROUP BY 1",
            ),
        ],
    },
    Spec {
        module: Module::IbmMq,
        table: "mq_connections",
        metrics: &[
            (
                MetricKey::IbmMqConnections,
                "SELECT count(*) FROM mq_connections WHERE first_ts < ?2 AND last_ts >= ?1",
            ),
            (
                MetricKey::IbmMqQueueManagers,
                "SELECT count(DISTINCT coalesce(qmgr, qmgr_requested)) FROM mq_connections \
                 WHERE first_ts < ?2 AND last_ts >= ?1",
            ),
            (
                MetricKey::IbmMqSystemChannels,
                "SELECT count(*) FROM mq_connections WHERE upper(channel) LIKE 'SYSTEM.%' \
                 AND first_ts < ?2 AND last_ts >= ?1",
            ),
            (
                MetricKey::IbmMqRejected,
                // `+`: under a range, through the span index rather than the login index.
                "SELECT count(*) FROM mq_connections WHERE +login = 'rejected' \
                 AND first_ts < ?2 AND last_ts >= ?1",
            ),
            (
                MetricKey::IbmMqMessages,
                "SELECT sum(puts + gets) FROM mq_connections WHERE first_ts < ?2 AND last_ts >= ?1",
            ),
            (
                MetricKey::IbmMqTlsSessions,
                concat!(
                    "SELECT count(*) FROM tls_sessions WHERE ",
                    ibm_mq_tls!(),
                    " AND ts >= ?1 AND ts < ?2"
                ),
            ),
        ],
        lists: &[
            (
                ListKey::IbmMqChannels,
                "SELECT coalesce(channel, ''), count(*) FROM mq_connections \
                 WHERE first_ts < ?2 AND last_ts >= ?1 GROUP BY 1",
            ),
            (
                ListKey::IbmMqQueueManagers,
                "SELECT coalesce(qmgr, qmgr_requested, ''), count(*) FROM mq_connections \
                 WHERE first_ts < ?2 AND last_ts >= ?1 GROUP BY 1",
            ),
            (
                // A queue belongs to its queue manager: `name (queue manager)`, never merged with
                // the queue of the same name of another manager. The empty name is the bucket of
                // the objects beyond the bound.
                ListKey::IbmMqQueues,
                "SELECT object_name || CASE WHEN object_qmgr <> '' THEN ' (' || object_qmgr || ')' \
                   ELSE '' END, sum(puts + gets) FROM mq_objects \
                 WHERE object_name <> '' AND first_ts < ?2 AND last_ts >= ?1 GROUP BY 1",
            ),
        ],
    },
    Spec {
        module: Module::Sip,
        table: "sip_messages",
        metrics: &[
            (
                MetricKey::SipMessages,
                "SELECT count(*) FROM sip_messages WHERE ts >= ?1 AND ts < ?2",
            ),
            (
                MetricKey::SipDialogs,
                "SELECT count(*) FROM sip_dialogs WHERE first_ts < ?2 AND last_ts >= ?1",
            ),
            (
                MetricKey::SipScannerMessages,
                "SELECT count(*) FROM sip_messages WHERE scanner IS NOT NULL \
                 AND ts >= ?1 AND ts < ?2",
            ),
        ],
        lists: &[
            (
                ListKey::SipUserAgents,
                "SELECT software, count(*) FROM sip_messages \
                 WHERE software IS NOT NULL AND ts >= ?1 AND ts < ?2 GROUP BY 1",
            ),
            (
                ListKey::SipMethods,
                "SELECT coalesce(method, ''), count(*) FROM sip_messages \
                 WHERE ts >= ?1 AND ts < ?2 GROUP BY 1",
            ),
        ],
    },
    Spec {
        module: Module::Telnet,
        table: "telnet_sessions",
        metrics: &[
            (
                MetricKey::TelnetSessions,
                "SELECT count(*) FROM telnet_sessions WHERE first_ts < ?2 AND last_ts >= ?1",
            ),
            (
                MetricKey::TelnetLogins,
                "SELECT count(*) FROM telnet_sessions WHERE login = 'accepted' \
                 AND first_ts < ?2 AND last_ts >= ?1",
            ),
        ],
        lists: &[(
            ListKey::TelnetServers,
            "SELECT server_ip, count(*) FROM telnet_sessions \
             WHERE first_ts < ?2 AND last_ts >= ?1 GROUP BY 1",
        )],
    },
    Spec {
        module: Module::Arp,
        table: "arp_messages",
        metrics: &[
            (
                MetricKey::ArpMessages,
                "SELECT count(*) FROM arp_messages WHERE ts >= ?1 AND ts < ?2",
            ),
            (
                MetricKey::ArpBindings,
                "SELECT count(*) FROM arp_bindings WHERE first_ts < ?2 AND last_ts >= ?1",
            ),
            (
                MetricKey::ArpConflicts,
                "SELECT count(*) FROM (SELECT ip FROM arp_bindings \
                 WHERE first_ts < ?2 AND last_ts >= ?1 GROUP BY ip HAVING count(DISTINCT mac) > 1)",
            ),
        ],
        lists: &[(
            ListKey::ArpSenders,
            "SELECT sender_ip, count(*) FROM arp_messages \
             WHERE sender_ip IS NOT NULL AND ts >= ?1 AND ts < ?2 GROUP BY 1",
        )],
    },
    Spec {
        module: Module::Ethernet,
        table: "eth_macs",
        metrics: &[
            (
                MetricKey::EthernetMacs,
                "SELECT count(*) FROM eth_macs WHERE first_ts < ?2 AND last_ts >= ?1",
            ),
            (
                MetricKey::EthernetVendors,
                "SELECT count(DISTINCT vendor) FROM eth_macs WHERE first_ts < ?2 AND last_ts >= ?1",
            ),
            (
                MetricKey::EthernetVlans,
                "SELECT count(*) FROM eth_vlans WHERE first_ts < ?2 AND last_ts >= ?1",
            ),
        ],
        lists: &[(
            ListKey::EthernetVendors,
            "SELECT vendor, count(*) FROM eth_macs \
             WHERE vendor IS NOT NULL AND first_ts < ?2 AND last_ts >= ?1 GROUP BY 1",
        )],
    },
    Spec {
        module: Module::Ssdp,
        table: "ssdp_messages",
        metrics: &[
            (
                MetricKey::SsdpMessages,
                "SELECT count(*) FROM ssdp_messages WHERE ts >= ?1 AND ts < ?2",
            ),
            (
                MetricKey::SsdpDevices,
                "SELECT count(*) FROM ssdp_devices WHERE first_ts < ?2 AND last_ts >= ?1",
            ),
        ],
        lists: &[(
            ListKey::SsdpServers,
            "SELECT software, count(*) FROM ssdp_messages \
             WHERE software IS NOT NULL AND ts >= ?1 AND ts < ?2 GROUP BY 1",
        )],
    },
];

/// Figures of the summary: distinct names, documents, credentials, and the main count of every
/// analyzed module that saw something.
pub fn observed(conn: &Connection, w: Window) -> Result<Observed> {
    let mut o = Observed::default();
    let mut modules = Vec::new();
    for spec in SPECS {
        if !table_analyzed(conn, spec.table)? {
            continue;
        }
        let Some((_, sql)) = spec.metrics.first() else {
            continue;
        };
        let n = count(conn, sql, w)?;
        if n > 0 || seen_besides_main(conn, spec, w)? {
            modules.push((spec.module, n));
        }
        match spec.module {
            Module::Dns => {
                o.dns_names = count(
                    conn,
                    "SELECT count(DISTINCT lower(qname)) FROM dns_messages \
                     WHERE +proto = 'dns' AND qname <> '' AND ts >= ?1 AND ts < ?2",
                    w,
                )?;
            }
            Module::Documents => {
                o.documents = n;
                o.document_bytes = count(
                    conn,
                    "SELECT sum(size) FROM documents WHERE first_ts < ?2 AND last_ts >= ?1",
                    w,
                )?;
            }
            _ => {}
        }
    }
    if table_analyzed(conn, "tls_sessions")? && table_analyzed(conn, "http_transactions")? {
        o.server_names = count(
            conn,
            "SELECT count(*) FROM (SELECT lower(sni) FROM tls_sessions \
               WHERE sni IS NOT NULL AND ts >= ?1 AND ts < ?2 \
             UNION SELECT lower(host) FROM http_transactions \
               WHERE host IS NOT NULL AND ts >= ?1 AND ts < ?2)",
            w,
        )?;
    }
    if table_analyzed(conn, "credentials")? {
        o.credentials = count(
            conn,
            "SELECT count(*) FROM credentials WHERE first_ts < ?2 AND last_ts >= ?1",
            w,
        )?;
        o.plaintext_credentials = count(
            conn,
            "SELECT count(*) FROM credentials WHERE secret_state = 'plaintext' \
             AND first_ts < ?2 AND last_ts >= ?1",
            w,
        )?;
    }
    o.modules = modules;
    Ok(o)
}

/// True when a figure other than the main one is not zero (MQTT seen over TLS only, encrypted
/// SMB sessions without any file...): the first one found ends the search.
fn seen_besides_main(conn: &Connection, spec: &Spec, w: Window) -> Result<bool> {
    for (_, sql) in spec.metrics.iter().skip(1) {
        if count(conn, sql, w)? > 0 {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Reads one protocol section (empty when its analyzer did not run on the session).
pub fn read(conn: &Connection, spec: &Spec, w: Window) -> Result<ModuleData> {
    if !table_analyzed(conn, spec.table)? {
        return Ok(ModuleData {
            module: spec.module,
            analyzed: false,
            metrics: Vec::new(),
            lists: Vec::new(),
        });
    }
    let mut metrics = Vec::with_capacity(spec.metrics.len());
    for (key, sql) in spec.metrics {
        metrics.push(Metric {
            key: *key,
            value: count(conn, sql, w)?,
        });
    }
    let mut lists = Vec::with_capacity(spec.lists.len());
    for (key, sql) in spec.lists {
        lists.push(TopList {
            key: *key,
            rows: top(conn, sql, w)?,
        });
    }
    Ok(ModuleData {
        module: spec.module,
        analyzed: true,
        metrics,
        lists,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::options::Section;

    #[test]
    fn modules_are_in_document_order() {
        let sections: Vec<Section> = SPECS.iter().map(|s| s.module.section()).collect();
        let mut sorted = sections.clone();
        sorted.sort();
        assert_eq!(sections, sorted);
    }

    /// Every query of every module runs on a fresh session (schema drift fails here).
    #[test]
    fn every_query_runs_on_the_current_schema() {
        let tmp = tempfile::TempDir::new().unwrap();
        let session =
            netsift_store::Session::open(tmp.path().join("s"), netsift_store::OpenMode::ReadWrite)
                .unwrap();
        for spec in SPECS {
            let data = read(session.conn(), spec, Window::new(None)).unwrap();
            assert!(data.analyzed, "{:?}", spec.module);
            assert_eq!(data.metrics.len(), spec.metrics.len());
            assert!(data.metrics.iter().all(|m| m.value == 0));
            let ranged = Window::new(netsift_store::TimeRange::new(0, 10));
            read(session.conn(), spec, ranged).unwrap();
        }
    }

    /// The TLS sessions of MQTT and IBM MQ are read through their partial index (the condition is
    /// the index's own), over the whole session and under a range.
    #[test]
    fn tls_sessions_of_brokers_use_their_partial_index() {
        let tmp = tempfile::TempDir::new().unwrap();
        let session =
            netsift_store::Session::open(tmp.path().join("s"), netsift_store::OpenMode::ReadWrite)
                .unwrap();
        let conn = session.conn();
        let queries = [
            (MetricKey::MqttTlsSessions, "tls_sessions_mqtt"),
            (MetricKey::IbmMqTlsSessions, "tls_sessions_ibm_mq"),
        ];
        for (key, index) in queries {
            let sql = SPECS
                .iter()
                .flat_map(|s| s.metrics.iter())
                .find(|(k, _)| *k == key)
                .map(|(_, sql)| *sql)
                .unwrap();
            let lists = SPECS
                .iter()
                .flat_map(|s| s.lists.iter())
                .filter(|(k, _)| *k == ListKey::MqttTlsBrokers && key == MetricKey::MqttTlsSessions)
                .map(|(_, sql)| *sql);
            for sql in std::iter::once(sql).chain(lists) {
                for w in [
                    Window::new(None),
                    Window::new(netsift_store::TimeRange::new(0, 10)),
                ] {
                    let text = super::super::sql_for(sql, w);
                    let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {text}")).unwrap();
                    let n = stmt.parameter_count();
                    let plan: Vec<String> = stmt
                        .query_map(
                            rusqlite::params_from_iter(std::iter::repeat_n(1_i64, n)),
                            |r| r.get::<_, String>(3),
                        )
                        .unwrap()
                        .map(|r| r.unwrap())
                        .collect();
                    assert!(
                        plan.iter().any(|p| p.contains(index)),
                        "{key:?} {w:?}: {plan:?}"
                    );
                }
            }
        }
    }
}
