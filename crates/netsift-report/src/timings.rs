//! Cost of the collection added by P6.8 (SMB files, MQTT over WebSocket and TLS, MQTT-SN, IBM MQ):
//! each query of these sections and of their rules on a large synthetic session, over the whole
//! session, one hour and half of it. Run with `./x.sh test --cargo-profile release -p
//! netsift-report --run-ignored only --no-capture timings` (results in `docs/perf/reports.md`).

use std::time::{Duration, Instant};

use netsift_store::{OpenMode, Session, TimeRange};

use crate::collect::{Window, count, modules};
use crate::model::Module;
use crate::rules::RULES;

const S: i64 = 1_000_000_000;
/// One item every 10 s: 100 000 items span 11.6 days.
const STEP: i64 = 10 * S;
const N: i64 = 100_000;

fn fill(session: &Session) {
    let sql = format!(
        "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < {last}) \
         INSERT INTO tls_sessions (id, ts, client_ip, client_port, server_ip, server_port, sni, alpn, \
           outcome, cert_status, mq_channel) \
         SELECT i, i * {step} / 10, '10.0.' || (i % 250) || '.' || (i % 200), 40000 + i % 20000, \
           '192.168.' || (i % 50) || '.1', CASE WHEN i % 100 = 0 THEN 8883 WHEN i % 100 = 1 THEN 1414 \
             ELSE 443 END, 'host' || (i % 5000) || '.example', \
           CASE WHEN i % 100 = 2 THEN 'mqtt' ELSE 'h2' END, 'complete', 'present', \
           CASE WHEN i % 100 = 3 THEN 'APP.SVRCONN' END FROM n;",
        last = 10 * N - 1,
        step = STEP,
    );
    let mut batch = String::from("BEGIN;");
    batch.push_str(&sql);
    let each = |body: &str| {
        format!(
            "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < {}) {body};",
            N - 1
        )
    };
    batch.push_str(&each(&format!(
        "INSERT INTO hosts (ip, category, first_ts, last_ts) \
         SELECT '10.1.' || (i / 250) || '.' || (i % 250), CASE WHEN i % 10 = 0 THEN 'public' \
           ELSE 'private' END, 0, {N} * {STEP} FROM n WHERE i < 10000"
    )));
    batch.push_str(&each(&format!(
        "INSERT INTO smb_sessions (flow_id, client_ip, server_ip, first_ts, last_ts, protocol, \
           dialect, encrypted) \
         SELECT i, '10.1.0.' || (i % 250), '192.168.0.' || (i % 20), i * {STEP}, i * {STEP} + 60 * {S}, \
           'smb2', '3.1.1', i % 7 = 0 FROM n WHERE i < 10000"
    )));
    batch.push_str(&each(&format!(
        "INSERT INTO smb_files (flow_id, seq, ts, end_ts, client_ip, client_port, server_ip, \
           server_port, share, path, direction, size, bytes, status, sha256, mime) \
         SELECT i % 10000, i, i * {STEP}, i * {STEP} + {S}, '10.1.0.' || (i % 250), 50000, \
           '192.168.0.' || (i % 20), 445, '\\\\FS' || (i % 20) || CASE WHEN i % 50 = 0 THEN '\\ADMIN$' \
             ELSE '\\projects' END, 'dir' || (i % 300) || '\\file' || i || \
             CASE WHEN i % 40 = 0 THEN '.exe' ELSE '.docx' END, \
           CASE WHEN i % 3 = 0 THEN 'write' ELSE 'read' END, 4096, 4096, \
           CASE WHEN i % 11 = 0 THEN 'partial' ELSE 'complete' END, \
           CASE WHEN i % 11 = 0 THEN NULL ELSE printf('%064x', i) END, 'application/zip' FROM n"
    )));
    batch.push_str(&each(&format!(
        "INSERT INTO mqtt_connections (flow_id, first_ts, last_ts, client_ip, client_port, server_ip, \
           server_port, transport, client_id, auth, login, end_kind) \
         SELECT i, i * {STEP}, i * {STEP} + 5 * {S}, '10.1.0.' || (i % 250), 40000 + i % 20000, \
           '192.168.1.' || (i % 30), CASE WHEN i % 4 = 0 THEN 9001 ELSE 1883 END, \
           CASE WHEN i % 4 = 0 THEN 'ws' ELSE 'tcp' END, 'sensor-' || (i % 5000), \
           CASE WHEN i % 9 = 0 THEN 'none' ELSE 'password' END, 'accepted', 'close' FROM n"
    )));
    batch.push_str(&each(&format!(
        "INSERT INTO mqttsn_sessions (id, first_ts, last_ts, client_ip, client_port, gateway_ip, \
           gateway_port, kind, client_id, result, last_state, expires_ts, publish_c2g, publish_g2c) \
         SELECT i, i * {STEP}, i * {STEP} + 5 * {S}, '10.1.' || (i / 250 % 40) || '.' || (i % 250), \
           40000 + i % 20000, '192.168.2.' || (i % 10), 1884, \
           CASE WHEN i % 13 = 0 THEN 'connectionless' ELSE 'connected' END, 'node-' || (i % 8000), \
           CASE WHEN i % 17 = 0 THEN 'rejected' ELSE 'accepted' END, 'active', \
           i * {STEP} + 60 * {S}, 5, 2 FROM n"
    )));
    batch.push_str(&each(&format!(
        "INSERT INTO mqttsn_topic_sessions (session_id, dir, tkey, topic_type, topic_id, topic, \
           messages, payload_bytes, first_ts, last_ts) \
         SELECT i, 'c', 'n:plant/' || (i % 500), 'name', NULL, 'plant/' || (i % 500), 5, 50, \
           i * {STEP}, i * {STEP} + 5 * {S} FROM n"
    )));
    batch.push_str(&each(&format!(
        "INSERT INTO mq_connections (flow_id, first_ts, last_ts, client_ip, client_port, server_ip, \
           server_port, kind, detected_by, channel, qmgr, user_id, login, puts, gets, end_kind) \
         SELECT i, i * {STEP}, i * {STEP} + 8 * {S}, '10.1.0.' || (i % 250), 50000, \
           '192.168.3.' || (i % 50), 1414, 'client', 'port', \
           CASE WHEN i % 20 = 0 THEN 'SYSTEM.DEF.SVRCONN' ELSE 'APP' || (i % 40) || '.SVRCONN' END, \
           'QM' || (i % 50), 'app', CASE WHEN i % 7 = 0 THEN 'rejected' ELSE 'accepted' END, \
           10, 5, 'close' FROM n"
    )));
    batch.push_str(&each(&format!(
        "INSERT INTO mq_objects (flow_id, object_qmgr, object_name, puts, gets, first_ts, last_ts) \
         SELECT i, 'QM' || (i % 50), 'APP.Q' || (i * 2 % 2000), 5, 2, i * {STEP}, i * {STEP} + 8 * {S} \
         FROM n UNION ALL \
         SELECT i, 'QM' || (i % 50), 'APP.Q' || ((i * 2 + 1) % 2000), 5, 3, i * {STEP}, i * {STEP} + 8 * {S} \
         FROM n"
    )));
    batch.push_str("COMMIT; ANALYZE;");
    session.conn().execute_batch(&batch).unwrap();
}

/// Median of 5 runs after a first one.
fn median(mut f: impl FnMut()) -> Duration {
    f();
    let mut runs: Vec<Duration> = (0..5)
        .map(|_| {
            let t = Instant::now();
            f();
            t.elapsed()
        })
        .collect();
    runs.sort();
    runs[2]
}

fn ms(d: Duration) -> String {
    format!("{:.1}", d.as_secs_f64() * 1000.0)
}

#[test]
#[ignore = "measurement, run on demand in release mode"]
fn timings() {
    let tmp = tempfile::TempDir::new().unwrap();
    let session = Session::open(tmp.path().join("s"), OpenMode::ReadWrite).unwrap();
    let t = Instant::now();
    fill(&session);
    println!("data: {} ms", ms(t.elapsed()));
    let conn = session.conn();
    let end = N * STEP;
    let windows = [
        ("session", Window::new(None)),
        (
            "1 h",
            Window::new(TimeRange::new(end / 2, end / 2 + 3_600 * S)),
        ),
        ("half", Window::new(TimeRange::new(end / 4, end * 3 / 4))),
    ];
    let new_modules = [
        Module::SmbFiles,
        Module::Documents,
        Module::Mqtt,
        Module::MqttSn,
        Module::IbmMq,
    ];
    println!("| query | session | 1 h | half |");
    println!("|---|---|---|---|");
    for spec in modules::SPECS
        .iter()
        .filter(|s| new_modules.contains(&s.module))
    {
        let row: Vec<String> = windows
            .iter()
            .map(|(_, w)| {
                ms(median(|| {
                    modules::read(conn, spec, *w).unwrap();
                }))
            })
            .collect();
        println!("| section {:?} | {} |", spec.module, row.join(" | "));
        for (key, sql) in spec.metrics {
            let row: Vec<String> = windows
                .iter()
                .map(|(_, w)| {
                    ms(median(|| {
                        count(conn, sql, *w).unwrap();
                    }))
                })
                .collect();
            println!("| metric {key:?} | {} |", row.join(" | "));
        }
        for (key, sql) in spec.lists {
            let row: Vec<String> = windows
                .iter()
                .map(|(_, w)| {
                    ms(median(|| {
                        crate::collect::top(conn, sql, *w).unwrap();
                    }))
                })
                .collect();
            println!("| list {key:?} | {} |", row.join(" | "));
        }
    }
    for rule in RULES {
        let row: Vec<String> = windows
            .iter()
            .map(|(_, w)| {
                ms(median(|| {
                    rule.run(conn, *w).unwrap();
                }))
            })
            .collect();
        println!("| rule {} | {} |", rule.id.as_str(), row.join(" | "));
    }
    let row: Vec<String> = windows
        .iter()
        .map(|(_, w)| {
            ms(median(|| {
                modules::observed(conn, *w).unwrap();
            }))
        })
        .collect();
    println!("| observed (summary) | {} |", row.join(" | "));
}
