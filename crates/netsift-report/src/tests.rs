//! End-to-end tests of the reports: a synthetic capture imported by the engine, and hand-written
//! rows with hostile texts in every field a report prints.

use std::path::Path;

use netsift_engine::{CancelToken, IngestOptions, ingest};
use netsift_fixtures::scenario::{DnsExchange, FtpLogin, HttpGet, Scenario};
use netsift_fixtures::scenarios::hosts;
use netsift_fixtures::writer::{Encoding, encode};
use netsift_store::{Catalog, OpenMode, Session, TimeRange};

use super::*;

const PASSWORD: &str = "s3cret-fixture-pw";
const HOSTILE: &str = "<script>alert(1)</script>";

fn generator() -> &'static str {
    "NetSift test"
}

fn input(id: &str) -> SessionInput {
    SessionInput {
        id: id.to_owned(),
        name: format!("capture {HOSTILE}"),
        state: "ready".to_owned(),
        sources: vec!["/captures/a/<style>evil.pcap".into()],
    }
}

/// Imports a synthetic capture with hostile names and a plain-text FTP login.
fn imported(dir: &Path) -> (Catalog, netsift_store::SessionId) {
    let mut sc = Scenario::new();
    sc.dns(
        hosts::workstation(),
        hosts::router(),
        &DnsExchange::a("x<script>alert(1)</script>.evil.test", [203, 0, 113, 80]),
    );
    sc.http_get(
        hosts::workstation(),
        hosts::web_server(),
        &HttpGet {
            host: "</style><script>alert(2)</script>.test".to_owned(),
            path: "/<img/src=x/onerror=alert(3)>".to_owned(),
            user_agent: "Mozilla <script>alert(4)</script> \u{202e}fdp.exe".to_owned(),
            ..HttpGet::default()
        },
    );
    sc.ftp_login(
        hosts::workstation(),
        hosts::ftp_server(),
        &FtpLogin {
            user: "<b>bob</b>".to_owned(),
            password: PASSWORD.to_owned(),
            ..FtpLogin::default()
        },
    );
    import_scenario(dir, sc)
}

/// Imports a scenario as one pcap file into a new catalog in `dir`.
fn import_scenario(dir: &Path, sc: Scenario) -> (Catalog, netsift_store::SessionId) {
    let pcap = dir.join("capture.pcap");
    std::fs::write(
        &pcap,
        encode(&sc.into_packets(), &Encoding::pcap()).unwrap(),
    )
    .unwrap();
    let catalog = Catalog::open(dir.join("data")).unwrap();
    let report = ingest(
        &catalog,
        &pcap,
        &IngestOptions::default(),
        &CancelToken::new(),
        &mut |_| {},
    )
    .unwrap();
    (catalog, report.session)
}

fn generate(conn: &Connection, options: &ReportOptions) -> (Report, String) {
    let report = build(
        conn,
        &input("01TEST"),
        options,
        generator(),
        &CancelFlag::new(),
        &mut |_| {},
    )
    .unwrap();
    let html = render_html(&report);
    (report, html)
}

/// Markup a report must never contain. Every `<` of a text is escaped, so each `<` of the file
/// opens a tag written by the renderer: the tags are checked one by one.
fn assert_safe(html: &str) {
    let allowed = [
        "!doctype",
        "html",
        "head",
        "meta",
        "title",
        "style",
        "body",
        "div",
        "header",
        "h1",
        "h2",
        "h3",
        "h4",
        "p",
        "dl",
        "dt",
        "dd",
        "main",
        "section",
        "ul",
        "li",
        "a",
        "table",
        "caption",
        "thead",
        "tbody",
        "tr",
        "th",
        "td",
        "figure",
        "figcaption",
        "svg",
        "text",
        "rect",
        "line",
        "article",
        "span",
        "b",
        "footer",
        "wbr",
    ];
    let lower = html.to_lowercase();
    for tag in lower.split('<').skip(1) {
        let tag = tag.split('>').next().unwrap_or_default();
        let name = tag
            .trim_start_matches('/')
            .split(|c: char| c.is_whitespace() || c == '/')
            .next()
            .unwrap_or_default();
        assert!(allowed.contains(&name), "unexpected tag <{tag}>");
        assert!(!tag.contains("style="), "inline style: <{tag}>");
        assert!(!tag.contains("src="), "resource: <{tag}>");
        assert!(
            !tag.contains("http://") && !tag.contains("https://"),
            "URL: <{tag}>"
        );
        assert!(
            !tag.split_whitespace().any(|a| a.starts_with("on")),
            "event handler: <{tag}>"
        );
        if let Some(href) = tag.split("href=\"").nth(1) {
            assert!(href.starts_with('#'), "external link: <{tag}>");
        }
        if name == "meta" {
            assert!(!tag.contains("refresh"), "redirect: <{tag}>");
        }
    }
    // Only the renderer's bold label, never one from the capture.
    assert_eq!(
        lower.matches("<b>").count(),
        lower.matches("<p class=\"rec\">").count()
    );
    assert_eq!(lower.matches("<style>").count(), 1, "one style sheet");
    assert_eq!(
        lower.matches("</style>").count(),
        1,
        "the style sheet is never closed early"
    );
    let css = lower
        .split("<style>")
        .nth(1)
        .unwrap()
        .split("</style>")
        .next()
        .unwrap();
    assert!(
        !css.contains("url(") && !css.contains("@import"),
        "no resource loaded by CSS"
    );
    // The CSP comes first in the head, before anything that could load.
    let csp = lower
        .find("<meta http-equiv=\"content-security-policy\" content=\"default-src &#39;none&#39;; style-src &#39;sha256-")
        .expect("CSP meta");
    assert!(csp < lower.find("<title>").unwrap());
    assert!(csp < lower.find("<style>").unwrap());
}

#[test]
fn hostile_capture_is_escaped_in_every_report() {
    let tmp = tempfile::TempDir::new().unwrap();
    let (catalog, id) = imported(tmp.path());
    let session = catalog.open_session(&id, OpenMode::ReadOnly).unwrap();
    for kind in [ReportKind::Summary, ReportKind::Technical] {
        for lang in [Lang::En, Lang::Fr] {
            let (report, html) = generate(session.conn(), &ReportOptions::new(kind, lang));
            assert_safe(&html);
            assert!(!html.contains(PASSWORD), "secret printed by default");
            assert!(html.contains("capture &lt;script&gt;alert(1)&lt;/script&gt;"));
            assert!(html.contains(&format!("<html lang=\"{}\">", lang.as_str())));
            if kind == ReportKind::Technical {
                assert!(
                    html.contains("x&lt;script&gt;alert(1)&lt;/script&gt;.evil.test"),
                    "DNS name"
                );
                assert!(
                    html.contains("&lt;/style&gt;&lt;script&gt;alert(2)"),
                    "HTTP host"
                );
                assert!(
                    html.contains("[U+202E]fdp.exe"),
                    "bidi override shown, not applied"
                );
                assert!(html.contains("&lt;b&gt;bob&lt;/b&gt;"), "FTP user");
                assert!(html.contains("&lt;style&gt;evil.pcap"), "source file name");
                let creds = report.credentials.as_ref().unwrap();
                assert!(
                    creds
                        .items
                        .iter()
                        .any(|c| c.has_secret && c.secret.is_none())
                );
            }
            // The plain-text FTP login is a finding of both reports.
            assert!(
                report
                    .findings
                    .iter()
                    .any(|f| f.rule == model::RuleId::CleartextCredentials)
            );
        }
    }
}

#[test]
fn credentials_are_masked_unless_asked() {
    let tmp = tempfile::TempDir::new().unwrap();
    let (catalog, id) = imported(tmp.path());
    let session = catalog.open_session(&id, OpenMode::ReadOnly).unwrap();
    let base = ReportOptions::new(ReportKind::Technical, Lang::En);
    let (masked, html) = generate(session.conn(), &base);
    assert!(!html.contains(PASSWORD));
    assert!(!format!("{masked:?}").contains(PASSWORD), "never even read");
    assert!(html.contains(strings_en().secret_hidden));
    assert!(html.contains(strings_en().credentials_hidden));

    let shown = ReportOptions {
        show_credentials: true,
        ..base
    };
    let (_, html) = generate(session.conn(), &shown);
    assert!(html.contains(PASSWORD));
    assert!(html.contains(strings_en().credentials_shown));
    // The summary never prints a secret, whatever the option.
    let summary = ReportOptions {
        show_credentials: true,
        ..ReportOptions::new(ReportKind::Summary, Lang::En)
    };
    let (_, html) = generate(session.conn(), &summary);
    assert!(!html.contains(PASSWORD));
}

/// SMB files, MQTT over WebSocket and TLS, MQTT-SN and IBM MQ (P6.8): their figures and lists, and
/// the findings of their rules.
fn messaging_and_files() -> Scenario {
    let mut sc = Scenario::new();
    netsift_fixtures::smb_files::smb_files_showcase(&mut sc);
    netsift_fixtures::mqtt_ws::mqtt_ws_showcase(&mut sc);
    netsift_fixtures::mqtt_sn::mqtt_sn_showcase(&mut sc);
    netsift_fixtures::ibm_mq::ibm_mq_showcase(&mut sc);
    // A service program copied to the administrative share, as remote execution tools do.
    {
        use netsift_fixtures::smb_files::{SmbClient, smb_hosts};
        let mut c = SmbClient::connect(
            &mut sc,
            smb_hosts::workstation(),
            smb_hosts::file_server(),
            "admin",
            r"\\FILESRV02\ADMIN$",
        );
        let mut program = b"MZ".to_vec();
        program.resize(4096, 0);
        c.write_file("PSEXESVC.exe", &program);
        c.finish();
    }
    sc
}

#[test]
fn smb_files_and_messaging_sections() {
    let tmp = tempfile::TempDir::new().unwrap();
    let (catalog, id) = import_scenario(tmp.path(), messaging_and_files());
    let session = catalog.open_session(&id, OpenMode::ReadOnly).unwrap();
    let options = ReportOptions::new(ReportKind::Technical, Lang::En).with_sections([
        Section::Findings,
        Section::Files,
        Section::Messaging,
    ]);
    let (report, html) = generate(session.conn(), &options);
    assert_safe(&html);
    let sections: Vec<&model::ModuleData> = report
        .modules
        .iter()
        .filter(|m| {
            matches!(
                m.module,
                model::Module::SmbFiles
                    | model::Module::Documents
                    | model::Module::Mqtt
                    | model::Module::MqttSn
                    | model::Module::IbmMq
            )
        })
        .collect();
    insta::assert_json_snapshot!("files_and_messaging_modules", sections);
    let findings: Vec<(&str, u64, usize)> = report
        .findings
        .iter()
        .map(|f| (f.rule.as_str(), f.total, f.evidence.len()))
        .collect();
    insta::assert_json_snapshot!("files_and_messaging_findings", findings);

    // Every new figure and list is translated, in both languages and formats.
    for lang in [Lang::En, Lang::Fr] {
        let options = ReportOptions::new(ReportKind::Technical, lang)
            .with_sections([Section::Files, Section::Messaging]);
        let (report, html) = generate(session.conn(), &options);
        let (title, files) = match lang {
            Lang::En => ("SMB files", "Files read or written"),
            Lang::Fr => ("Fichiers SMB", "Fichiers lus ou écrits"),
        };
        assert!(html.contains(title) && html.contains(files), "{lang:?}");
        let (_, text) = pdf_text(&report);
        let sq = crate::pdf::tests::squeezed;
        assert!(
            text.contains(&sq(title)) && text.contains(&sq(files)),
            "{lang:?}"
        );
    }

    // The summary names the modules seen.
    let (summary, _) = generate(
        session.conn(),
        &ReportOptions::new(ReportKind::Summary, Lang::En),
    );
    for m in [
        model::Module::SmbFiles,
        model::Module::Mqtt,
        model::Module::MqttSn,
        model::Module::IbmMq,
    ] {
        assert!(
            summary.observed.modules.iter().any(|(x, _)| *x == m),
            "{m:?}"
        );
    }
}

/// The new figures follow the period: point records by their time, sessions and connections when
/// they overlap it.
#[test]
fn smb_files_and_messaging_follow_the_range() {
    let tmp = tempfile::TempDir::new().unwrap();
    let mut sc = Scenario::new();
    netsift_fixtures::smb_files::smb_files_showcase(&mut sc);
    let smb_end = sc.now();
    sc.advance(3_600 * 1_000_000_000);
    let late = sc.now();
    netsift_fixtures::ibm_mq::ibm_mq_showcase(&mut sc);
    netsift_fixtures::mqtt_ws::mqtt_ws_showcase(&mut sc);
    let (catalog, id) = import_scenario(tmp.path(), sc);
    let session = catalog.open_session(&id, OpenMode::ReadOnly).unwrap();
    let metric = |r: &Report, m: model::Module, k: model::MetricKey| {
        r.modules
            .iter()
            .find(|x| x.module == m)
            .and_then(|x| x.metrics.iter().find(|y| y.key == k))
            .map(|y| y.value)
    };
    let base = ReportOptions::new(ReportKind::Technical, Lang::En).with_sections([
        Section::Findings,
        Section::Files,
        Section::Messaging,
    ]);
    let (all, _) = generate(session.conn(), &base);
    let files = metric(&all, model::Module::SmbFiles, model::MetricKey::SmbFiles).unwrap();
    assert!(files > 0);
    let mq = metric(
        &all,
        model::Module::IbmMq,
        model::MetricKey::IbmMqConnections,
    )
    .unwrap();
    assert!(mq > 0);
    let mq_tls = metric(
        &all,
        model::Module::IbmMq,
        model::MetricKey::IbmMqTlsSessions,
    )
    .unwrap();
    let mqtt_tls = metric(&all, model::Module::Mqtt, model::MetricKey::MqttTlsSessions).unwrap();
    assert!(mq_tls > 0 && mqtt_tls > 0);

    // The first part only: the SMB files, no message server.
    let early = ReportOptions {
        range: TimeRange::new(i64::MIN / 2, smb_end),
        ..base.clone()
    };
    let (r, _) = generate(session.conn(), &early);
    assert_eq!(
        metric(&r, model::Module::SmbFiles, model::MetricKey::SmbFiles),
        Some(files)
    );
    assert_eq!(
        metric(&r, model::Module::IbmMq, model::MetricKey::IbmMqConnections),
        Some(0)
    );
    assert_eq!(
        metric(&r, model::Module::IbmMq, model::MetricKey::IbmMqTlsSessions),
        Some(0)
    );
    assert_eq!(
        metric(&r, model::Module::Mqtt, model::MetricKey::MqttTlsSessions),
        Some(0)
    );
    assert!(
        r.findings
            .iter()
            .all(|f| f.rule != model::RuleId::CleartextRemoteAccess)
    );
    let ibm_mq = r
        .modules
        .iter()
        .find(|m| m.module == model::Module::IbmMq)
        .unwrap();
    assert!(!ibm_mq.seen());

    // The second part only: no SMB file.
    let second = ReportOptions {
        range: TimeRange::new(late, i64::MAX / 2),
        ..base
    };
    let (r, html) = generate(session.conn(), &second);
    assert_eq!(
        metric(&r, model::Module::SmbFiles, model::MetricKey::SmbFiles),
        Some(0)
    );
    assert_eq!(
        metric(&r, model::Module::IbmMq, model::MetricKey::IbmMqConnections),
        Some(mq)
    );
    assert_eq!(
        metric(&r, model::Module::IbmMq, model::MetricKey::IbmMqTlsSessions),
        Some(mq_tls)
    );
    assert_eq!(
        metric(&r, model::Module::Mqtt, model::MetricKey::MqttTlsSessions),
        Some(mqtt_tls)
    );
    assert!(
        r.findings
            .iter()
            .any(|f| f.rule == model::RuleId::CleartextRemoteAccess)
    );
    assert!(html.contains(strings_en().nothing_seen));
}

/// A session older than the SMB file extraction: `smb_files` added after its import is "not
/// analyzed", never "nothing seen", and its rule is skipped.
#[test]
fn smb_files_added_after_the_import_are_not_analyzed() {
    let (_t, s) = handmade();
    s.conn()
        .execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES (?1, 'smb_files')",
            [netsift_store::session::TABLES_ADDED_AFTER_IMPORT],
        )
        .unwrap();
    // A row the rule would count if the table were read.
    s.conn()
        .execute_batch(
            "INSERT INTO smb_files (flow_id, seq, ts, end_ts, client_ip, server_ip, path, \
               direction, status) VALUES (3, 1, 1500, 1500, '10.0.0.1', '203.0.113.7', 'x.exe', \
               'write', 'complete');",
        )
        .unwrap();
    let options = ReportOptions::new(ReportKind::Technical, Lang::En)
        .with_sections([Section::Findings, Section::Files]);
    let (r, html) = generate(s.conn(), &options);
    let files = r
        .modules
        .iter()
        .find(|m| m.module == model::Module::SmbFiles)
        .unwrap();
    assert!(!files.analyzed);
    assert!(files.metrics.is_empty() && files.lists.is_empty());
    assert!(html.contains(strings_en().not_analyzed));
    assert!(
        r.findings
            .iter()
            .all(|f| f.rule != model::RuleId::SmbExecutableWrite)
    );
    assert!(
        r.observed
            .modules
            .iter()
            .all(|(m, _)| *m != model::Module::SmbFiles)
    );
}

fn strings_en() -> &'static i18n::Strings {
    i18n::strings(Lang::En)
}

/// A session written by hand: hostile texts in the columns that only SQL can fill easily.
fn handmade() -> (tempfile::TempDir, Session) {
    let tmp = tempfile::TempDir::new().unwrap();
    let s = Session::open(tmp.path().join("s"), OpenMode::ReadWrite).unwrap();
    let h = HOSTILE;
    s.conn()
        .execute_batch(&format!(
            "INSERT INTO chunks (id, seq, path, format, status, packets, bytes, file_size, first_ts, last_ts, head_hash) \
             VALUES (0, 1, '/x/{h}.pcapng', 'pcapng', 'ok', 10, 1000, 2000, 1000, 9000, '{h}'); \
             INSERT INTO anomalies (kind, chunk_id, ts) VALUES ('time_gap', 0, 5000); \
             INSERT INTO hosts (ip, names, country, category, first_ts, last_ts) VALUES \
               ('10.0.0.1', '[\"{h}\"]', NULL, 'private', 1000, 9000), \
               ('203.0.113.7', '[\"</style>\"]', 'FR', 'public', 1000, 2000); \
             INSERT INTO host_traffic (ip, bytes_sent, bytes_received) VALUES ('10.0.0.1', 500, 70), ('203.0.113.7', 70, 500); \
             INSERT INTO flows (id, transport, src_ip, src_port, dst_ip, dst_port, first_ts, last_ts, bytes_fwd, bytes_rev, \
               packets_fwd, packets_rev, app_proto, tcp_state) VALUES \
               (3, 6, '10.0.0.1', 40000, '203.0.113.7', 443, 1000, 2000, 500, 70, 4, 3, 'tls', 'closed'), \
               (8, 17, '10.0.0.1', 5353, '10.0.0.2', 53, 8000, 8500, 60, 0, 1, 0, '{h}', NULL); \
             INSERT INTO conversations (src_ip, dst_ip, first_ts, last_ts, bytes_fwd, bytes_rev, packets_fwd, packets_rev, flows) \
               VALUES ('10.0.0.1', '203.0.113.7', 1000, 2000, 500, 70, 4, 3, 1); \
             INSERT INTO timeseries (bucket_s, proto, bytes, packets) VALUES (0, 'tls', 570, 7), (0, '{h}', 60, 1); \
             INSERT INTO tls_sessions (id, ts, client_ip, client_port, server_ip, server_port, sni, version, ja3_hash, ja4, \
               outcome, cert_status, leaf_sha256) VALUES (3, 1500, '10.0.0.1', 40000, '203.0.113.7', 443, '{h}', 769, '{h}', \
               't13d', 'complete', 'present', 'ab'); \
             INSERT INTO tls_certificates (sha256, sha1, size, subject_cn, issuer_cn) VALUES ('ab', 'cd', 10, '{h}', '</style>'); \
             INSERT INTO dns_messages (ts, transport, proto, client_ip, client_port, server_ip, server_port, txid, opcode, qname, \
               qtype, has_query, has_response) VALUES (8100, 17, 'dns', '10.0.0.1', 5353, '10.0.0.2', 53, 1, 'QUERY', '{h}', 'A', 1, 0); \
             INSERT INTO objects (sha256, size, mime, occurrences, first_ts, last_ts, flow_id, seq, client_ip, server_ip, \
               server_port, uri, format, category, mismatch, declared_type) VALUES ('ee', 10, 'application/x-dosexec', 1, 1600, \
               1600, 3, 0, '10.0.0.1', '203.0.113.7', 443, '/{h}/invoice\u{202e}fdp.exe', 'exe', 'executable', 1, '{h}'); \
             INSERT INTO credentials (fingerprint, protocol, kind, secret_state, flow_id, client_ip, server_ip, username, \
               domain, secret, first_ts, last_ts) VALUES ('f', 'http', 'http-basic', 'plaintext', 3, '10.0.0.1', \
               '203.0.113.7', '{h}', '</style>', 'TopSecret-{h}', 1700, 1700); \
             INSERT INTO meta (key, value) VALUES ('stats.first_ts', '1000'), ('stats.last_ts', '9000'), ('stats.packets', '8');"
        ))
        .unwrap();
    (tmp, s)
}

#[test]
fn handmade_hostile_rows_are_escaped() {
    let (_t, s) = handmade();
    for lang in [Lang::En, Lang::Fr] {
        for show in [false, true] {
            let options = ReportOptions {
                show_credentials: show,
                ..ReportOptions::new(ReportKind::Technical, lang)
            };
            let (report, html) = generate(s.conn(), &options);
            assert_safe(&html);
            assert!(html.contains("invoice[U+202E]fdp.exe"));
            assert_eq!(html.contains("TopSecret-"), show);
            assert!(
                report
                    .findings
                    .iter()
                    .any(|f| f.rule == model::RuleId::MisleadingDocument)
            );
            assert!(
                report
                    .findings
                    .iter()
                    .any(|f| f.rule == model::RuleId::ObsoleteTls)
            );
        }
    }
}

#[test]
fn the_range_filters_records_and_folded_items() {
    let (_t, s) = handmade();
    let whole = ReportOptions::new(ReportKind::Technical, Lang::En);
    let (all, _) = generate(s.conn(), &whole);
    assert_eq!(all.volume.flows, 2);
    assert_eq!(all.volume.hosts, 2);
    let dns = |r: &Report| {
        r.modules
            .iter()
            .find(|m| m.module == model::Module::Dns)
            .and_then(|m| m.metrics.first())
            .map(|m| m.value)
    };
    assert_eq!(dns(&all), Some(1));

    // [7000, 9001): the DNS query and the UDP flow, not the TLS session nor its flow.
    let late = ReportOptions {
        range: TimeRange::new(7000, 9001),
        ..whole.clone()
    };
    let (r, html) = generate(s.conn(), &late);
    assert_eq!(r.volume.flows, 1);
    assert_eq!(r.volume.hosts, 1, "the public host ended at 2000");
    assert_eq!(dns(&r), Some(1));
    assert!(
        r.findings
            .iter()
            .all(|f| f.rule != model::RuleId::ObsoleteTls)
    );
    assert!(
        r.findings
            .iter()
            .all(|f| f.rule != model::RuleId::CleartextCredentials)
    );
    let hosts = r.hosts.as_ref().unwrap();
    assert_eq!(hosts.flows.len(), 1);
    assert_eq!(hosts.flows[0].id, 8);
    assert_eq!(
        hosts.conversations.len(),
        1,
        "summed from the flows in the range"
    );
    assert!(html.contains(strings_en().range_note));
    // Source files and anomalies stay those of the session.
    assert_eq!(r.sources.as_ref().unwrap().chunks, 1);
    assert_eq!(r.volume.anomalies, 1);

    // A range outside the session: empty but valid.
    let outside = ReportOptions {
        range: TimeRange::new(100_000, 200_000),
        ..whole
    };
    let (r, html) = generate(s.conn(), &outside);
    assert_eq!(r.volume.flows, 0);
    assert_eq!(r.findings, []);
    assert!(html.contains(strings_en().empty_range));
}

#[test]
fn sections_select_the_parts_read() {
    let (_t, s) = handmade();
    let options = ReportOptions::new(ReportKind::Technical, Lang::Fr)
        .with_sections([Section::Web, Section::Findings]);
    let (r, html) = generate(s.conn(), &options);
    assert_eq!(r.sections, [Section::Findings, Section::Web]);
    assert!(r.sources.is_none() && r.hosts.is_none() && r.credentials.is_none());
    assert!(r.modules.iter().all(|m| m.module.section() == Section::Web));
    assert_eq!(r.modules.len(), 3);
    assert!(html.contains("id=\"web\""));
    assert!(!html.contains("id=\"sources\""));

    let summary = ReportOptions::new(ReportKind::Summary, Lang::En);
    let (r, _) = generate(s.conn(), &summary);
    assert!(r.modules.is_empty() && r.hosts.is_none());
    assert_ne!(r.findings, []);
    assert!(
        r.observed
            .modules
            .iter()
            .any(|(m, _)| *m == model::Module::Tls)
    );
}

#[test]
fn progress_reaches_the_total_and_cancellation_stops() {
    let (_t, s) = handmade();
    let options = ReportOptions::new(ReportKind::Technical, Lang::En);
    let mut seen = Vec::new();
    build(
        s.conn(),
        &input("x"),
        &options,
        generator(),
        &CancelFlag::new(),
        &mut |p| seen.push(p),
    )
    .unwrap();
    let last = seen.last().unwrap();
    assert_eq!(last.done, last.total);
    assert!(seen.windows(2).all(|w| w[0].done < w[1].done));

    // Cancelled during the build: the next step stops it.
    let cancel = CancelFlag::new();
    let flag = cancel.clone();
    let result = build(
        s.conn(),
        &input("x"),
        &options,
        generator(),
        &cancel,
        &mut |p| {
            if p.done == 2 {
                flag.cancel();
            }
        },
    );
    assert!(matches!(result, Err(ReportError::Cancelled)), "{result:?}");

    // The connection is still usable after an interrupted build.
    let n: i64 = s
        .conn()
        .query_row("SELECT count(*) FROM flows", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 2);
}

#[test]
fn files_are_written_once_and_partial_files_removed() {
    let tmp = tempfile::TempDir::new().unwrap();
    let dest = tmp.path().join("r.html");
    assert_eq!(write_file(b"abc", &dest).unwrap(), 3);
    assert_eq!(std::fs::read_to_string(&dest).unwrap(), "abc");
    assert!(matches!(
        write_file(b"x", &dest),
        Err(ReportError::DestinationExists(_))
    ));
    assert_eq!(std::fs::read_to_string(&dest).unwrap(), "abc");
    assert!(!part_path(&dest).exists());

    for name in [
        "a.html.part",
        "b.html",
        "c.pcapng.part",
        "d.pdf.part",
        "e.pdf",
    ] {
        std::fs::write(tmp.path().join(name), "").unwrap();
    }
    assert_eq!(remove_orphan_parts(tmp.path()), 2);
    assert!(tmp.path().join("e.pdf").exists());
    assert!(tmp.path().join("c.pcapng.part").exists());
    assert_eq!(remove_orphan_parts(&tmp.path().join("missing")), 0);
}

#[test]
fn reports_are_reproducible() {
    let (_t, s) = handmade();
    let options = ReportOptions {
        generated_at_ns: 1_794_146_592_000_000_000,
        ..ReportOptions::new(ReportKind::Summary, Lang::Fr)
    };
    let (_, a) = generate(s.conn(), &options);
    let (_, b) = generate(s.conn(), &options);
    assert_eq!(a, b);
    assert!(a.contains("2026-11-08 14:03:12 UTC"));
}

/// Text of the PDF of a report, checked (structure, nothing active) and read back.
fn pdf_text(report: &Report) -> (crate::pdf::tests::Inspected, String) {
    let bytes = render(report, Format::Pdf).unwrap();
    let pdf = crate::pdf::tests::inspect(&bytes);
    let text = crate::pdf::tests::squeezed(&pdf.text);
    (pdf, text)
}

#[test]
fn hostile_capture_stays_text_in_the_pdf() {
    let tmp = tempfile::TempDir::new().unwrap();
    let (catalog, id) = imported(tmp.path());
    let session = catalog.open_session(&id, OpenMode::ReadOnly).unwrap();
    let sq = crate::pdf::tests::squeezed;
    for kind in [ReportKind::Summary, ReportKind::Technical] {
        for lang in [Lang::En, Lang::Fr] {
            let (report, _) = generate(session.conn(), &ReportOptions::new(kind, lang));
            let (pdf, text) = pdf_text(&report);
            let s = i18n::strings(lang);
            let title = match kind {
                ReportKind::Summary => s.title_summary,
                ReportKind::Technical => s.title_technical,
            };
            assert_eq!(pdf.title.as_deref(), Some(title));
            assert_eq!(pdf.lang.as_deref(), Some(lang.as_str()));
            assert!(!pdf.xmp.contains("alert(1)"), "no session name in XMP");
            assert!(text.contains(&sq(title)));
            assert!(text.contains(&sq(&i18n::page_of(lang, 1, pdf.pages))));
            assert!(!text.contains(PASSWORD), "secret printed by default");
            assert!(
                text.contains(&sq(&format!("capture {HOSTILE}"))),
                "session name"
            );
            if kind == ReportKind::Technical {
                for expected in [
                    "x<script>alert(1)</script>.evil.test",
                    "</style><script>alert(2)</script>.test",
                    "Mozilla<script>alert(4)</script>[U+202E]fdp.exe",
                    "<b>bob</b>",
                ] {
                    assert!(text.contains(expected), "{expected} missing");
                }
                for section in [Section::Findings, Section::Sources, Section::Appendix] {
                    assert!(text.contains(&sq(i18n::section(lang, section))));
                }
            } else {
                assert!(text.contains(&sq(s.recommendations)));
            }
        }
    }
}

#[test]
fn pdf_credentials_are_masked_unless_asked() {
    let (_t, s) = handmade();
    let base = ReportOptions::new(ReportKind::Technical, Lang::En);
    let (report, _) = generate(s.conn(), &base);
    let (_, text) = pdf_text(&report);
    assert!(!text.contains("TopSecret-"));
    assert!(text.contains("invoice[U+202E]fdp.exe"));
    let shown = ReportOptions {
        show_credentials: true,
        ..base
    };
    let (report, _) = generate(s.conn(), &shown);
    let (_, text) = pdf_text(&report);
    assert!(text.contains(&format!("TopSecret-{HOSTILE}")));
    let summary = ReportOptions {
        show_credentials: true,
        ..ReportOptions::new(ReportKind::Summary, Lang::Fr)
    };
    let (report, _) = generate(s.conn(), &summary);
    let (_, text) = pdf_text(&report);
    assert!(!text.contains("TopSecret-"));
}

#[test]
fn a_very_long_hostile_name_wraps_inside_the_page() {
    let (_t, s) = handmade();
    let long = format!("{}\u{202e}{HOSTILE}", "n".repeat(150));
    s.conn()
        .execute(
            "UPDATE dns_messages SET qname = ?1",
            rusqlite::params![long],
        )
        .unwrap();
    let (report, _) = generate(
        s.conn(),
        &ReportOptions::new(ReportKind::Technical, Lang::En),
    );
    let (_, text) = pdf_text(&report);
    // Cut to 160 characters by the model, made visible by the composition, wrapped by the PDF.
    let shown = crate::text::visible_within(&model::bounded(&long), model::MAX_TEXT + 1);
    assert!(
        text.contains(&crate::pdf::tests::squeezed(&shown)),
        "{shown}"
    );
}

#[test]
fn invisible_characters_do_not_grow_a_report() {
    let (_t, s) = handmade();
    let secret = "\u{200b}".repeat(4000);
    let name = "\u{202e}".repeat(160);
    s.conn()
        .execute(
            "UPDATE credentials SET secret = ?1, username = ?2",
            rusqlite::params![secret, name],
        )
        .unwrap();
    let options = ReportOptions {
        show_credentials: true,
        ..ReportOptions::new(ReportKind::Technical, Lang::En)
    };
    let (report, html) = generate(s.conn(), &options);
    // Each text keeps its bound once its invisible characters are shown.
    let longest_run = |token: &str| {
        html.split(|c: char| c != '[' && !token.contains(c))
            .map(|run| run.matches(token).count())
            .max()
            .unwrap_or(0)
    };
    assert!(longest_run("[U+200B]") <= model::MAX_SECRET / 8);
    assert!(longest_run("[U+202E]") <= (model::MAX_TEXT + 1) / 8);
    assert!(longest_run("[U+202E]") > 0);
    let doc = compose::compose(&report);
    let longest = doc
        .blocks
        .iter()
        .filter_map(|b| match b {
            doc::Block::Table(t) => t.rows.iter().flatten().map(|c| c.chars().count()).max(),
            _ => None,
        })
        .max()
        .unwrap();
    assert!(longest <= model::MAX_SECRET, "{longest}");
    let (pdf, _) = pdf_text(&report);
    assert!(pdf.pages < 40, "{} pages", pdf.pages);
}

#[test]
fn source_files_show_the_codec_of_each_chunk() {
    let (_t, s) = handmade();
    s.conn()
        .execute_batch(
            "UPDATE chunks SET codec = 'none'; \
             INSERT INTO chunks (id, seq, path, format, compressed, codec, status, packets, bytes, file_size) VALUES \
               (1, 2, '/x/b.pcapng.zst', 'pcapng', 1, 'zstd', 'ok', 1, 10, 20), \
               (2, 3, '/x/c', 'pcap', 1, 'lz4', 'ok', 1, 10, 20), \
               (3, 4, '/x/d', 'pcap', 1, NULL, 'ok', 1, 10, 20);",
        )
        .unwrap();
    for (lang, compressed) in [(Lang::En, "compressed"), (Lang::Fr, "compressé")] {
        let (report, _) = generate(s.conn(), &ReportOptions::new(ReportKind::Technical, lang));
        let doc = compose::compose(&report);
        let rows = doc
            .blocks
            .iter()
            .find_map(|b| match b {
                doc::Block::Table(t)
                    if t.caption.as_deref() == Some(i18n::strings(lang).source_files) =>
                {
                    Some(t.rows.clone())
                }
                _ => None,
            })
            .unwrap();
        let formats: Vec<&str> = rows
            .iter()
            .map(|r| {
                let status = &r[2];
                &status[status.find('(').unwrap()..]
            })
            .collect();
        assert_eq!(
            formats,
            [
                "(pcapng)".to_owned(),
                "(pcapng, zstd)".to_owned(),
                "(pcap, LZ4)".to_owned(),
                format!("(pcap, {compressed})"),
            ]
        );
    }
}
