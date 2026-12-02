//! Credentials of several analyzer groups over the same synthetic captures (real flow layer):
//! `credentials` (traffic), `http` (web) and `smb` (files), built by the registry as the engine
//! builds them.

use netsift_analyze::{
    Analyzer, AnalyzerConfig, AnalyzerId, Credential, FilesRecord, MessagingRecord, Record,
    Registry, TrafficRecord, WebRecord,
};
use netsift_analyze_core::testutil::run;
use netsift_fixtures::Scenario;
use netsift_fixtures::credentials as fx;
use netsift_fixtures::scenario::{SmbNtlm, TcpOptions};
use netsift_fixtures::scenarios::hosts;

/// The built-in analyzer `id`, as instantiated for one engine shard.
fn analyzer(id: &'static str) -> Box<dyn Analyzer<Record>> {
    let mut shard = Registry::builtin(AnalyzerConfig::default())
        .filtered(|i| i == AnalyzerId(id))
        .build_shard();
    assert_eq!(shard.len(), 1, "{id}");
    shard.remove(0)
}

fn creds_of(id: &'static str, sc: &Scenario) -> Vec<Credential> {
    run(analyzer(id).as_mut(), sc.packets())
        .into_iter()
        .filter_map(|r| match r {
            Record::Files(FilesRecord::Credential(c))
            | Record::Messaging(MessagingRecord::Credential(c))
            | Record::Traffic(TrafficRecord::Credential(c))
            | Record::Web(WebRecord::Credential(c)) => Some(c),
            _ => None,
        })
        .collect()
}

/// One line per credential, secrets included (fixture values only).
fn render(all: &[Credential]) -> String {
    let opt = |o: &Option<String>| o.clone().unwrap_or_else(|| "-".to_owned());
    all.iter()
        .map(|c| {
            let ep = |e: Option<netsift_analyze::flow::Endpoint>| {
                e.map_or_else(|| "-".to_owned(), |e| format!("{}:{}", e.ip, e.port))
            };
            let details: Vec<String> = c.details.iter().map(|(k, v)| format!("{k}={v}")).collect();
            format!(
                "{}/{} {} -> {} user={} domain={} ws={} {} secret={} mode={} line={} [{}]",
                c.source_protocol,
                c.kind,
                ep(c.client),
                ep(c.server),
                opt(&c.username),
                opt(&c.domain),
                opt(&c.workstation),
                c.secret_state.as_str(),
                opt(&c.secret),
                c.hashcat_mode
                    .map_or_else(|| "-".to_owned(), |m| m.to_string()),
                opt(&c.hashcat_line),
                details.join(" "),
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn http_basic_proxy_forms_and_ntlm() {
    let mut sc = Scenario::new();
    let ws = hosts::workstation();
    let intranet = fx::credential_hosts::intranet();
    fx::http_basic(&mut sc, ws, intranet, "admin", "basic-pw", false);
    fx::http_basic(
        &mut sc,
        ws,
        fx::credential_hosts::proxy(),
        "px",
        "proxy-pw",
        true,
    );
    fx::http_ntlm(&mut sc, ws, intranet, &SmbNtlm::v2("mmartin", "CONTOSO"));
    // Login form in a body, and a password in a query string.
    let mut s = sc.tcp_open(ws, intranet, &TcpOptions::new(80));
    let body = b"login=jdoe&pass_word=x&password=form%20pw&remember=1";
    s.client_send(
        format!(
            "POST /login?next=%2F HTTP/1.1\r\nHost: intranet.example.test\r\n\
             Content-Type: application/x-www-form-urlencoded; charset=UTF-8\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .as_bytes(),
    );
    s.client_send(body);
    s.server_send(b"HTTP/1.1 302 Found\r\nLocation: /\r\nContent-Length: 0\r\n\r\n");
    s.client_send(b"GET /api?user=svc&pwd=q-pw HTTP/1.1\r\nHost: intranet.example.test\r\n\r\n");
    s.server_send(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    // A search form without password: nothing.
    s.client_send(b"GET /search?q=password HTTP/1.1\r\nHost: intranet.example.test\r\n\r\n");
    s.server_send(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    s.close();

    let all = creds_of("http", &sc);
    insta::assert_snapshot!(render(&all));
    assert_eq!(all.len(), 5, "{}", render(&all));
}

#[test]
fn showcase_records() {
    // Every emitter of the showcase, through the three analyzers that emit credentials.
    let mut sc = Scenario::new();
    fx::credentials_showcase(&mut sc);
    let mut all = creds_of("credentials", &sc);
    all.extend(creds_of("http", &sc));
    all.extend(creds_of("smb", &sc));
    all.sort_by_key(|c| c.ts);
    insta::assert_snapshot!(render(&all));
    // Debug never shows a secret.
    for c in &all {
        let debug = format!("{c:?}");
        if let Some(secret) = &c.secret {
            assert!(
                !debug.contains(secret.as_str()) || secret.is_empty(),
                "{debug}"
            );
        }
        if let Some(line) = &c.hashcat_line {
            assert!(!debug.contains(line.as_str()), "{debug}");
        }
    }
}
