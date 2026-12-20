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

#[test]
fn http_digest_json_logins_and_oauth_tokens() {
    // Digest (identity only), a JSON login, OAuth tokens in JSON and in a
    // form-encoded response, and a login form sent without Content-Type.
    let mut sc = Scenario::new();
    let (ws, server) = (hosts::workstation(), hosts::web_server());
    fx::http_digest(&mut sc, ws, server, "webadmin", fx::DIGEST_RESPONSE);
    fx::http_json_login(&mut sc, ws, server, "dave", "json-pw", ("at-1", "rt-1"));
    let mut s = sc.tcp_open(ws, server, &TcpOptions::new(80));
    let body = b"grant_type=password&username=erin&password=untyped-pw";
    s.client_send(
        format!(
            "POST /oauth/token HTTP/1.1\r\nHost: auth.example.test\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .as_bytes(),
    );
    s.client_send(body);
    let reply = b"access_token=at-form&token_type=bearer&expires_in=60";
    s.server_send(
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n",
            reply.len()
        )
        .as_bytes(),
    );
    s.server_send(reply);
    // A JSON body without any credential, and an error carrying a token field: nothing.
    let body = br#"{"query":"password reset","page":2}"#;
    s.client_send(
        format!(
            "POST /search HTTP/1.1\r\nHost: auth.example.test\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .as_bytes(),
    );
    s.client_send(body);
    let reply = br#"{"error":"invalid_grant","access_token":"at-error"}"#;
    s.server_send(
        format!(
            "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            reply.len()
        )
        .as_bytes(),
    );
    s.server_send(reply);
    s.close();

    let all = creds_of("http", &sc);
    insta::assert_snapshot!(render(&all));
    assert!(
        all.iter()
            .all(|c| c.hashcat_line.is_none() && c.hashcat_mode.is_none())
    );
    // Digest is an identity only: neither its response nor its nonce is kept (like SIP Digest).
    let digest = all.iter().find(|c| c.kind == "http-digest").unwrap();
    assert!(digest.secret.is_none());
    let debug = format!("{all:?} {:?}", digest.details);
    for value in [fx::DIGEST_RESPONSE, "dcd98b7102dd2f0e8b11d0f600bfb0c093"] {
        assert!(!debug.contains(value), "{debug}");
    }
}

#[test]
fn mail_literals_apop_and_sasl_identities() {
    let mut sc = Scenario::new();
    let (ws, mail) = (hosts::workstation(), fx::credential_hosts::mail_server());
    // LITERAL+ (no continuation), the literal followed by a quoted password on the same line.
    let mut s = sc.tcp_open(ws, mail, &TcpOptions::new(143));
    s.server_send(b"* OK [CAPABILITY IMAP4rev1 LITERAL+] ready\r\n");
    s.client_send(b"a1 LOGIN {5+}\r\nalice \"pw one\"\r\n");
    s.server_send(b"a1 NO [AUTHENTICATIONFAILED] Invalid credentials\r\n");
    // A password literal spanning a line break, then accepted.
    s.client_send(b"a2 LOGIN alice {8}\r\n");
    s.server_send(b"+ go\r\n");
    s.client_send(b"pw\r\n two\r\n");
    s.server_send(b"a2 OK LOGIN completed\r\n");
    // A literal over the bound: ignored, and the session goes on.
    s.client_send(b"a3 LOGIN alice {999999}\r\n");
    s.server_send(b"a3 BAD too long\r\n");
    // A literal refused by the server: the next line is a command, not the literal.
    s.client_send(b"a4 LOGIN {5}\r\n");
    s.server_send(b"a4 NO literals refused\r\n");
    s.client_send(b"a5 LOGOUT\r\n");
    s.server_send(b"* BYE\r\na5 OK LOGOUT completed\r\n");
    s.close();
    fx::pop3_apop(
        &mut sc,
        ws,
        mail,
        "frank",
        "c4c9334bac560ecc979e58001b3e22fb",
    );
    fx::smtp_auth_ntlm(&mut sc, ws, mail, &SmbNtlm::v2("gmartin", "CONTOSO"));
    fx::smtp_auth_gssapi(&mut sc, ws, mail, "CORP.EXAMPLE", "mail.example.test");
    fx::ldap_sasl_ntlm(
        &mut sc,
        ws,
        fx::credential_hosts::directory(),
        &SmbNtlm::v1("hlopez", "CONTOSO"),
    );
    fx::ldap_sasl_kerberos(
        &mut sc,
        ws,
        fx::credential_hosts::directory(),
        "CORP.EXAMPLE",
        "dc01.corp.example",
    );

    let all = creds_of("credentials", &sc);
    insta::assert_snapshot!(render(&all).replace("\r\n", "<CRLF>"));
    // SASL NTLM and Kerberos are identities only; APOP shows its digest without a recovery line.
    assert!(all.iter().all(|c| c.hashcat_line.is_none()));
}
