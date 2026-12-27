//! Credentials of the period. The secret (plain-text password, hashcat line) is read only when the
//! report was asked with `show_credentials`: otherwise it never leaves the database. An access
//! token, or a secret of a type the report does not know, is never read, whatever the option
//! (ADR-070).

use netsift_store::Connection;
use netsift_store::query::table_analyzed;

use super::{Window, count, endpoint, label, rows, text, top, unsigned};
use crate::Result;
use crate::model::{CredentialLine, CredentialsData, MAX_CREDENTIALS, SecretKind};

const OVERLAP: &str = "first_ts < ?2 AND last_ts >= ?1";

/// Kind of secret of each credential type the analyzers emit (`Credential::kind`), checked
/// against them by the tests. A type missing here is [`SecretKind::Unknown`] and never printed.
/// `ntlm`, `kerberos` and `http-digest` keep no secret but their recovery lines, if any, come from
/// a password. An MQTT secret is a password unless its analyzer marked it as the user name (or its
/// query of secrets) with a `secret_field` detail, see [`token_secret`]: a token sent as the
/// password stays a password (ADR-070).
pub const SECRET_KINDS: &[(&str, SecretKind)] = &[
    ("ftp", SecretKind::Password),
    ("http-basic", SecretKind::Password),
    ("http-digest", SecretKind::Password),
    ("http-form", SecretKind::Password),
    ("ibm-mq", SecretKind::Password),
    ("ibm-mq-csp", SecretKind::Password),
    ("kerberos", SecretKind::Password),
    ("ldap", SecretKind::Password),
    ("mail", SecretKind::Password),
    ("mqtt", SecretKind::Password),
    ("ntlm", SecretKind::Password),
    ("ntlmv1", SecretKind::Password),
    ("ntlmv2", SecretKind::Password),
    ("oauth-token", SecretKind::Token),
    ("sip-bearer", SecretKind::Token),
    ("sip-digest", SecretKind::Password),
    ("snmp", SecretKind::Other),
    ("telnet", SecretKind::Password),
];

/// SQL condition of a credential whose secret is an access token: a type listed as a token in
/// [`SECRET_KINDS`], or the token (or the query of secrets) an MQTT client sent as its user name,
/// which its analyzer marks with a `secret_field` detail. The details are compact JSON pairs: a
/// quote inside a value is escaped, so only a key matches `["secret_field",`.
pub fn token_secret() -> String {
    format!(
        "(kind IN ({}) OR (kind = 'mqtt' AND instr(details, '[\"secret_field\",') > 0))",
        kinds_of(SecretKind::Token)
    )
}

/// The types of [`SECRET_KINDS`] of a kind, as an SQL list (`'a', 'b'`; constants, never input).
fn kinds_of(kind: SecretKind) -> String {
    let list: Vec<String> = SECRET_KINDS
        .iter()
        .filter(|(_, k)| *k == kind)
        .map(|(name, _)| format!("'{name}'"))
        .collect();
    if list.is_empty() {
        "NULL".to_owned()
    } else {
        list.join(", ")
    }
}

/// Code of [`SecretKind`] of a credential, as an SQL expression: tokens first (an MQTT user name),
/// then the listed types, anything else unknown.
fn secret_kind_sql() -> String {
    let p = SecretKind::Password;
    let o = SecretKind::Other;
    format!(
        "CASE WHEN {} THEN 'token' WHEN kind IN ({}) THEN '{}' WHEN kind IN ({}) THEN '{}' \
         ELSE 'unknown' END",
        token_secret(),
        kinds_of(p),
        p.as_code(),
        kinds_of(o),
        o.as_code()
    )
}

pub fn read(conn: &Connection, w: Window, show_secrets: bool) -> Result<CredentialsData> {
    if !table_analyzed(conn, "credentials")? {
        return Ok(CredentialsData {
            total: 0,
            plaintext: 0,
            recoverable: 0,
            by_protocol: Vec::new(),
            items: Vec::new(),
        });
    }
    // The secret column is not even selected when it must not be shown, nor for a token or a
    // type the report does not know.
    let kind = secret_kind_sql();
    let secret = if show_secrets {
        format!("CASE WHEN {kind} IN ('password', 'other') THEN coalesce(secret, hashcat_line) END")
    } else {
        "NULL".to_owned()
    };
    let sql = format!(
        "SELECT protocol, kind, secret_state, client_ip, client_port, server_ip, server_port, \
         username, domain, (secret IS NOT NULL OR hashcat_line IS NOT NULL), {secret}, flow_id, \
         first_ts, seen_count, {kind} FROM credentials WHERE {OVERLAP} \
         ORDER BY CASE secret_state WHEN 'plaintext' THEN 0 WHEN 'recoverable' THEN 1 ELSE 2 END, \
                  first_ts, id LIMIT {MAX_CREDENTIALS}"
    );
    let items = rows(conn, &sql, w, |r| {
        let client: Option<String> = r.get(3)?;
        let server: Option<String> = r.get(5)?;
        Ok(CredentialLine {
            protocol: label(r, 0)?,
            kind: label(r, 1)?,
            state: label(r, 2)?,
            client: client.map(|ip| endpoint(&ip, r.get(4).ok().flatten())),
            server: server.map(|ip| endpoint(&ip, r.get(6).ok().flatten())),
            username: text(r, 7)?,
            domain: text(r, 8)?,
            secret_kind: SecretKind::from_code(&label(r, 14)?),
            has_secret: r.get::<_, i64>(9)? != 0,
            secret: if show_secrets {
                let s = label(r, 10)?;
                (!s.is_empty()).then(|| crate::model::bounded_to(&s, crate::model::MAX_SECRET))
            } else {
                None
            },
            flow: r.get::<_, Option<i64>>(11)?.map(unsigned),
            first_ns: r.get(12)?,
            seen: unsigned(r.get(13)?),
        })
    })?;
    Ok(CredentialsData {
        total: count(
            conn,
            &format!("SELECT count(*) FROM credentials WHERE {OVERLAP}"),
            w,
        )?,
        plaintext: count(
            conn,
            &format!(
                "SELECT count(*) FROM credentials WHERE secret_state = 'plaintext' AND {OVERLAP}"
            ),
            w,
        )?,
        recoverable: count(
            conn,
            &format!(
                "SELECT count(*) FROM credentials WHERE secret_state = 'recoverable' AND {OVERLAP}"
            ),
            w,
        )?,
        by_protocol: top(
            conn,
            &format!("SELECT protocol, count(*) FROM credentials WHERE {OVERLAP} GROUP BY 1"),
            w,
        )?,
        items,
    })
}
