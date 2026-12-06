//! Credentials of the period. The secret (plain-text password, hashcat line) is read only when the
//! report was asked with `show_credentials`: otherwise it never leaves the database.

use netsift_store::Connection;
use netsift_store::query::table_analyzed;

use super::{Window, count, endpoint, label, rows, text, top, unsigned};
use crate::Result;
use crate::model::{CredentialLine, CredentialsData, MAX_CREDENTIALS};

const OVERLAP: &str = "first_ts < ?2 AND last_ts >= ?1";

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
    // The secret column is not even selected when it must not be shown.
    let secret = if show_secrets {
        "coalesce(secret, hashcat_line)"
    } else {
        "NULL"
    };
    let sql = format!(
        "SELECT protocol, kind, secret_state, client_ip, client_port, server_ip, server_port, \
         username, domain, (secret IS NOT NULL OR hashcat_line IS NOT NULL), {secret}, flow_id, \
         first_ts, seen_count FROM credentials WHERE {OVERLAP} \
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
