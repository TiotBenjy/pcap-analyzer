//! Entry point of the `http_auth` cargo-fuzz target (`fuzz/`, feature `fuzzing`, never enabled
//! by the application), re-exported by `netsift_analyze::fuzz`. It reaches the private HTTP
//! credential parsers without widening the public API.

use std::net::{IpAddr, Ipv4Addr};

use netsift_flow::{Endpoint, FlowId, FlowKey};

use crate::http::{BodyState, HttpHeader, MessageView, Role};
use crate::record::WebRecord;

/// Most header lines taken from one input.
const MAX_HEADERS: usize = 64;

/// HTTP credentials (`http::auth`): Basic, Digest and NTLM / Negotiate headers, login forms
/// (urlencoded or JSON) and query strings, OAuth token responses, and the masking of a body
/// preview (`http::redact::mask_preview`).
///
/// Input: a request target on the first line, then `Name: value` header lines, an empty line
/// and the body. The headers are first seen in a response (a `WWW-Authenticate` NTLM challenge
/// is remembered), then in a request, as on a real connection, then in a `200` response (a
/// token response). Returns the number of credentials emitted.
pub fn http_auth(data: &[u8]) -> usize {
    let (head, body) = split_head(data);
    let text = String::from_utf8_lossy(head);
    let mut lines = text.lines();
    let target = lines.next().unwrap_or_default();
    let headers: Vec<HttpHeader> = lines
        .filter_map(|l| l.split_once(':'))
        .take(MAX_HEADERS)
        .map(|(n, v)| HttpHeader {
            name: n.trim().to_owned(),
            value: v.trim().to_owned(),
        })
        .collect();
    let key = FlowKey {
        proto: 6,
        client: Endpoint {
            ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            port: 49152,
        },
        server: Endpoint {
            ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            port: 80,
        },
    };
    let mut state = crate::http::auth::AuthState::default();
    let mut out: Vec<WebRecord> = Vec::new();
    for (role, method, status) in [
        (Role::Response, None, Some(401)),
        (Role::Request, Some("POST"), None),
        (Role::Response, None, Some(200)),
    ] {
        let view = MessageView {
            flow: FlowId(1),
            key: &key,
            role,
            ts_ns: 0,
            frame: 0,
            method,
            target: method.map(|_| target),
            status,
            headers: &headers,
            state: BodyState::Complete,
            body,
            body_complete: true,
        };
        crate::http::auth::inspect(&view, &mut state, &mut out);
    }
    let content_type = headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("content-type"))
        .map(|h| h.value.as_str());
    let _ = crate::http::redact::mask_preview(content_type, &String::from_utf8_lossy(body));
    for record in &out {
        // Formatting must not panic either (secrets are redacted by `Debug`).
        let _ = format!("{record:?}");
    }
    out.len()
}

/// Splits at the first empty line (`\n\n`).
fn split_head(data: &[u8]) -> (&[u8], &[u8]) {
    for (i, w) in data.windows(2).enumerate() {
        if w == b"\n\n" {
            return (
                data.get(..i).unwrap_or_default(),
                data.get(i + 2..).unwrap_or_default(),
            );
        }
    }
    (data, &[])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_point_accepts_any_bytes() {
        let samples: [&[u8]; 5] = [
            b"",
            b"\x00\x00\x00\x04\xfeSMB",
            b"NTLMSSP\x00\x03\x00\x00\x00",
            b"/login?password=x\nAuthorization: Basic dTpw\n\npassword=a%2",
            b"\x30\x03\x02\x01\x00",
        ];
        for s in samples {
            let _ = http_auth(s);
        }
    }

    #[test]
    fn http_auth_reaches_basic_and_form_credentials() {
        assert_eq!(http_auth(b"/x\nAuthorization: Basic dTpw\n\n"), 1);
        let form = b"/login\nContent-Type: application/x-www-form-urlencoded\n\nuser=a&password=b";
        assert_eq!(http_auth(form), 1);
    }

    #[test]
    fn split_head_cuts_at_the_empty_line() {
        let (head, body) = split_head(b"/x\nAuthorization: Basic dTpw\n\nbody");
        assert_eq!(head, b"/x\nAuthorization: Basic dTpw");
        assert_eq!(body, b"body");
    }
}
