//! Secrets in URIs and form bodies masked before a transaction is stored (P7.1, ADR-057).
//!
//! A request target such as `/login?user=bob&password=hunter2` would otherwise reach
//! `http_transactions` (`uri`, `query`), its text index and the API in clear. The values of the
//! **sensitive parameters** ([`is_sensitive_param`]) of the query and of the fragment are
//! replaced by [`MASK`]: the parameter stays visible by its name, its value does not. The same
//! masking applies to the URIs of the `Referer`, `Location` and `Content-Location` headers, and
//! to the preview of an `application/x-www-form-urlencoded` request body.
//!
//! Credentials are read from the message before this masking ([`super::auth::inspect`]): a
//! password sent in a query or a form still reaches the Credentials tab, masked by default in
//! the UI.

use std::borrow::Cow;

use super::HttpHeader;

/// What replaces the value of a sensitive parameter (`<` and `>` never appear in a valid URI).
pub const MASK: &str = "<masked>";

/// Headers whose value is a URI, masked like the request target.
const URI_HEADERS: &[&str] = &["referer", "location", "content-location"];

/// Parameter names that hold a secret, matched whole (ASCII case-insensitive, after
/// percent-decoding).
const SECRET_NAMES: &[&str] = &[
    "access_key",
    "accesskey",
    "auth",
    "authorization",
    "key",
    "otp",
    "pass",
    "passphrase",
    "pin",
    "private_key",
    "pw",
    "pwd",
    "pword",
    "secret",
    "sid",
    "sig",
    "ticket",
];

/// Fragments of parameter names that hold a secret, found anywhere in the name (ASCII
/// case-insensitive, after percent-decoding): `user[password]`, `client_secret`, `access_token`,
/// `X-Amz-Signature`, `PHPSESSID`...
const SECRET_PARTS: &[&str] = &[
    "api-key",
    "api_key",
    "apikey",
    "jwt",
    "mot_de_passe",
    "motdepasse",
    "passwd",
    "passwort",
    "password",
    "secret",
    "sessid",
    "session",
    "signature",
    "token",
];

/// Longest parameter name decoded for the comparison, in bytes.
const MAX_NAME: usize = 128;

/// True when a parameter named `name` (as sent, percent-encoded or not) holds a secret.
pub fn is_sensitive_param(name: &str) -> bool {
    let decoded = percent_decode(name);
    let n = decoded.trim().to_ascii_lowercase();
    SECRET_NAMES.contains(&n.as_str()) || SECRET_PARTS.iter().any(|p| n.contains(p))
}

/// `uri` with the values of its sensitive query and fragment parameters masked, borrowed when
/// nothing changes.
pub fn mask_uri(uri: &str) -> Cow<'_, str> {
    let Some(start) = uri.find(['?', '#']) else {
        return Cow::Borrowed(uri);
    };
    let (path, params) = uri.split_at(start);
    match mask_params(params) {
        Cow::Borrowed(_) => Cow::Borrowed(uri),
        Cow::Owned(masked) => Cow::Owned(format!("{path}{masked}")),
    }
}

/// `text` (`k=v` pairs separated by `&`, after `?` or `#` delimiters kept as they are) with the
/// values of its sensitive parameters masked, borrowed when nothing changes. Also used for a form
/// body, whose pairs have no leading delimiter.
pub fn mask_params(text: &str) -> Cow<'_, str> {
    let mut out: Option<String> = None;
    let mut done = 0usize;
    let mut pos = 0usize;
    for piece in text.split_inclusive(['&', '?', '#']) {
        let start = pos;
        pos = pos.saturating_add(piece.len());
        let pair = piece.trim_end_matches(['&', '?', '#']);
        let Some((name, value)) = pair.split_once('=') else {
            continue;
        };
        if value.is_empty() || value == MASK || !is_sensitive_param(name) {
            continue;
        }
        let value_start = start.saturating_add(name.len()).saturating_add(1);
        let value_end = start.saturating_add(pair.len());
        let o = out.get_or_insert_with(|| String::with_capacity(text.len()));
        o.push_str(text.get(done..value_start).unwrap_or_default());
        o.push_str(MASK);
        done = value_end;
    }
    match out {
        None => Cow::Borrowed(text),
        Some(mut o) => {
            o.push_str(text.get(done..).unwrap_or_default());
            Cow::Owned(o)
        }
    }
}

/// Masks the URIs of [`URI_HEADERS`] in place.
pub fn mask_headers(headers: &mut [HttpHeader]) {
    for h in headers {
        if URI_HEADERS.iter().any(|n| h.name.eq_ignore_ascii_case(n))
            && let Cow::Owned(masked) = mask_uri(&h.value)
        {
            h.value = masked;
        }
    }
}

/// True for an `application/x-www-form-urlencoded` `Content-Type`.
pub fn is_form(content_type: Option<&str>) -> bool {
    content_type.is_some_and(|ct| {
        ct.split(';').next().is_some_and(|m| {
            m.trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        })
    })
}

/// Percent-decoding of a parameter name (`+` is a space), bounded to [`MAX_NAME`] bytes, lossy.
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len().min(MAX_NAME));
    let mut i = 0usize;
    while out.len() < MAX_NAME {
        let Some(&b) = bytes.get(i) else { break };
        match b {
            b'+' => out.push(b' '),
            b'%' => {
                let hex = bytes
                    .get(i.saturating_add(1)..i.saturating_add(3))
                    .and_then(|h| std::str::from_utf8(h).ok())
                    .and_then(|h| u8::from_str_radix(h, 16).ok());
                if let Some(v) = hex {
                    out.push(v);
                    i = i.saturating_add(2);
                } else {
                    out.push(b'%');
                }
            }
            b => out.push(b),
        }
        i = i.saturating_add(1);
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitive_names() {
        for n in [
            "password",
            "PassWord",
            "user[password]",
            "pwd",
            "token",
            "access_token",
            "id_token",
            "api_key",
            "apiKey",
            "API-KEY",
            "client_secret",
            "key",
            "X-Amz-Signature",
            "X-Amz-Security-Token",
            "sig",
            "PHPSESSID",
            "jsessionid",
            "session",
            "j_password",
            "pass%77ord",
            "auth",
            "ticket",
        ] {
            assert!(is_sensitive_param(n), "{n}");
        }
        for n in [
            "q",
            "user",
            "username",
            "page",
            "id",
            "author",
            "keyword",
            "monkey",
            "passenger",
            "bypass",
            "lang",
            "redirect",
            "sort",
            "code",
            "state",
        ] {
            assert!(!is_sensitive_param(n), "{n}");
        }
    }

    #[test]
    fn query_values_are_masked() {
        assert_eq!(
            mask_uri("/login?user=bob&password=hunter2&next=/home"),
            "/login?user=bob&password=<masked>&next=/home"
        );
        assert_eq!(
            mask_uri("http://h.test/api?API_KEY=abc&Token=x#frag"),
            "http://h.test/api?API_KEY=<masked>&Token=<masked>#frag"
        );
        // OAuth implicit flow: the token is in the fragment of a `Location`.
        assert_eq!(
            mask_uri("https://app.test/cb#access_token=eyJ.a.b&state=1"),
            "https://app.test/cb#access_token=<masked>&state=1"
        );
        // Names without value, empty values, nothing to mask: unchanged and borrowed.
        for same in [
            "/a?password&x=1",
            "/a?password=",
            "/a?q=1",
            "/a",
            "*",
            "/a?=x&&",
        ] {
            assert!(
                matches!(mask_uri(same), Cow::Borrowed(s) if s == same),
                "{same}"
            );
        }
        // The path is never touched, even when it looks like a parameter.
        assert_eq!(mask_uri("/password=x?pin=1234"), "/password=x?pin=<masked>");
        // A value holding `=` is masked whole.
        assert_eq!(mask_uri("/a?sig=ab==&b=2"), "/a?sig=<masked>&b=2");
        // Already masked: unchanged.
        assert!(matches!(mask_uri("/a?pwd=<masked>"), Cow::Borrowed(_)));
        assert_eq!(
            mask_params("username=bob&password=hunter2"),
            "username=bob&password=<masked>"
        );
    }

    #[test]
    fn uri_headers_are_masked() {
        let mut headers = vec![
            HttpHeader {
                name: "Referer".to_owned(),
                value: "http://h.test/login?pwd=s3cret".to_owned(),
            },
            HttpHeader {
                name: "X-Other".to_owned(),
                value: "/a?pwd=s3cret".to_owned(),
            },
        ];
        mask_headers(&mut headers);
        assert_eq!(headers[0].value, "http://h.test/login?pwd=<masked>");
        assert_eq!(headers[1].value, "/a?pwd=s3cret");
    }

    #[test]
    fn hostile_text_never_panics() {
        let samples = [
            "?",
            "#",
            "&",
            "=",
            "?=&=#=",
            "?%",
            "?%e9=1",
            "?\u{e9}t\u{e9}=1&pwd=\u{e9}",
            "?pass%=1",
            "?%70wd=x",
        ];
        for s in samples {
            let _ = mask_uri(s);
            let _ = mask_params(s);
        }
        assert_eq!(mask_uri("?%70wd=x"), "?%70wd=<masked>");
        assert_eq!(mask_uri("/x?pwd=\u{e9}t\u{e9}&a=1"), "/x?pwd=<masked>&a=1");
    }
}
