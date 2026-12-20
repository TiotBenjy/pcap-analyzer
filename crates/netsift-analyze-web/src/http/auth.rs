//! Credentials carried by HTTP messages (emitted as [`WebRecord::Credential`] for the Credentials
//! tab):
//!
//! - `Authorization` / `Proxy-Authorization: Basic` (RFC 7617): user and password in clear;
//! - `Authorization` / `Proxy-Authorization: NTLM` or `Negotiate` with an NTLMSSP AUTHENTICATE,
//!   paired with the CHALLENGE of the previous `WWW-Authenticate` / `Proxy-Authenticate` on the
//!   same connection: hashcat 5500 / 5600 line, as for SMB;
//! - `Authorization` / `Proxy-Authorization: Digest` (RFC 7616): user, realm, algorithm, qop and
//!   URI (`http-digest`, metadata only like SIP Digest: neither the response nor the nonces are
//!   kept);
//! - login forms: `application/x-www-form-urlencoded` request bodies (or bodies of that shape sent
//!   without type or as `text/plain`), JSON request bodies, and query strings, holding a
//!   password-like field (and usually a user-like one);
//! - OAuth 2.0 token responses (RFC 6749, 5.1): the `access_token`, `refresh_token` and `id_token`
//!   of a JSON or form-encoded response body (`oauth-token`).
//!
//! The secrets are never logged ([`crate::Credential`]'s `Debug` redacts them).

use super::inspect::{MessageView, Role};
use super::redact::BodyShape;
use crate::analyzer::RecordSink;
use crate::record::{Credential, SecretState, WebRecord};
use netsift_analyze_core::credential::json;
use netsift_analyze_core::credential::text::{
    MAX_IDENTITY, MAX_SECRET, base64, bounded, clip, split_word, to_hex,
};
use netsift_analyze_core::ntlmssp::{self, NtlmMessage};

/// Most credentials emitted for one connection.
const MAX_PER_CONN: usize = netsift_analyze_core::credential::MAX_PER_FLOW;
/// Most form fields looked at.
const MAX_FIELDS: usize = 64;
/// Most values of a JSON body looked at.
const MAX_JSON_FIELDS: usize = 256;
/// Most parameters of a `Digest` header looked at.
const MAX_DIGEST_PARAMS: usize = 32;
/// Token fields of an OAuth 2.0 token response.
const OAUTH_TOKENS: [&str; 3] = ["access_token", "refresh_token", "id_token"];

/// Authentication state of one connection.
#[derive(Debug, Default)]
pub(crate) struct AuthState {
    /// Server challenge of the last NTLM CHALLENGE, consumed by the next AUTHENTICATE.
    ntlm_challenge: Option<[u8; 8]>,
    emitted: usize,
}

impl AuthState {
    fn emit(&mut self, cred: Credential, out: &mut dyn RecordSink<WebRecord>) {
        if self.emitted < MAX_PER_CONN {
            self.emitted += 1;
            out.emit(WebRecord::Credential(cred));
        }
    }
}

/// Looks for credentials in a finished message.
pub(crate) fn inspect(
    view: &MessageView<'_>,
    state: &mut AuthState,
    out: &mut dyn RecordSink<WebRecord>,
) {
    match view.role {
        Role::Response => {
            for cred in oauth_tokens(view) {
                state.emit(cred, out);
            }
            for h in view.headers {
                let name = h.name.as_str();
                let challenge_header = name.eq_ignore_ascii_case("www-authenticate")
                    || name.eq_ignore_ascii_case("proxy-authenticate");
                if challenge_header
                    && let Some(NtlmMessage::Challenge { server_challenge }) = ntlm_token(&h.value)
                {
                    state.ntlm_challenge = Some(server_challenge);
                }
            }
        }
        Role::Request => {
            for h in view.headers {
                let header = if h.name.eq_ignore_ascii_case("authorization") {
                    "Authorization"
                } else if h.name.eq_ignore_ascii_case("proxy-authorization") {
                    "Proxy-Authorization"
                } else {
                    continue;
                };
                if let Some(cred) = authorization(view, state, header, &h.value) {
                    state.emit(cred, out);
                }
            }
            for cred in forms(view) {
                state.emit(cred, out);
            }
        }
    }
}

fn base(view: &MessageView<'_>, kind: &'static str, state: SecretState) -> Credential {
    Credential {
        source_protocol: "http",
        kind,
        flow_id: Some(view.flow),
        client: Some(view.key.client),
        server: Some(view.key.server),
        ts: view.ts_ns,
        username: None,
        domain: None,
        workstation: None,
        secret_state: state,
        secret: None,
        hashcat_mode: None,
        hashcat_line: None,
        details: Vec::new(),
    }
}

/// Request context: method, host and path (the query is left out: it may hold secrets).
fn request_details(view: &MessageView<'_>) -> Vec<(String, String)> {
    let mut d = Vec::new();
    if let Some(m) = view.method {
        d.push(("method".to_owned(), clip(m, 16)));
    }
    if let Some(host) = view.header("host") {
        d.push(("host".to_owned(), clip(host, MAX_IDENTITY)));
    }
    if let Some(target) = view.target {
        let path = target.split(['?', '#']).next().unwrap_or_default();
        d.push(("path".to_owned(), clip(path, 512)));
    }
    d
}

/// NTLMSSP message of an `NTLM <token>` / `Negotiate <token>` header value.
fn ntlm_token(value: &str) -> Option<NtlmMessage> {
    let (scheme, token) = split_word(value.trim());
    if !scheme.eq_ignore_ascii_case("ntlm") && !scheme.eq_ignore_ascii_case("negotiate") {
        return None;
    }
    let token = token.split([',', ' ']).next().unwrap_or_default();
    ntlmssp::parse(&base64(token)?)
}

fn authorization(
    view: &MessageView<'_>,
    state: &mut AuthState,
    header: &str,
    value: &str,
) -> Option<Credential> {
    let (scheme, token) = split_word(value.trim());
    if scheme.eq_ignore_ascii_case("digest") {
        return digest(view, header, token);
    }
    if scheme.eq_ignore_ascii_case("basic") {
        let decoded = base64(token)?;
        let text = bounded(&decoded, MAX_IDENTITY + MAX_SECRET + 1);
        let (user, password) = text.split_once(':')?;
        if user.is_empty() && password.is_empty() {
            return None;
        }
        let mut cred = base(view, "http-basic", SecretState::Plaintext);
        cred.username = Some(clip(user, MAX_IDENTITY)).filter(|u| !u.is_empty());
        cred.secret = Some(clip(password, MAX_SECRET));
        cred.details.push(("header".to_owned(), header.to_owned()));
        cred.details.extend(request_details(view));
        return Some(cred);
    }
    let NtlmMessage::Authenticate(auth) = ntlm_token(value)? else {
        return None;
    };
    if auth.anonymous {
        return None;
    }
    let challenge = state.ntlm_challenge.take();
    let line = challenge.and_then(|c| ntlmssp::hashcat(c, &auth));
    let mut cred = match &line {
        Some(l) => {
            let mut c = base(view, l.kind, SecretState::Recoverable);
            c.hashcat_mode = Some(l.mode);
            c.hashcat_line = Some(l.line.clone());
            c
        }
        None => base(view, "ntlm", SecretState::MetadataOnly),
    };
    cred.username = auth.user.as_deref().map(|u| clip(u, MAX_IDENTITY));
    cred.domain = auth.domain.as_deref().map(|d| clip(d, MAX_IDENTITY));
    cred.workstation = auth.workstation.as_deref().map(|w| clip(w, MAX_IDENTITY));
    cred.details.push(("header".to_owned(), header.to_owned()));
    cred.details.extend(request_details(view));
    if let Some(c) = challenge {
        cred.details
            .push(("server_challenge".to_owned(), to_hex(&c)));
    }
    Some(cred)
}

/// `Digest` credentials (RFC 7616), like SIP Digest (`docs/specs/sip.md`): the identity only
/// (`metadata-only`): user, realm, algorithm, qop and URI (masked like the request target). The
/// response, the nonces and the counter are not kept anywhere: no secret, no recovery material.
fn digest(view: &MessageView<'_>, header: &str, params: &str) -> Option<Credential> {
    let params = digest_params(params);
    let get = |name: &str| {
        params
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .filter(|v| !v.is_empty())
    };
    let user = get("username")?;
    let mut cred = base(view, "http-digest", SecretState::MetadataOnly);
    cred.username = Some(clip(user, MAX_IDENTITY));
    cred.details.push(("header".to_owned(), header.to_owned()));
    if let Some(realm) = get("realm") {
        cred.details
            .push(("realm".to_owned(), clip(realm, MAX_IDENTITY)));
    }
    if let Some(alg) = get("algorithm") {
        cred.details.push(("algorithm".to_owned(), clip(alg, 32)));
    }
    if let Some(qop) = get("qop") {
        cred.details.push(("qop".to_owned(), clip(qop, 32)));
    }
    if let Some(uri) = get("uri") {
        // The URI may hold the secrets of a query, masked like the request target.
        let uri = clip(uri, 512);
        cred.details
            .push(("uri".to_owned(), super::redact::mask_uri(&uri).into_owned()));
    }
    cred.details.extend(request_details(view));
    Some(cred)
}

/// `name=value` parameters of a `Digest` header, values unquoted (`\` escapes), bounded.
fn digest_params(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = text.trim_start();
    while !rest.is_empty() && out.len() < MAX_DIGEST_PARAMS {
        let Some((name, after)) = rest.split_once('=') else {
            break;
        };
        let name = name.trim().trim_start_matches(',').trim();
        let after = after.trim_start();
        let (value, tail) = if let Some(quoted) = after.strip_prefix('"') {
            let mut value = String::new();
            let mut end = quoted.len();
            let mut chars = quoted.char_indices();
            while let Some((i, c)) = chars.next() {
                match c {
                    '\\' => {
                        if let Some((_, e)) = chars.next() {
                            value.push(e);
                        }
                    }
                    '"' => {
                        end = i + 1;
                        break;
                    }
                    c => value.push(c),
                }
            }
            (value, quoted.get(end..).unwrap_or_default())
        } else {
            let end = after.find(',').unwrap_or(after.len());
            let (v, t) = after.split_at_checked(end).unwrap_or((after, ""));
            (v.trim().to_owned(), t)
        };
        if !name.is_empty() {
            out.push((clip(name, 64), value));
        }
        rest = tail.trim_start().trim_start_matches(',').trim_start();
    }
    out
}

/// Media type of the message body, lower case.
fn media(view: &MessageView<'_>) -> Option<String> {
    view.header("content-type").and_then(super::media_type)
}

/// Bytes of a body read for credentials (its start: a login or a token response is small).
const MAX_BODY_TEXT: usize = 64 * 1024;
/// Byte order mark of a UTF-8 text, skipped before the first byte of a body is looked at.
const UTF8_BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];
/// Leading blanks skipped before the first byte of a body is looked at.
const MAX_LEADING_BLANKS: usize = 1024;

/// The start of the body as text and its shape ([`super::redact::body_shape`], the reading of
/// the masking), when it may be JSON or a form: the first byte is checked before anything is
/// copied, at most [`MAX_BODY_TEXT`] bytes are.
fn body_text(view: &MessageView<'_>) -> Option<(BodyShape, String)> {
    let content_type = view.header("content-type");
    let head = view
        .body
        .get(..view.body.len().min(MAX_LEADING_BLANKS))
        .unwrap_or_default();
    // The first byte after blanks and a byte order mark (`EF BB BF`).
    let start = head.iter().position(|b| !b.is_ascii_whitespace())?;
    let rest = head.get(start..).unwrap_or_default();
    let rest = rest.strip_prefix(&UTF8_BOM[..]).unwrap_or(rest);
    let first = *rest.iter().find(|b| !b.is_ascii_whitespace())?;
    let typed = super::redact::is_form(content_type)
        || media(view)
            .as_deref()
            .is_some_and(super::redact::is_json_media);
    let may_be = matches!(first, b'{' | b'[')
        || first.is_ascii_alphanumeric()
        || b"_-.%+*~".contains(&first);
    if !typed && !may_be {
        return None;
    }
    let cut = view
        .body
        .get(..view.body.len().min(MAX_BODY_TEXT))
        .unwrap_or_default();
    let text = String::from_utf8_lossy(cut).into_owned();
    let shape = super::redact::body_shape(content_type, &text);
    Some((shape, text))
}

/// Login form credentials of a request: its urlencoded or JSON body, then its query string.
fn forms(view: &MessageView<'_>) -> Vec<Credential> {
    let mut found = Vec::new();
    if let Some((shape, body)) = body_text(view) {
        let cred = match shape {
            BodyShape::Form => form_credential(view, body.trim_end(), "body"),
            BodyShape::Json => json_credential(view, &body),
            _ => None,
        };
        found.extend(cred);
    }
    if let Some((_, query)) = view.target.and_then(|t| t.split_once('?')) {
        let query = query.split('#').next().unwrap_or_default();
        if let Some(c) = form_credential(view, query, "query") {
            found.push(c);
        }
    }
    found
}

fn form_credential(view: &MessageView<'_>, encoded: &str, source: &str) -> Option<Credential> {
    let fields: Vec<(String, String)> = encoded
        .split('&')
        .take(MAX_FIELDS)
        .filter_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            Some((url_decode(k, 128), url_decode(v, MAX_SECRET)))
        })
        .collect();
    login_credential(view, &fields, source)
}

/// A JSON login (`{"username": ..., "password": ...}`, at any depth): its string and number
/// values by key.
fn json_credential(view: &MessageView<'_>, body: &str) -> Option<Credential> {
    let fields: Vec<(String, String)> = json::fields(body, MAX_JSON_FIELDS)
        .into_iter()
        .filter(|f| !matches!(f.value.as_str(), "true" | "false" | "null"))
        .map(|f| (f.key, clip(&f.value, MAX_SECRET)))
        .collect();
    login_credential(view, &fields, "json")
}

/// The OAuth 2.0 tokens of a token response (JSON or form-encoded body): one credential per
/// token, its field and type as details. Only a successful response (2xx) issues tokens
/// (RFC 6749 5.1); the preview of any response masks them anyway.
fn oauth_tokens(view: &MessageView<'_>) -> Vec<Credential> {
    if view.body.is_empty() || !view.status.is_some_and(|s| (200..300).contains(&s)) {
        return Vec::new();
    }
    let Some((shape, body)) = body_text(view) else {
        return Vec::new();
    };
    let fields: Vec<(String, String)> = if shape == BodyShape::Form {
        body.trim_end()
            .split('&')
            .take(MAX_FIELDS)
            .filter_map(|pair| {
                let (k, v) = pair.split_once('=')?;
                Some((url_decode(k, 128), url_decode(v, MAX_SECRET)))
            })
            .collect()
    } else if shape == BodyShape::Json {
        // Top-level members only: a token response is a flat object.
        json::fields(&body, MAX_JSON_FIELDS)
            .into_iter()
            .filter(|f| f.depth == 1)
            .map(|f| (f.key, clip(&f.value, MAX_SECRET)))
            .collect()
    } else {
        return Vec::new();
    };
    let get = |name: &str| {
        fields
            .iter()
            .find(|(k, v)| k == name && !v.is_empty())
            .map(|(_, v)| v.as_str())
    };
    OAUTH_TOKENS
        .iter()
        .filter_map(|name| {
            let token = get(name)?;
            let mut cred = base(view, "oauth-token", SecretState::Plaintext);
            cred.secret = Some(token.to_owned());
            cred.details
                .push(("token_field".to_owned(), (*name).to_owned()));
            if let Some(kind) = get("token_type") {
                cred.details.push(("token_type".to_owned(), clip(kind, 32)));
            }
            if let Some(scope) = get("scope") {
                cred.details.push(("scope".to_owned(), clip(scope, 256)));
            }
            if let Some(status) = view.status {
                cred.details.push(("status".to_owned(), status.to_string()));
            }
            Some(cred)
        })
        .collect()
}

/// A login among decoded `(name, value)` fields: a password-like field, and a user-like one.
fn login_credential(
    view: &MessageView<'_>,
    fields: &[(String, String)],
    source: &str,
) -> Option<Credential> {
    // An explicit password field first (`password`, `pwd`), then any name of a password
    // (`pass_word`, `userPwd`, `adminPass`).
    let (secret_field, secret) = fields
        .iter()
        .find(|(k, v)| !v.is_empty() && is_explicit_secret_field(k))
        .or_else(|| {
            fields
                .iter()
                .find(|(k, v)| !v.is_empty() && is_secret_field(k))
        })?;
    let user = fields
        .iter()
        .find(|(k, v)| !v.is_empty() && k != secret_field && is_user_field(k));
    let mut cred = base(view, "http-form", SecretState::Plaintext);
    cred.username = user.map(|(_, v)| clip(v, MAX_IDENTITY));
    cred.secret = Some(clip(secret, MAX_SECRET));
    cred.details.push(("source".to_owned(), source.to_owned()));
    if let Some((k, _)) = user {
        cred.details.push(("user_field".to_owned(), k.clone()));
    }
    cred.details
        .push(("secret_field".to_owned(), secret_field.clone()));
    cred.details.extend(request_details(view));
    Some(cred)
}

/// Field names holding a password: explicit ones, or any name of a password by the shared rule
/// (`userPwd`, `adminPass`, `pswd`...).
fn is_secret_field(name: &str) -> bool {
    is_explicit_secret_field(name) || netsift_analyze_core::credential::uri::is_password_name(name)
}

/// Field names that say plainly they hold a password.
fn is_explicit_secret_field(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.contains("password")
        || n.contains("passwd")
        || n.contains("passwort")
        || n.contains("motdepasse")
        || n.contains("mot_de_passe")
        || matches!(
            n.as_str(),
            "pass" | "pwd" | "pw" | "pword" | "secret" | "passphrase" | "pin"
        )
}

/// Field names holding a user name.
fn is_user_field(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.contains("user")
        || n.contains("login")
        || n.contains("email")
        || matches!(
            n.as_str(),
            "uname"
                | "usr"
                | "account"
                | "log"
                | "name"
                | "uid"
                | "id"
                | "mail"
                | "identifiant"
                | "nickname"
        )
}

/// `application/x-www-form-urlencoded` decoding (`+` is a space, `%XX` a byte), bounded.
fn url_decode(s: &str, max: usize) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len().min(max * 4));
    let mut i = 0;
    while i < bytes.len() && out.len() < max * 4 {
        match bytes.get(i) {
            Some(b'+') => out.push(b' '),
            Some(b'%') => {
                let hex = bytes
                    .get(i + 1..i + 3)
                    .and_then(|h| std::str::from_utf8(h).ok())
                    .and_then(|h| u8::from_str_radix(h, 16).ok());
                if let Some(b) = hex {
                    out.push(b);
                    i += 2;
                } else {
                    out.push(b'%');
                }
            }
            Some(&b) => out.push(b),
            None => break,
        }
        i += 1;
    }
    bounded(&out, max)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_names() {
        for n in [
            "password",
            "user[password]",
            "Passwd",
            "pwd",
            "j_password",
            "login_password",
            "userPwd",
            "loginPwd",
            "adminPass",
            "mypass",
            "pswd",
        ] {
            assert!(is_secret_field(n), "{n}");
        }
        for n in ["bypass", "passenger", "compass", "q", "username", "token"] {
            assert!(!is_secret_field(n), "{n}");
        }
        for n in ["username", "login", "Email", "j_username", "uname"] {
            assert!(is_user_field(n), "{n}");
        }
    }

    #[test]
    fn url_decoding() {
        assert_eq!(url_decode("a+b%40c%2", 100), "a b@c%2");
        assert_eq!(url_decode("%C3%A9t%C3%A9", 100), "été");
        assert_eq!(url_decode("abcdef", 3), "abc");
    }
}
