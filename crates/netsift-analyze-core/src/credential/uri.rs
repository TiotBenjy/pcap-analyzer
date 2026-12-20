//! Secrets of URIs and of `name=value` lists masked before they are stored (P7.1, ADR-057).
//!
//! A URI such as `/login?user=bob&password=hunter2` would otherwise reach the store, its text
//! indexes and the API in clear. The values of the **sensitive parameters**
//! ([`is_sensitive_param`]) are replaced by [`MASK`]: the parameter stays visible by its name, its
//! value does not. Masked places of a URI:
//!
//! - the password of the authority (`http://bob:<masked>@h.test/`, everything after the first `:`
//!   of the user information);
//! - the parameters of the path segments (`/cart;jsessionid=<masked>`);
//! - the parameters of the query and of the fragment, separated by `&` or `;`
//!   (`?user=bob&password=<masked>`, `#access_token=<masked>`).
//!
//! Shared by the HTTP analyzer (request target, URI headers, form previews) and the MQTT one
//! (WebSocket path, parameters of an AWS `IoT` custom authorizer in the user name). Credentials
//! are read from the messages before this masking.

use std::borrow::Cow;

/// What replaces a secret value (`<` and `>` never appear in a valid URI).
pub const MASK: &str = "<masked>";

/// Parameter names that hold a secret, matched as the whole name (ASCII case-insensitive, after
/// percent-decoding). `code` is the one-time authorization code of an OAuth redirection.
const SECRET_NAMES: &[&str] = &[
    "access_key",
    "accesskey",
    "auth",
    "authorization",
    "code",
    "key",
    "private_key",
    "sid",
    "sig",
    "ticket",
];

/// Words of a parameter name that hold a secret, matched as a whole word of the name (words are
/// separated by anything but a letter, trailing digits ignored): `pass`, `new_pass`, `pass1`,
/// `user[pwd]`, `pin_code`.
const SECRET_WORDS: &[&str] = &[
    "newpass", "newpwd", "oldpass", "oldpwd", "otp", "pass", "passcode", "pin", "pincode", "pw",
    "pwd", "pword", "userpass",
];

/// Fragments of parameter names that hold a secret, found anywhere in the name: `client_secret`,
/// `access_token`, `X-Amz-Signature`, `PHPSESSID`, `user[password]`... Same languages as the
/// password prompts of Telnet.
const SECRET_PARTS: &[&str] = &[
    "adgangskode",
    "api-key",
    "api_key",
    "apikey",
    "contrasena",
    "contraseña",
    "haslo",
    "hasło",
    "heslo",
    "jwt",
    "kennwort",
    "lösenord",
    "losenord",
    "mot-de-passe",
    "mot_de_passe",
    "motdepasse",
    "passcode",
    "passord",
    "passphrase",
    "passwd",
    "passwort",
    "password",
    "pincode",
    "salasana",
    "secret",
    "senha",
    "sessid",
    "session",
    "signature",
    "sifre",
    "şifre",
    "token",
    "wachtwoord",
    "пароль",
];

/// Bytes of a parameter name decoded for the comparison, at its start and at its end.
const MAX_NAME: usize = 128;

/// Characters that end a value besides the separators: they never appear in a URI, but do around
/// one in a header (`<https://h/a?token=x>; rel=next`).
const VALUE_END: &[char] = &[' ', '\t', '<', '>', '"'];

/// True when a parameter named `name` (as sent, percent-encoded or not) holds a secret. A name
/// longer than [`MAX_NAME`] is compared by its start and by its end.
pub fn is_sensitive_param(name: &str) -> bool {
    let bytes = name.as_bytes();
    let head = bytes.get(..MAX_NAME).unwrap_or(bytes);
    let tail = bytes
        .get(bytes.len().saturating_sub(MAX_NAME)..)
        .unwrap_or(bytes);
    sensitive_decoded(&percent_decode(head))
        || (tail.len() < bytes.len() && sensitive_decoded(&percent_decode(tail)))
}

fn sensitive_decoded(decoded: &str) -> bool {
    let n = decoded.trim().to_lowercase();
    SECRET_NAMES.contains(&n.as_str())
        || SECRET_PARTS.iter().any(|p| n.contains(p))
        || n.split(|c: char| !c.is_alphanumeric())
            .map(|w| w.trim_end_matches(|c: char| c.is_ascii_digit()))
            .any(|w| SECRET_WORDS.contains(&w))
}

/// `uri` with its authority password and the values of its sensitive path, query and fragment
/// parameters masked, borrowed when nothing changes.
pub fn mask_uri(uri: &str) -> Cow<'_, str> {
    let path_start = authority_end(uri);
    let (head, rest) = uri.split_at(path_start);
    let head = mask_userinfo(head);
    let params_start = rest.find(['?', '#']).unwrap_or(rest.len());
    let (path, params) = rest.split_at(params_start);
    let path = mask_pairs(path, &[';', '/'], false);
    let params = mask_params(params);
    if matches!(
        (&head, &path, &params),
        (Cow::Borrowed(_), Cow::Borrowed(_), Cow::Borrowed(_))
    ) {
        return Cow::Borrowed(uri);
    }
    Cow::Owned(format!("{head}{path}{params}"))
}

/// `text` (`k=v` pairs separated by `&` or `;`, after `?` or `#` delimiters kept as they are) with
/// the values of its sensitive parameters masked, borrowed when nothing changes. Also used for a
/// form body or a query alone, whose first pair has no leading delimiter.
pub fn mask_params(text: &str) -> Cow<'_, str> {
    mask_pairs(text, &['&', ';', '?', '#'], true)
}

/// Offset where the path of `uri` starts: after `scheme://authority` when `uri` has one, else 0.
fn authority_end(uri: &str) -> usize {
    let Some(sep) = uri.find("://") else {
        return 0;
    };
    // The scheme holds no `/`, `?` nor `#`.
    if uri.get(..sep).is_some_and(|s| s.contains(['/', '?', '#'])) {
        return 0;
    }
    let start = sep.saturating_add(3);
    let rest = uri.get(start..).unwrap_or_default();
    start.saturating_add(rest.find(['/', '?', '#']).unwrap_or(rest.len()))
}

/// `head` (`scheme://user:password@host`) with what follows the first `:` of the user
/// information masked. The last `@` ends the user information: an unescaped `@` of a password is
/// masked with it.
fn mask_userinfo(head: &str) -> Cow<'_, str> {
    let Some(sep) = head.find("://") else {
        return Cow::Borrowed(head);
    };
    let auth_start = sep.saturating_add(3);
    let authority = head.get(auth_start..).unwrap_or_default();
    let Some(at) = authority.rfind('@') else {
        return Cow::Borrowed(head);
    };
    let userinfo = authority.get(..at).unwrap_or_default();
    let Some(colon) = userinfo.find(':') else {
        return Cow::Borrowed(head);
    };
    let password = userinfo.get(colon.saturating_add(1)..).unwrap_or_default();
    if password.is_empty() || password == MASK {
        return Cow::Borrowed(head);
    }
    let cut = auth_start.saturating_add(colon).saturating_add(1);
    let from = auth_start.saturating_add(at);
    Cow::Owned(format!(
        "{}{MASK}{}",
        head.get(..cut).unwrap_or_default(),
        head.get(from..).unwrap_or_default()
    ))
}

/// `text` split after each of `seps`, with the value of each sensitive `name=value` piece masked.
/// A piece is a parameter when it follows `;`, or any separator when `any_start` (the first piece
/// too). Its value ends at the next separator or at a [`VALUE_END`] character.
fn mask_pairs<'a>(text: &'a str, seps: &[char], any_start: bool) -> Cow<'a, str> {
    let mut out: Option<String> = None;
    let mut done = 0usize;
    let mut pos = 0usize;
    let mut prev: Option<char> = None;
    for piece in text.split_inclusive(seps) {
        let start = pos;
        pos = pos.saturating_add(piece.len());
        let candidate = prev == Some(';') || any_start;
        prev = piece.chars().next_back().filter(|c| seps.contains(c));
        if !candidate {
            continue;
        }
        let pair = piece.trim_end_matches(seps);
        let Some((name, value)) = pair.split_once('=') else {
            continue;
        };
        let value = value
            .find(VALUE_END)
            .map_or(value, |end| value.get(..end).unwrap_or_default());
        if value.is_empty() || value == MASK || !is_sensitive_param(name) {
            continue;
        }
        let value_start = start.saturating_add(name.len()).saturating_add(1);
        let value_end = value_start.saturating_add(value.len());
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

/// Percent-decoding of a parameter name (`+` is a space), bounded to [`MAX_NAME`] bytes, lossy.
fn percent_decode(bytes: &[u8]) -> String {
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
mod tests;
