//! Secrets of URIs and of `name=value` lists masked before they are stored (P7.1, ADR-057).
//!
//! A URI such as `/login?user=bob&password=hunter2` would otherwise reach the store, its text
//! indexes and the API in clear. The values of the **sensitive parameters**
//! ([`is_sensitive_param`]) are replaced by [`MASK`]: the parameter stays visible by its name, its
//! value does not. Masked places of a URI:
//!
//! - the password of the authority (`http://bob:<masked>@h.test/`, everything after the first `:`
//!   of the user information), of every URI of the text;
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

/// Words of a name that name a password, matched as a whole word of the name (words are
/// separated by anything but a letter or a digit and by a change from lower to upper case,
/// trailing digits ignored): `pass`, `new_pass`, `pass1`, `user[pwd]`, `pin_code`, `loginPwd`.
const PASSWORD_WORDS: &[&str] = &[
    "newpass", "newpwd", "oldpass", "oldpwd", "pass", "passcode", "pin", "pincode", "psw", "pswd",
    "pw", "pwd", "pword", "userpass",
];

/// Words ending in `pass` or `pwd` that name no password (a word ending in `pass`, `pwd` or `pswd`
/// otherwise does: `mypass`, `adminpass`, `userpwd`).
const NOT_PASSWORDS: &[&str] = &[
    "bypass",
    "compass",
    "encompass",
    "impass",
    "overpass",
    "surpass",
    "trespass",
    "underpass",
];

/// Fragments of names that name a password, found anywhere in the name (lower case): same
/// languages as the password prompts of Telnet.
const PASSWORD_PARTS: &[&str] = &[
    "adgangskode",
    "contrasena",
    "contraseña",
    "haslo",
    "hasło",
    "heslo",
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
    "senha",
    "sifre",
    "şifre",
    "wachtwoord",
    "пароль",
];

/// Fragments of parameter names that hold another secret, found anywhere in the name:
/// `client_secret`, `access_token`, `X-Amz-Signature`, `PHPSESSID`...
const SECRET_PARTS: &[&str] = &[
    "api-key",
    "api_key",
    "apikey",
    "jwt",
    "secret",
    "sessid",
    "session",
    "signature",
    "token",
];

/// Names that describe a token without holding one (OAuth 2.0 token responses, RFC 6749 5.1):
/// never sensitive, compared without case, `_` and `-` alike.
const NOT_SECRET_NAMES: &[&str] = &["expires_in", "scope", "token_type"];

/// Bytes of a parameter name decoded for the comparison, at its start and at its end.
const MAX_NAME: usize = 128;

/// Characters that end a value in a header besides its separators: they never appear in a URI,
/// but do around one (`<https://h/a?token=x>; rel=next`). Never applied to a request target nor
/// to a body, where they may belong to a password.
const HEADER_VALUE_END: &[char] = &[' ', '\t', '<', '>', '"'];

/// True when a parameter named `name` (as sent, percent-encoded or not) holds a secret: a
/// password ([`is_password_name`]), a token, a key, a signature, a session... A name longer than
/// [`MAX_NAME`] is compared by its start and by its end. [`NOT_SECRET_NAMES`] (`token_type`,
/// `expires_in`, `scope`) are not.
pub fn is_sensitive_param(name: &str) -> bool {
    by_head_and_tail(name, |n| {
        let lower = n.trim().to_lowercase();
        if NOT_SECRET_NAMES.contains(&lower.replace('-', "_").as_str()) {
            return false;
        }
        SECRET_NAMES.contains(&lower.as_str())
            || SECRET_PARTS.iter().any(|p| lower.contains(p))
            || names_password(n)
            || words(n).iter().any(|w| w == "otp")
    })
}

/// True when a field named `name` (as sent, percent-encoded or not) holds a password:
/// `password`, `pwd`, `userPwd`, `adminPass`, `mypass`, `pswd`, `kennwort`... never `passenger`,
/// `bypass` nor `compass`.
pub fn is_password_name(name: &str) -> bool {
    by_head_and_tail(name, names_password)
}

fn by_head_and_tail(name: &str, test: impl Fn(&str) -> bool) -> bool {
    let bytes = name.as_bytes();
    let head = bytes.get(..MAX_NAME).unwrap_or(bytes);
    let tail = bytes
        .get(bytes.len().saturating_sub(MAX_NAME)..)
        .unwrap_or(bytes);
    test(&percent_decode(head)) || (tail.len() < bytes.len() && test(&percent_decode(tail)))
}

fn names_password(decoded: &str) -> bool {
    let lower = decoded.trim().to_lowercase();
    PASSWORD_PARTS.iter().any(|p| lower.contains(p))
        || words(decoded).iter().any(|w| {
            PASSWORD_WORDS.contains(&w.as_str())
                || ((w.ends_with("pass") || w.ends_with("pwd") || w.ends_with("pswd"))
                    && !NOT_PASSWORDS.contains(&w.as_str()))
        })
}

/// Words of a name, in lower case, without their trailing digits: split at anything but a letter
/// or a digit, and where a lower case letter is followed by an upper case one (`userPwd`).
fn words(name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut word = String::new();
    let mut prev_lower = false;
    for c in name.chars() {
        if (!c.is_alphanumeric() || (prev_lower && c.is_uppercase())) && !word.is_empty() {
            out.push(std::mem::take(&mut word));
        }
        if c.is_alphanumeric() {
            word.extend(c.to_lowercase());
        }
        prev_lower = c.is_lowercase();
    }
    if !word.is_empty() {
        out.push(word);
    }
    for w in &mut out {
        let kept = w.trim_end_matches(|c: char| c.is_ascii_digit()).len();
        w.truncate(kept);
    }
    out
}

/// `uri` (a request target, a WebSocket path) with its passwords and the values of its sensitive
/// path, query and fragment parameters masked, borrowed when nothing changes. A sensitive value
/// runs to the next `&` or `#` (to the next `/` in the path): a `;`, a blank or a quote of a
/// password is masked with it.
pub fn mask_uri(uri: &str) -> Cow<'_, str> {
    mask_uri_in(uri, false)
}

/// [`mask_uri`] for the value of a header, where a URI may be surrounded by text: a value also
/// ends at a blank, `<`, `>` or `"` (`<https://h/a?token=<masked>>; rel=next`), and the passwords
/// of every URI of the value are masked (`http://` and `//` URIs, `sip:` URIs).
pub fn mask_header_uri(value: &str) -> Cow<'_, str> {
    mask_uri_in(value, true)
}

fn mask_uri_in(uri: &str, in_header: bool) -> Cow<'_, str> {
    let sip = if uri.to_ascii_lowercase().contains("sip") {
        let masked = netsift_dissect::sip::mask_uri_passwords(uri);
        (masked != uri).then_some(masked)
    } else {
        None
    };
    let text = sip.as_deref().unwrap_or(uri);
    let userinfo = mask_userinfos(text);
    let text = userinfo.as_deref().unwrap_or(text);
    let path_start = authority_end(text);
    let (head, rest) = text.split_at(path_start);
    let params_start = rest.find(['?', '#']).unwrap_or(rest.len());
    let (path, params) = rest.split_at(params_start);
    let path = mask_pairs(path, &PATH, in_header);
    let params = mask_pairs(params, &QUERY, in_header);
    if sip.is_none()
        && userinfo.is_none()
        && matches!((&path, &params), (Cow::Borrowed(_), Cow::Borrowed(_)))
    {
        return Cow::Borrowed(uri);
    }
    Cow::Owned(format!("{head}{path}{params}"))
}

/// `text` (`k=v` pairs separated by `&` or `;`, after `?` or `#` delimiters kept as they are) with
/// the values of its sensitive parameters masked, borrowed when nothing changes. Also used for a
/// form body or a query alone, whose first pair has no leading delimiter. A sensitive value runs
/// to the next `&` or `#`, or to the end.
pub fn mask_params(text: &str) -> Cow<'_, str> {
    mask_pairs(text, &QUERY, false)
}

/// True when `text` has the shape of an `application/x-www-form-urlencoded` body sent without
/// that type: one line (a final line break aside) of at least one `name=value` pair separated by
/// `&`, names made of letters, digits and `_ - . [ ] % + * ~`, values without blank nor control
/// character. Used to mask (and read) forms posted with another `Content-Type` or none.
pub fn looks_like_form(text: &str) -> bool {
    let text = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    if text.is_empty() || !text.contains('=') {
        return false;
    }
    let name_char = |c: char| c.is_ascii_alphanumeric() || "_-.[]%+*~".contains(c);
    text.split('&').all(|pair| match pair.split_once('=') {
        Some((name, value)) => {
            !name.is_empty()
                && name.chars().all(name_char)
                && !value.chars().any(|c| c.is_whitespace() || c.is_control())
        }
        // A flag without value (`&debug&`), but not free text.
        None => !pair.is_empty() && pair.chars().all(name_char),
    })
}

/// Where the pairs of a part of a URI start and where a sensitive value ends.
struct Pairs {
    /// Characters before a pair.
    seps: &'static [char],
    /// A pair follows any separator (query, body), or only `;` (path parameters).
    after_any: bool,
    /// Characters that end a sensitive value.
    ends: &'static [char],
}

const QUERY: Pairs = Pairs {
    seps: &['&', ';', '?', '#'],
    after_any: true,
    ends: &['&', '#'],
};

const PATH: Pairs = Pairs {
    seps: &[';', '/'],
    after_any: false,
    ends: &['/'],
};

/// Offset where the path of `uri` starts: after `scheme://authority` when `uri` starts with one,
/// else 0.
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

/// `text` with the password of every URI with an authority masked, `None` when nothing changes:
/// after each `://` (and a leading `//`), the user information runs to the last `@` before the
/// next `?`, `#`, blank, `<`, `>`, `"` or `://` (past a `?` or `#` to the first `@` without a `/`
/// before it), and what follows its first `:` is masked
/// (`http://bob:<masked>@h.test/`) when that `:` comes before any `/`. A password holding `/` or
/// `@` is masked whole; a port followed by an `@` in the path (`http://h:8080/a/@b`) is masked too
/// (safe side).
fn mask_userinfos(text: &str) -> Option<String> {
    let mut starts: Vec<usize> = text
        .match_indices("://")
        .map(|(i, _)| i.saturating_add(3))
        .collect();
    if text.starts_with("//") {
        starts.insert(0, 2);
    }
    let mut out: Option<String> = None;
    let mut done = 0usize;
    for (n, &start) in starts.iter().enumerate() {
        if start < done {
            continue;
        }
        let rest = text.get(start..).unwrap_or_default();
        let next = starts
            .get(n.saturating_add(1))
            .map_or(rest.len(), |s| s.saturating_sub(3).saturating_sub(start));
        let strong = rest
            .find(|c: char| matches!(c, '<' | '>' | '"') || c.is_whitespace())
            .unwrap_or(rest.len())
            .min(next);
        let weak = rest
            .get(..strong)
            .and_then(|r| r.find(['?', '#']))
            .unwrap_or(strong);
        // The user information ends before the query, or past a `?` or `#` of a password when an
        // `@` follows with no `/` before it (`http://u:pa?ss@h/`).
        let at = match rest.get(..weak).and_then(|w| w.rfind('@')) {
            Some(at) => Some(at),
            None => rest
                .get(..strong)
                .and_then(|w| w.find('@'))
                .filter(|&at| !rest.get(..at).is_some_and(|u| u.contains('/'))),
        };
        let Some(at) = at else {
            continue;
        };
        let window = rest.get(..strong).unwrap_or_default();
        // The `:` of a user information comes before any `/` (`http://h.test/u:p@x` has none).
        let Some(colon) = window.get(..at).and_then(|u| u.find(':')) else {
            continue;
        };
        if window.find('/').is_some_and(|slash| slash < colon) {
            continue;
        }
        let password = window.get(colon.saturating_add(1)..at).unwrap_or_default();
        if password.is_empty() || password == MASK {
            continue;
        }
        let cut = start.saturating_add(colon).saturating_add(1);
        let o = out.get_or_insert_with(|| String::with_capacity(text.len()));
        o.push_str(text.get(done..cut).unwrap_or_default());
        o.push_str(MASK);
        done = start.saturating_add(at);
    }
    out.map(|mut o| {
        o.push_str(text.get(done..).unwrap_or_default());
        o
    })
}

/// `text` with the value of each sensitive `name=value` pair masked. A pair starts after one of
/// `style.seps` (any of them, or only `;`), or at the start when `after_any`; once its name is
/// sensitive, its value runs to the next of `style.ends` (or, in a header, of
/// [`HEADER_VALUE_END`]), or to the end of `text`.
fn mask_pairs<'a>(text: &'a str, style: &Pairs, in_header: bool) -> Cow<'a, str> {
    let mut out: Option<String> = None;
    let mut done = 0usize;
    let mut start = 0usize;
    let mut candidate = style.after_any;
    while start <= text.len() {
        let rest = text.get(start..).unwrap_or_default();
        let piece_end = rest.find(style.seps).unwrap_or(rest.len());
        let piece = rest.get(..piece_end).unwrap_or_default();
        let mut next = piece_end;
        if candidate
            && let Some((name, _)) = piece.split_once('=')
            && is_sensitive_param(name)
        {
            let value_start = name.len().saturating_add(1);
            let tail = rest.get(value_start..).unwrap_or_default();
            let mut value_len = tail.find(style.ends).unwrap_or(tail.len());
            if in_header
                && let Some(end) = tail.get(..value_len).and_then(|v| v.find(HEADER_VALUE_END))
            {
                value_len = end;
            }
            let value = tail.get(..value_len).unwrap_or_default();
            if !value.is_empty() && value != MASK {
                let abs = start.saturating_add(value_start);
                let o = out.get_or_insert_with(|| String::with_capacity(text.len()));
                o.push_str(text.get(done..abs).unwrap_or_default());
                o.push_str(MASK);
                done = abs.saturating_add(value_len);
            }
            next = value_start.saturating_add(value_len);
        }
        let Some(c) = rest.get(next..).and_then(|r| r.chars().next()) else {
            break;
        };
        candidate = style.seps.contains(&c) && (style.after_any || c == ';');
        start = start.saturating_add(next).saturating_add(c.len_utf8());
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
