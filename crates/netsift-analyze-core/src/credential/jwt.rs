//! Non-secret claims of a JSON Web Token (RFC 7519) sent as an OAuth 2.0 bearer token (P7.11).
//!
//! An access token issued by an OIDC provider (Keycloak...) is usually a JWS in compact form: `base64url(header).base64url(payload).base64url(signature)`. Its header and payload are
//! plain JSON, readable by anyone who holds the token; they tell an investigator who issued it
//! (`iss`), for whom (`aud`, `azp`), about whom (`sub`, `preferred_username`), with which rights
//! (`scope`) and when (`iat`, `exp`). [`claims`] reads those, and only those: the token itself
//! stays a secret (it authenticates whoever replays it before `exp`), and the signature is never
//! kept nor checked. Nothing here says the claims are genuine: an unsigned or forged token reads
//! the same way. The UI says so.
//!
//! Bounds: at most [`MAX_TOKEN`] bytes examined, [`MAX_PART`] bytes per decoded part, every kept
//! claim cut to [`MAX_CLAIM`] characters, at most [`MAX_AUDIENCES`] audiences; anything malformed
//! (not three parts, not base64url, not a JSON object) gives `None`.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use super::json;

/// Longest token examined, in bytes.
pub const MAX_TOKEN: usize = 8192;
/// Longest decoded header or payload, in bytes.
pub const MAX_PART: usize = 6144;
/// Longest claim value kept, in characters.
pub const MAX_CLAIM: usize = 256;
/// Audiences kept.
pub const MAX_AUDIENCES: usize = 8;
/// JSON values looked at in a payload.
const MAX_FIELDS: usize = 256;

/// Claims of a JWT that are not secrets. Times are seconds since the Unix epoch, as in the token.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JwtClaims {
    /// `alg` of the header (`RS256`, `none`...).
    pub alg: Option<String>,
    /// `typ` of the payload (Keycloak: `Bearer`, `ID`, `Refresh`), else of the header.
    pub typ: Option<String>,
    pub iss: Option<String>,
    /// `aud`: one string or an array, at most [`MAX_AUDIENCES`].
    pub aud: Vec<String>,
    pub azp: Option<String>,
    pub sub: Option<String>,
    pub preferred_username: Option<String>,
    pub scope: Option<String>,
    pub exp: Option<i64>,
    pub iat: Option<i64>,
}

/// The claims of `token` when it is a JWT in compact form; `None` otherwise (opaque token,
/// malformed parts). The signature part may be empty (`alg: none`).
pub fn claims(token: &str) -> Option<JwtClaims> {
    let token = token.trim();
    if token.len() > MAX_TOKEN {
        return None;
    }
    let mut parts = token.split('.');
    let (Some(header), Some(payload), Some(_signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    let header = decode_part(header)?;
    let payload = decode_part(payload)?;
    if !header.trim_start().starts_with('{') || !payload.trim_start().starts_with('{') {
        return None;
    }
    let head = json::fields(&header, 32);
    let body = json::fields(&payload, MAX_FIELDS);
    let top = |fields: &[json::Field], key: &str| {
        fields
            .iter()
            .find(|f| f.depth == 1 && f.key == key && f.value != "null")
            .map(|f| clean(&f.value))
            .filter(|v| !v.is_empty())
    };
    let number = |key: &str| {
        top(&body, key).and_then(|v| {
            // `exp` and `iat` are NumericDate: an integer, possibly with a fraction.
            let whole = v.split('.').next().unwrap_or_default();
            whole.parse::<i64>().ok()
        })
    };
    // `aud` is a string or an array of strings (RFC 7519 section 4.1.3): the top-level field, or
    // the elements of a top-level array (never a field `aud` of a nested object).
    let aud: Vec<String> = body
        .iter()
        .filter(|f| {
            f.key == "aud"
                && f.value != "null"
                && ((f.depth == 1 && !f.in_array) || (f.depth == 2 && f.in_array))
        })
        .map(|f| clean(&f.value))
        .filter(|v| !v.is_empty())
        .take(MAX_AUDIENCES)
        .collect();
    Some(JwtClaims {
        alg: top(&head, "alg"),
        typ: top(&body, "typ").or_else(|| top(&head, "typ")),
        iss: top(&body, "iss"),
        aud,
        azp: top(&body, "azp"),
        sub: top(&body, "sub"),
        preferred_username: top(&body, "preferred_username"),
        scope: top(&body, "scope").or_else(|| top(&body, "scp")),
        exp: number("exp"),
        iat: number("iat"),
    })
}

/// A base64url part (padding tolerated) as UTF-8 text, at most [`MAX_PART`] bytes decoded.
fn decode_part(part: &str) -> Option<String> {
    let part = part.trim_end_matches('=');
    // 4 base64 characters give 3 bytes: reject before decoding what would exceed the bound.
    if part.is_empty() || part.len() / 4 * 3 > MAX_PART {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(part).ok()?;
    String::from_utf8(bytes).ok()
}

/// A claim as display text: control and invisible formatting characters replaced, at most
/// [`MAX_CLAIM`] characters.
fn clean(v: &str) -> String {
    v.trim()
        .chars()
        .map(|c| {
            if c.is_control()
                || matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
            {
                char::REPLACEMENT_CHARACTER
            } else {
                c
            }
        })
        .take(MAX_CLAIM)
        .collect()
}

/// Host of an `https://host[:port]/path` URL (an issuer, an authorization server), lower case,
/// without port nor user part; `None` for anything else.
pub fn url_host(url: &str) -> Option<String> {
    let url = url.trim();
    let rest = url
        .get(..8)
        .filter(|p| p.eq_ignore_ascii_case("https://"))
        .map(|_| url.get(8..).unwrap_or_default())
        .or_else(|| {
            url.get(..7)
                .filter(|p| p.eq_ignore_ascii_case("http://"))
                .map(|_| url.get(7..).unwrap_or_default())
        })?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = authority.rsplit('@').next().unwrap_or_default();
    let host = if let Some(v6) = host.strip_prefix('[') {
        v6.split(']').next().unwrap_or_default()
    } else {
        host.split(':').next().unwrap_or_default()
    };
    let ok = !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b':' | b'_'));
    ok.then(|| host.to_ascii_lowercase())
}

/// A `NumericDate` (seconds since 1970, UTC) as `YYYY-MM-DDTHH:MM:SSZ`; `None` outside years
/// 1970 to 9999 (a forged claim prints as nothing rather than as a wrong date).
#[must_use]
pub fn utc_text(secs: i64) -> Option<String> {
    // 9999-12-31T23:59:59Z.
    const LAST: i64 = 253_402_300_799;
    if !(0..=LAST).contains(&secs) {
        return None;
    }
    let days = secs / 86_400;
    let rest = secs % 86_400;
    // Civil date of a day count (H. Hinnant, `civil_from_days`), for days >= 0.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    ))
}

/// Shortest run of base64url characters after `eyJ` taken for a JWT header by [`mask_tokens`].
const MIN_JWT_HEAD: usize = 8;
/// Bytes of a token searched for its other occurrences (a cut copy ends the text).
const TOKEN_PREFIX: usize = 16;
/// Shortest token searched for its other occurrences.
const MIN_TOKEN: usize = 8;

fn is_b64url(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

/// Length of the compact JWT that starts `rest`, 0 when none (see [`mask_tokens`]).
fn jwt_len(rest: &[u8]) -> usize {
    if !rest.starts_with(b"eyJ") {
        return 0;
    }
    let head = rest.iter().skip(3).take_while(|b| is_b64url(**b)).count();
    let dot = 3usize.saturating_add(head);
    if head < MIN_JWT_HEAD || rest.get(dot) != Some(&b'.') {
        return 0;
    }
    let tail = rest
        .iter()
        .skip(dot)
        .take_while(|b| is_b64url(**b) || **b == b'.')
        .count();
    dot.saturating_add(tail)
}

/// `text` with every copy of `token` and every compact JWT replaced by `mask`; `None` when
/// nothing was found. Defense in depth for a text kept as evidence (the raw text of a SIP
/// message): its authorization headers are masked when parsed, but a token may also travel in a
/// body, an URI (`access_token=`) or a custom header (`X-Auth-Token`).
///
/// - `token` (at least 8 bytes): every exact copy; an ASCII token of at least 16 bytes also when
///   cut (its first 16 bytes, then as far as the text follows it), as at the end of a raw text
///   kept to its first bytes.
/// - JWT: `eyJ` (base64url of `{"`), at least 8 base64url characters, a dot, then every following
///   base64url character and dot (the payload and signature, even cut).
#[must_use]
pub fn mask_tokens(text: &str, token: Option<&str>, mask: &str) -> Option<String> {
    let bytes = text.as_bytes();
    // Byte spans to mask, found left to right, never overlapping.
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let token = token.filter(|t| t.len() >= MIN_TOKEN).map(str::as_bytes);
    let prefix = token.map(|t| {
        if t.is_ascii() && t.len() >= TOKEN_PREFIX {
            t.get(..TOKEN_PREFIX).unwrap_or(t)
        } else {
            t
        }
    });
    let mut i = 0usize;
    while i < bytes.len() {
        let rest = bytes.get(i..).unwrap_or_default();
        // The longer of a copy of the token and a JWT (two JWTs of one issuer share their head).
        let copy = match (token, prefix) {
            (Some(t), Some(p)) if rest.starts_with(p) => {
                rest.iter().zip(t).take_while(|(a, b)| a == b).count()
            }
            _ => 0,
        };
        let n = copy.max(jwt_len(rest));
        if n > 0 {
            spans.push((i, i.saturating_add(n)));
            i = i.saturating_add(n);
        } else {
            i = i.saturating_add(1);
        }
    }
    if spans.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(text.len());
    let mut at = 0usize;
    for (start, end) in spans {
        // Spans start and end on ASCII bytes, or cover a whole UTF-8 token: char boundaries.
        out.push_str(text.get(at..start).unwrap_or_default());
        out.push_str(mask);
        at = end;
    }
    out.push_str(text.get(at..).unwrap_or_default());
    Some(out)
}

#[cfg(test)]
mod tests {
    #[test]
    fn numeric_dates_print_in_utc() {
        assert_eq!(super::utc_text(0).as_deref(), Some("1970-01-01T00:00:00Z"));
        assert_eq!(
            super::utc_text(1_767_225_600).as_deref(),
            Some("2026-01-01T00:00:00Z")
        );
        assert_eq!(
            super::utc_text(951_825_599).as_deref(),
            Some("2000-02-29T11:59:59Z")
        );
        assert_eq!(
            super::utc_text(253_402_300_799).as_deref(),
            Some("9999-12-31T23:59:59Z")
        );
        assert_eq!(super::utc_text(-1), None);
        assert_eq!(super::utc_text(253_402_300_800), None);
        assert_eq!(super::utc_text(i64::MAX), None);
    }

    use super::*;

    fn b64(s: &str) -> String {
        URL_SAFE_NO_PAD.encode(s)
    }

    fn jwt(header: &str, payload: &str) -> String {
        format!(
            "{}.{}.{}",
            b64(header),
            b64(payload),
            b64("signature-bytes")
        )
    }

    #[test]
    fn keycloak_access_token_claims() {
        let t = jwt(
            r#"{"alg":"RS256","typ":"JWT","kid":"k1"}"#,
            r#"{"exp":1767225900,"iat":1767225600.5,"jti":"x","iss":"https://kc.example/realms/voip","aud":["account","sip"],"sub":"f1e2","typ":"Bearer","azp":"webphone","preferred_username":"alice","scope":"openid sip","email":"alice@example.com"}"#,
        );
        let c = claims(&t).unwrap();
        assert_eq!(c.alg.as_deref(), Some("RS256"));
        assert_eq!(c.typ.as_deref(), Some("Bearer"));
        assert_eq!(c.iss.as_deref(), Some("https://kc.example/realms/voip"));
        assert_eq!(c.aud, ["account", "sip"]);
        assert_eq!(c.azp.as_deref(), Some("webphone"));
        assert_eq!(c.sub.as_deref(), Some("f1e2"));
        assert_eq!(c.preferred_username.as_deref(), Some("alice"));
        assert_eq!(c.scope.as_deref(), Some("openid sip"));
        assert_eq!(c.exp, Some(1_767_225_900));
        assert_eq!(c.iat, Some(1_767_225_600));
        // Nested values never pass for top-level claims.
        let t = jwt(r#"{"alg":"none"}"#, r#"{"x":{"iss":"nested"},"aud":"one"}"#);
        let c = claims(&t).unwrap();
        assert_eq!(c.iss, None);
        assert_eq!(c.aud, ["one"]);
        assert_eq!(c.alg.as_deref(), Some("none"));
        // Unsigned token (empty signature).
        let t = format!("{}.{}.", b64(r#"{"alg":"none"}"#), b64(r#"{"sub":"s"}"#));
        assert_eq!(claims(&t).unwrap().sub.as_deref(), Some("s"));
    }

    #[test]
    fn malformed_tokens_give_nothing() {
        let long_part = "A".repeat(MAX_PART * 2);
        for t in [
            "",
            "opaque-token-value",
            "a.b",
            "a.b.c.d",
            "!!!.???.x",
            &format!("{}.{}.x", b64("[1]"), b64("{}")),
            &format!("{}.{}.x", b64("{}"), b64("not json")),
            &format!("{}.{long_part}.x", b64("{}")),
            &format!(
                "{}.{}.x",
                b64("{}"),
                URL_SAFE_NO_PAD.encode([0xff, 0xfe, 0x7b])
            ),
        ] {
            assert_eq!(claims(t), None, "{t}");
        }
    }

    #[test]
    fn hostile_claims_are_bounded_and_cleaned() {
        let long = "x".repeat(2000);
        let many: Vec<String> = (0..40).map(|i| format!("\"a{i}\"")).collect();
        let payload = format!(
            r#"{{"iss":"{long}","sub":"a\u0007b\u202ec","aud":[{}],"exp":"soon"}}"#,
            many.join(",")
        );
        let c = claims(&jwt("{}", &payload)).unwrap();
        assert_eq!(c.iss.unwrap().chars().count(), MAX_CLAIM);
        assert_eq!(c.sub.as_deref(), Some("a\u{fffd}b\u{fffd}c"));
        assert_eq!(c.aud.len(), MAX_AUDIENCES);
        assert_eq!(c.exp, None);
    }

    #[test]
    fn audiences_are_top_level_only() {
        let t = jwt(
            r#"{"alg":"RS256"}"#,
            r#"{"aud":["pbx","account"],"x":{"aud":"evil"},"y":[{"aud":"evil2"}]}"#,
        );
        assert_eq!(claims(&t).unwrap().aud, ["pbx", "account"]);
        let t = jwt(
            r#"{"alg":"RS256"}"#,
            r#"{"z":{"aud":["nested"]},"aud":"one"}"#,
        );
        assert_eq!(claims(&t).unwrap().aud, ["one"]);
        let t = jwt(r#"{"alg":"RS256"}"#, r#"{"x":{"aud":"evil"}}"#);
        assert_eq!(claims(&t).unwrap().aud, Vec::<String>::new());
    }

    #[test]
    fn tokens_and_jwts_are_masked_wherever_they_are() {
        let t = jwt(r#"{"alg":"RS256","typ":"JWT"}"#, r#"{"sub":"dave"}"#);
        let token = format!("{t}sig");
        let text = format!(
            "MESSAGE sip:x SIP/2.0\nX-Auth-Token: {token}\n\nhttps://a/?access_token={t}&b=1 \
             and op4que-t0ken-abcdefgh0123 and op4que-t0ken"
        );
        let out = mask_tokens(&text, Some("op4que-t0ken-abcdefgh0123"), "<m>").unwrap();
        assert_eq!(
            out,
            "MESSAGE sip:x SIP/2.0\nX-Auth-Token: <m>\n\nhttps://a/?access_token=<m>&b=1 \
             and <m> and op4que-t0ken"
        );
        // A long opaque token cut at the end of the text (its first 16 bytes or more).
        let long = "Zx9-opaque-token-0123456789-abcdef";
        let cut = format!("Body: {}", &long[..20]);
        assert_eq!(mask_tokens(&cut, Some(long), "<m>").unwrap(), "Body: <m>");
        // A JWT cut after its header and a dot.
        let head = t.split('.').next().unwrap();
        assert_eq!(
            mask_tokens(&format!("a {head}.eyJzd"), None, "<m>").unwrap(),
            "a <m>"
        );
        // Nothing to mask: short `eyJ` words, a header without its dot, a short token.
        assert_eq!(
            mask_tokens("eyJ. eyJabc.d eyJabcdefghij", Some("short"), "<m>"),
            None
        );
        // Non-ASCII text and token never split a character.
        let out = mask_tokens("é tökén-tökén-x é", Some("tökén-tökén-x"), "<m>").unwrap();
        assert_eq!(out, "é <m> é");
    }

    #[test]
    fn hosts_of_urls() {
        for (url, host) in [
            ("https://kc.example/realms/voip", Some("kc.example")),
            ("HTTPS://KC.Example:8443/x", Some("kc.example")),
            ("http://user@idp.local", Some("idp.local")),
            ("https://[2001:db8::1]:8443/realms/a", Some("2001:db8::1")),
            ("kc.example", None),
            ("ftp://kc.example", None),
            ("https://", None),
            ("https://bad host/", None),
        ] {
            assert_eq!(url_host(url).as_deref(), host, "{url}");
        }
    }
}
