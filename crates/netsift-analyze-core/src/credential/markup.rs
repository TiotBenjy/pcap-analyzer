//! Secrets of text bodies that are neither JSON nor a strict form, masked before they are stored
//! (P7.5, ADR-057): XML and SOAP, GraphQL, and free text sent without type or as `text/plain`.
//!
//! Two simple textual rules, each a single bounded pass over the text, with the name rule of the
//! URI parameters ([`super::uri::is_sensitive_param`]):
//!
//! - [`mask_markup`]: the text of an element named like a secret
//!   (`<password>x</password>`, `<wsse:Password ...>x</wsse:Password>`: up to the next `<`, or a
//!   whole `<![CDATA[...]]>` section), and a quoted value after a name, bare or quoted, and `=`
//!   or `:` (`password="x"` attribute, `password: "x"` GraphQL argument, `"password": "x"` or
//!   `{'password':'x'}` object member, `password: \"x\"` inside a JSON string). A `\` escapes in
//!   a value after `:`, not in an XML attribute; the value of another name is not skipped, so a
//!   quote never closed hides nothing that follows;
//! - [`mask_loose_pairs`]: the value of a `name=value` pair named like a secret (blanks allowed
//!   around `=`), up to the next `&` or the end of the line, wherever the pair starts (after a
//!   blank, `&`, `?`, `;` or `,`);
//!   a value that starts like JSON (`data={"password":...}`) has its sensitive keys masked
//!   ([`super::json::mask_json`]) when its name is not itself sensitive.
//!
//! The masked value becomes [`MASK`] (quoted when it was).

use std::borrow::Cow;

use super::json::mask_json;
use super::uri::{MASK, is_sensitive_param};

/// Bytes looked at for the end of a start tag (`<password a="1" ...>`).
const MAX_TAG: usize = 4096;

fn is_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

/// End of the name starting at `start`: name bytes, and a `prefix:local` qualified name (a `:`
/// followed by a letter), but not the `:` of `name: value`.
fn name_end(bytes: &[u8], start: usize) -> usize {
    let mut end = start;
    loop {
        while bytes.get(end).is_some_and(|&c| is_name_byte(c)) {
            end += 1;
        }
        if bytes.get(end) == Some(&b':') && bytes.get(end + 1).is_some_and(u8::is_ascii_alphabetic)
        {
            end += 1;
        } else {
            return end;
        }
    }
}

/// Local part of a qualified XML name (`wsse:Password` -> `Password`).
fn local(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}

/// `text` with the spans replaced by [`MASK`] (`quote` around it when given), in order.
fn replace<'a>(text: &'a str, spans: &[(usize, usize, Option<String>)]) -> Cow<'a, str> {
    if spans.is_empty() {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for (start, end, quote) in spans {
        out.push_str(text.get(at..*start).unwrap_or_default());
        if let Some(q) = quote {
            out.push_str(q);
            out.push_str(MASK);
            out.push_str(q);
        } else {
            out.push_str(MASK);
        }
        at = *end;
    }
    out.push_str(text.get(at..).unwrap_or_default());
    Cow::Owned(out)
}

/// Longest quoted name read as a key (`"password": ...`).
const MAX_QUOTED_NAME: usize = 128;
/// Opening of an XML character data section.
const CDATA: &[u8] = b"<![CDATA[";

/// How the value after a name is quoted.
#[derive(Clone, Copy)]
enum Quote {
    /// `"..."` or `'...'`; `escapes`: a `\` escapes the next byte (GraphQL, JavaScript), not in
    /// XML attributes.
    Plain { q: u8, escapes: bool },
    /// `\"...\"`: a string inside a JSON string (GraphQL sent as JSON).
    Escaped(u8),
}

/// End (exclusive) of the value opened at `start` (on its opening quote), or the end of the text
/// when it is not closed.
fn value_end(bytes: &[u8], start: usize, quote: Quote) -> usize {
    match quote {
        Quote::Plain { q, escapes } => {
            let mut i = start + 1;
            while let Some(&b) = bytes.get(i) {
                if escapes && b == b'\\' {
                    i += 2;
                } else if b == q {
                    return i + 1;
                } else {
                    i += 1;
                }
            }
            bytes.len()
        }
        Quote::Escaped(q) => {
            let mut i = start + 2;
            while let Some(&b) = bytes.get(i) {
                match (b, bytes.get(i + 1)) {
                    (b'\\', Some(&c)) if c == q => return i + 2,
                    // `\\` is a backslash of the inner string, escaping what follows (itself
                    // escaped for the JSON string when it is `\\` or a quote).
                    (b'\\', Some(b'\\')) => {
                        i += if bytes.get(i + 2) == Some(&b'\\') {
                            4
                        } else {
                            3
                        };
                    }
                    (b'\\', _) => i += 2,
                    _ => i += 1,
                }
            }
            bytes.len()
        }
    }
}

/// The name starting at `i`, and where it ends: a bare name, or a name between quotes (a key:
/// `"password"`, `'password'`, at most [`MAX_QUOTED_NAME`] bytes).
fn name_at(bytes: &[u8], i: usize) -> Option<(usize, usize, usize)> {
    let b = *bytes.get(i)?;
    if matches!(b, b'"' | b'\'') {
        let window = bytes.get(i + 1..(i + 2 + MAX_QUOTED_NAME).min(bytes.len()))?;
        let close = window.iter().position(|&c| c == b)?;
        let inner = window.get(..close)?;
        let first = *inner.first()?;
        if !(first.is_ascii_alphabetic() || first == b'_')
            || !inner.iter().all(|&c| is_name_byte(c) || c == b':')
        {
            return None;
        }
        return Some((i + 1, i + 1 + close, i + 2 + close));
    }
    let starts = (b.is_ascii_alphabetic() || b == b'_')
        && !i
            .checked_sub(1)
            .and_then(|p| bytes.get(p))
            .is_some_and(|&p| is_name_byte(p));
    if !starts {
        return None;
    }
    let end = name_end(bytes, i);
    Some((i, end, end))
}

/// End of the text of the element whose start tag ends at `gt` (its `>`): up to the next `<`, or
/// a whole character data section (`<![CDATA[...]]>`).
fn element_text_end(bytes: &[u8], gt: usize) -> usize {
    let from = gt + 1;
    if bytes
        .get(from..)
        .is_some_and(|rest| rest.starts_with(CDATA))
    {
        let body = from + CDATA.len();
        return bytes
            .get(body..)
            .unwrap_or_default()
            .windows(3)
            .position(|w| w == b"]]>")
            .map_or(bytes.len(), |n| body + n + 3);
    }
    bytes
        .get(from..)
        .unwrap_or_default()
        .iter()
        .position(|&c| c == b'<')
        .map_or(bytes.len(), |n| from + n)
}

/// `text` with the elements, attributes and quoted arguments named like a secret masked.
pub fn mask_markup(text: &str) -> Cow<'_, str> {
    let bytes = text.as_bytes();
    let mut spans = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let Some((name_start, name_stop, end)) = name_at(bytes, i) else {
            i += 1;
            continue;
        };
        let name = text.get(name_start..name_stop).unwrap_or_default();
        let element = name_start == i && i.checked_sub(1).and_then(|p| bytes.get(p)) == Some(&b'<');
        i = end;
        if element {
            if !is_sensitive_param(local(name)) {
                continue;
            }
            // Text of the element: after the end of the start tag (within `MAX_TAG` bytes).
            let window = bytes
                .get(end..(end + MAX_TAG).min(bytes.len()))
                .unwrap_or_default();
            let Some(close) = window.iter().position(|&c| c == b'>' || c == b'<') else {
                continue;
            };
            let gt = end + close;
            if bytes.get(gt) != Some(&b'>') || bytes.get(gt.wrapping_sub(1)) == Some(&b'/') {
                continue;
            }
            let text_end = element_text_end(bytes, gt);
            if text
                .get(gt + 1..text_end)
                .is_some_and(|c| !c.trim().is_empty())
            {
                spans.push((gt + 1, text_end, None));
            }
            i = text_end;
            continue;
        }
        // `name = "value"`, `name: 'value'`, `"name": "value"`, `name: \"value\"`.
        let mut j = end;
        while bytes.get(j).is_some_and(|c| *c == b' ' || *c == b'\t') {
            j += 1;
        }
        let Some(&sep) = bytes.get(j).filter(|c| matches!(c, b'=' | b':')) else {
            continue;
        };
        j += 1;
        while bytes.get(j).is_some_and(|c| *c == b' ' || *c == b'\t') {
            j += 1;
        }
        let quote = match (bytes.get(j), bytes.get(j + 1)) {
            (Some(&q @ (b'"' | b'\'')), _) => Quote::Plain {
                q,
                // XML attributes have no escapes; GraphQL and JavaScript strings do.
                escapes: sep == b':',
            },
            (Some(b'\\'), Some(&q @ (b'"' | b'\''))) => Quote::Escaped(q),
            _ => continue,
        };
        if !is_sensitive_param(local(name)) {
            // Not a secret: go on right after the opening quote, so that a quote never closed
            // (`path="C:\temp\"`) hides nothing that follows.
            i = j + 1;
            continue;
        }
        let stop = value_end(bytes, j, quote);
        let q = match quote {
            Quote::Plain { q, .. } => char::from(q).to_string(),
            Quote::Escaped(q) => format!("\\{}", char::from(q)),
        };
        spans.push((j, stop, Some(q)));
        i = stop;
    }
    replace(text, &spans)
}

/// `text` with the values of its `name=value` pairs named like a secret masked, up to the next
/// `&` or the end of the line (see the module).
pub fn mask_loose_pairs(text: &str) -> Cow<'_, str> {
    let bytes = text.as_bytes();
    let mut spans: Vec<(usize, usize, Option<char>)> = Vec::new();
    let mut nested: Vec<(usize, usize, String)> = Vec::new();
    let name_byte = |c: u8| {
        c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.' | b'[' | b']' | b'%' | b'+')
    };
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        let after_sep = i == 0
            || i.checked_sub(1)
                .and_then(|p| bytes.get(p))
                .is_some_and(|p| p.is_ascii_whitespace() || matches!(p, b'&' | b'?' | b';' | b','));
        if !after_sep || !name_byte(b) {
            i += 1;
            continue;
        }
        let end = bytes
            .get(i..)
            .unwrap_or_default()
            .iter()
            .position(|&c| !name_byte(c))
            .map_or(bytes.len(), |n| i + n);
        // Blanks around `=` are allowed (`password = S`).
        let blank = |c: &u8| *c == b' ' || *c == b'\t';
        let eq = end
            + bytes
                .get(end..)
                .unwrap_or_default()
                .iter()
                .take_while(|c| blank(c))
                .count();
        if bytes.get(eq) != Some(&b'=') {
            i = end.max(i + 1);
            continue;
        }
        let name = text.get(i..end).unwrap_or_default();
        let start = eq
            + 1
            + bytes
                .get(eq + 1..)
                .unwrap_or_default()
                .iter()
                .take_while(|c| blank(c))
                .count();
        let sensitive = is_sensitive_param(name);
        // End of the line, looked for only when the value needs it (each byte is scanned once).
        let line_end = |from: usize| {
            bytes
                .get(from..)
                .unwrap_or_default()
                .iter()
                .position(|&c| c == b'\r' || c == b'\n')
                .map_or(bytes.len(), |n| from + n)
        };
        if matches!(bytes.get(start), Some(b'{' | b'[')) {
            // A JSON value runs to the end of the line (it may hold `&`).
            let stop = line_end(start);
            let value = text.get(start..stop).unwrap_or_default();
            if sensitive {
                spans.push((start, stop, None));
            } else if let Cow::Owned(m) = mask_json(value) {
                nested.push((start, stop, m));
            }
            i = stop;
            continue;
        }
        // A secret runs to the next `&` or the end of the line (blanks included); another value
        // stops at a blank too, where the next pair may start.
        let value_end = bytes
            .get(start..)
            .unwrap_or_default()
            .iter()
            .position(|&c| {
                c == b'&' || c == b'\r' || c == b'\n' || (!sensitive && c.is_ascii_whitespace())
            })
            .map_or(bytes.len(), |n| start + n);
        if sensitive && value_end > start {
            spans.push((start, value_end, None));
        }
        i = value_end.max(start);
    }
    if spans.is_empty() && nested.is_empty() {
        return Cow::Borrowed(text);
    }
    // Merge both kinds of replacement, in order.
    let mut all: Vec<(usize, usize, String)> = spans
        .into_iter()
        .map(|(s, e, _)| (s, e, MASK.to_owned()))
        .chain(nested)
        .collect();
    all.sort_by_key(|r| r.0);
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for (start, end, with) in all {
        out.push_str(text.get(at..start).unwrap_or_default());
        out.push_str(&with);
        at = end;
    }
    out.push_str(text.get(at..).unwrap_or_default());
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_elements_and_attributes_are_masked() {
        let soap = r#"<soap:Envelope><soap:Header><wsse:Security><wsse:UsernameToken>
<wsse:Username>bob</wsse:Username><wsse:Password Type="PasswordText">s3cret</wsse:Password>
</wsse:UsernameToken></wsse:Security></soap:Header><login user="bob" password='p2' token="t3"/>"#;
        let masked = mask_markup(soap);
        for secret in ["s3cret", "p2", "t3"] {
            assert!(!masked.contains(secret), "{masked}");
        }
        assert!(masked.contains("<wsse:Username>bob</wsse:Username>"));
        assert!(masked.contains(r#"<wsse:Password Type="PasswordText"><masked></wsse:Password>"#));
        assert!(masked.contains("password='<masked>'"));
        // A token element wrapping other elements has no text of its own to mask.
        assert!(masked.contains("<wsse:UsernameToken>\n<wsse:Username>"));
        assert!(matches!(
            mask_markup("<a>1</a><b x=\"y\"/>"),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn graphql_arguments_are_masked() {
        let query = r#"mutation { login(username: "bob", password: "gq-pw") { token } }"#;
        assert_eq!(
            mask_markup(query),
            r#"mutation { login(username: "bob", password: "<masked>") { token } }"#
        );
        // Escaped quote inside the value, and a value cut by the end of the text.
        assert_eq!(
            mask_markup(r#"{secret: "a\"b", next: 1} apiKey: "cut"#),
            r#"{secret: "<masked>", next: 1} apiKey: "<masked>""#
        );
    }

    #[test]
    fn loose_pairs_are_masked_to_the_end_of_the_line() {
        let text = "user=bob password=two words\r\nnext=1&token=abc&x=2\ndata={\"password\":\"j1\",\"a\":1}&z=3";
        let masked = mask_loose_pairs(text);
        assert_eq!(
            masked,
            "user=bob password=<masked>\r\nnext=1&token=<masked>&x=2\ndata={\"password\":\"<masked>\",\"a\":1}&z=3"
        );
        assert!(matches!(
            mask_loose_pairs("plain text, nothing=here"),
            Cow::Borrowed(_)
        ));
        // A name is read whole: a word that contains a password name, a dotted name.
        assert_eq!(mask_loose_pairs("xpassword=1"), "xpassword=<masked>");
        assert_eq!(mask_loose_pairs("a.password=1"), "a.password=<masked>");
        assert_eq!(
            mask_loose_pairs("password = S\nx=1"),
            "password = <masked>\nx=1"
        );
    }

    #[test]
    fn quoted_keys_cdata_and_escaped_strings_are_masked() {
        assert_eq!(
            mask_markup(r#"{'password':'S', "api_key" : "K", 'user':'bob'}"#),
            r#"{'password':'<masked>', "api_key" : "<masked>", 'user':'bob'}"#
        );
        assert_eq!(
            mask_markup("<Password><![CDATA[S<x>]]></Password><User>bob</User>"),
            "<Password><masked></Password><User>bob</User>"
        );
        assert_eq!(mask_markup("<Password><![CDATA[cut"), "<Password><masked>");
        // GraphQL inside a JSON string.
        assert_eq!(
            mask_markup(
                r#"{"query":"mutation { login(user: \"bob\", password: \"S\\\"q\") { ok } }"}"#
            ),
            r#"{"query":"mutation { login(user: \"bob\", password: \"<masked>\") { ok } }"}"#
        );
    }

    #[test]
    fn an_unclosed_quote_hides_nothing_after_it() {
        // No `\` escape in an XML attribute.
        assert_eq!(
            mask_markup(r#"<Config path="C:\temp\" password="S"/>"#),
            r#"<Config path="C:\temp\" password="<masked>"/>"#
        );
        assert_eq!(
            mask_markup(r#"<msg>Status: "</msg><password>S</password>"#),
            r#"<msg>Status: "</msg><password><masked></password>"#
        );
        assert_eq!(
            mask_markup(r#"note: "never closed, token: "T""#),
            r#"note: "never closed, token: "<masked>""#
        );
    }

    #[test]
    fn hostile_texts_never_panic() {
        for text in [
            "password: \\",
            "password: \\\"",
            "<password><![CDATA[",
            "\"",
            "'pass",
            "\"password\":",
            "<",
            "<password",
            "<password>",
            "<password/>",
            "password=",
            "password:",
            "password: \"",
            "=&=&",
            "é=é&password=é",
            "<é>",
            "x='",
            "\\\"",
        ] {
            let _ = mask_markup(text);
            let _ = mask_loose_pairs(text);
        }
        let noise: String = (0..8192u32)
            .map(|i| char::from_u32(i * 7919 % 0x250).unwrap_or('x'))
            .collect();
        let _ = mask_markup(&noise);
        let _ = mask_loose_pairs(&noise);
        // Many unclosed start tags: each looks at most `MAX_TAG` bytes ahead.
        let many = "<password ".repeat(10_000);
        let _ = mask_markup(&many);
        // Many pairs on one long line: each byte is scanned a bounded number of times.
        let pairs = "a=1 ".repeat(50_000) + "password=x";
        assert!(mask_loose_pairs(&pairs).ends_with("password=<masked>"));
    }
}
