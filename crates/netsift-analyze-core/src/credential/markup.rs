//! Secrets of text bodies that are neither JSON nor a strict form, masked before they are stored
//! (P7.5, ADR-057): XML and SOAP, GraphQL, and free text sent without type or as `text/plain`.
//!
//! Two simple textual rules, each a single bounded pass over the text, with the name rule of the
//! URI parameters ([`super::uri::is_sensitive_param`]):
//!
//! - [`mask_markup`]: the text of an element named like a secret
//!   (`<password>x</password>`, `<wsse:Password ...>x</wsse:Password>`: up to the next `<`), and
//!   a quoted value after a name and `=` or `:` (`password="x"` attribute, `password: "x"`
//!   GraphQL argument or object member);
//! - [`mask_loose_pairs`]: the value of a `name=value` pair named like a secret, up to the next
//!   `&` or the end of the line, wherever the pair starts (after a blank, `&`, `?`, `;` or `,`);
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
fn replace<'a>(text: &'a str, spans: &[(usize, usize, Option<char>)]) -> Cow<'a, str> {
    if spans.is_empty() {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for &(start, end, quote) in spans {
        out.push_str(text.get(at..start).unwrap_or_default());
        if let Some(q) = quote {
            out.push(q);
            out.push_str(MASK);
            out.push(q);
        } else {
            out.push_str(MASK);
        }
        at = end;
    }
    out.push_str(text.get(at..).unwrap_or_default());
    Cow::Owned(out)
}

/// End (exclusive) of the string quoted by `q` that starts at `start`, `\` escapes skipped, or
/// the end of the text when it is cut.
fn quoted_end(bytes: &[u8], start: usize, q: u8) -> usize {
    let mut i = start + 1;
    while let Some(&b) = bytes.get(i) {
        if b == b'\\' {
            i += 2;
        } else if b == q {
            return i + 1;
        } else {
            i += 1;
        }
    }
    bytes.len()
}

/// `text` with the elements, attributes and quoted arguments named like a secret masked.
pub fn mask_markup(text: &str) -> Cow<'_, str> {
    let bytes = text.as_bytes();
    let mut spans = Vec::new();
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        let starts_name = (b.is_ascii_alphabetic() || b == b'_')
            && !i
                .checked_sub(1)
                .and_then(|p| bytes.get(p))
                .is_some_and(|&p| is_name_byte(p));
        if !starts_name {
            i += 1;
            continue;
        }
        let end = name_end(bytes, i);
        let name = text.get(i..end).unwrap_or_default();
        let element = i.checked_sub(1).and_then(|p| bytes.get(p)) == Some(&b'<');
        i = end;
        if element {
            if !is_sensitive_param(local(name)) {
                continue;
            }
            // Text of the element: after the end of the start tag, up to the next `<`.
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
            let content_end = bytes
                .get(gt + 1..)
                .unwrap_or_default()
                .iter()
                .position(|&c| c == b'<')
                .map_or(bytes.len(), |n| gt + 1 + n);
            if text
                .get(gt + 1..content_end)
                .is_some_and(|c| !c.trim().is_empty())
            {
                spans.push((gt + 1, content_end, None));
            }
            i = content_end;
            continue;
        }
        // `name = "value"`, `name: 'value'`.
        let mut j = end;
        while bytes.get(j).is_some_and(|c| *c == b' ' || *c == b'\t') {
            j += 1;
        }
        if !matches!(bytes.get(j), Some(b'=' | b':')) {
            continue;
        }
        j += 1;
        while bytes.get(j).is_some_and(|c| *c == b' ' || *c == b'\t') {
            j += 1;
        }
        let Some(&q) = bytes.get(j).filter(|q| matches!(q, b'"' | b'\'')) else {
            continue;
        };
        let value_end = quoted_end(bytes, j, q);
        if is_sensitive_param(local(name)) {
            spans.push((j, value_end, Some(char::from(q))));
        }
        i = value_end;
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
        if bytes.get(end) != Some(&b'=') {
            i = end.max(i + 1);
            continue;
        }
        let name = text.get(i..end).unwrap_or_default();
        let start = end + 1;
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
    }

    #[test]
    fn hostile_texts_never_panic() {
        for text in [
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
