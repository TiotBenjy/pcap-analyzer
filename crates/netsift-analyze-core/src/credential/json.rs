//! Secrets of JSON texts (request and response bodies) masked before they are stored, and the
//! fields read from them for the Credentials tab (P7.5, ADR-057).
//!
//! A body preview is the start of a body: its JSON may be cut anywhere, or not be JSON at all.
//! The scanner here never fails: it walks the text once, tolerates a cut string, a missing
//! bracket or stray characters, and keeps at most [`MAX_DEPTH`] levels of nesting: every value
//! of a deeper container is masked (its keys are not tracked).
//!
//! A value is masked when its key is sensitive by the shared rule of the URI parameters
//! ([`super::uri::is_sensitive_param`]: passwords, tokens, keys, secrets, sessions...), at any
//! depth; when the value of a sensitive key is an object or an array, every value inside it is
//! masked. The key stays visible, the value becomes the string `"<masked>"` (whatever its type),
//! and a value cut by the end of the text is masked up to the end.

use std::borrow::Cow;

use super::uri::{MASK, is_sensitive_param};

/// Nesting levels kept by the scanner.
pub const MAX_DEPTH: usize = 64;
/// Characters of a key decoded for the comparison.
const MAX_KEY: usize = 256;
/// Characters of a value decoded by [`fields`].
const MAX_VALUE: usize = 1024;

/// Byte order mark (U+FEFF) that may open a UTF-8 text.
pub const BOM: char = '\u{feff}';

/// True when `text` starts (after blanks and a byte order mark) like a JSON object or array.
pub fn looks_like_json(text: &str) -> bool {
    let text = text.trim_start();
    let text = text.strip_prefix(BOM).unwrap_or(text).trim_start();
    matches!(text.as_bytes().first(), Some(b'{' | b'['))
}

/// A scalar value of a JSON text, with the key it belongs to (the key of its object, or of the
/// array holding it).
#[derive(Clone, PartialEq, Eq)]
pub struct Field {
    /// Decoded key, at most 256 characters (empty at the top level).
    pub key: String,
    /// Decoded value: the text of a string (at most 1 024 characters), else the literal as sent
    /// (`12`, `true`, `null`).
    pub value: String,
    /// Nesting depth of the value (1 for a field of the top-level object).
    pub depth: usize,
    /// The value is an element of an array (named by the array's key), not a field of an object.
    pub in_array: bool,
}

impl std::fmt::Debug for Field {
    /// The value may be a secret: only the key and the depth are shown.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Field")
            .field("key", &self.key)
            .field("depth", &self.depth)
            .finish_non_exhaustive()
    }
}

/// `text` with the values of its sensitive keys masked, borrowed when nothing changes.
pub fn mask_json(text: &str) -> Cow<'_, str> {
    let mut spans = Vec::new();
    scan(text, |s| {
        if s.masked {
            spans.push((s.start, s.end));
        }
    });
    if spans.is_empty() {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for (start, end) in spans {
        out.push_str(text.get(at..start).unwrap_or_default());
        out.push('"');
        out.push_str(MASK);
        out.push('"');
        at = end;
    }
    out.push_str(text.get(at..).unwrap_or_default());
    Cow::Owned(out)
}

/// The scalar values of `text` with their keys, in order, at most `max`.
pub fn fields(text: &str, max: usize) -> Vec<Field> {
    let mut out = Vec::new();
    scan(text, |s| {
        if out.len() < max {
            out.push(Field {
                key: s.key.to_owned(),
                value: s.value(text),
                depth: s.depth,
                in_array: s.in_array,
            });
        }
    });
    out
}

/// A scalar found by [`scan`].
struct Scalar<'k> {
    key: &'k str,
    /// Byte span of the value in the text (quotes included).
    start: usize,
    end: usize,
    string: bool,
    masked: bool,
    depth: usize,
    in_array: bool,
}

impl Scalar<'_> {
    fn value(&self, text: &str) -> String {
        let raw = text.get(self.start..self.end).unwrap_or_default();
        if self.string {
            let inner = raw.strip_prefix('"').unwrap_or(raw);
            let inner = inner.strip_suffix('"').unwrap_or(inner);
            unescape(inner, MAX_VALUE)
        } else {
            raw.chars().take(MAX_VALUE).collect()
        }
    }
}

/// One open container.
struct Level {
    object: bool,
    /// Object: the next string is a key.
    expect_key: bool,
    /// Key of the value being read (object), or key of the container itself (array).
    key: String,
    /// Everything inside is masked.
    masked: bool,
}

/// Walks `text` and calls `on` for every scalar value.
fn scan(text: &str, mut on: impl FnMut(&Scalar<'_>)) {
    let bytes = text.as_bytes();
    let mut stack: Vec<Level> = Vec::new();
    // Containers opened beyond `MAX_DEPTH`, not kept.
    let mut hidden = 0usize;
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        match b {
            b'{' | b'[' => {
                let (key, masked) = value_context(&stack);
                if stack.len() < MAX_DEPTH {
                    stack.push(Level {
                        object: b == b'{',
                        expect_key: b == b'{',
                        key: if b == b'{' { String::new() } else { key },
                        masked: masked || stack.last().is_some_and(|l| l.masked),
                    });
                } else {
                    hidden = hidden.saturating_add(1);
                }
                i += 1;
            }
            b'}' | b']' => {
                if hidden > 0 {
                    hidden -= 1;
                } else {
                    stack.pop();
                }
                i += 1;
            }
            b',' => {
                if hidden == 0
                    && let Some(top) = stack.last_mut()
                    && top.object
                {
                    top.expect_key = true;
                }
                i += 1;
            }
            b':' => {
                if hidden == 0
                    && let Some(top) = stack.last_mut()
                    && top.object
                {
                    top.expect_key = false;
                }
                i += 1;
            }
            b'"' => {
                let end = string_end(bytes, i);
                let is_key = hidden == 0 && stack.last().is_some_and(|l| l.object && l.expect_key);
                if is_key {
                    let raw = text.get(i + 1..end).unwrap_or_default();
                    let raw = raw.strip_suffix('"').unwrap_or(raw);
                    if let Some(top) = stack.last_mut() {
                        top.key = key_text(raw);
                    }
                } else {
                    report(&stack, hidden > 0, i, end, true, &mut on);
                }
                i = end;
            }
            b if b.is_ascii_whitespace() => i += 1,
            _ => {
                // A number, a literal, or anything else (a byte order mark, an anti-XSSI prefix
                // `)]}'`, a JSONP callback `cb(`) up to the next delimiter: never past the
                // opening of a container.
                let len = bytes
                    .get(i..)
                    .unwrap_or_default()
                    .iter()
                    .position(|c| {
                        matches!(c, b',' | b'{' | b'[' | b'}' | b']' | b':' | b'"')
                            || c.is_ascii_whitespace()
                    })
                    .unwrap_or(bytes.len() - i);
                let end = i + len.max(1);
                // A stray byte inside a UTF-8 character is skipped with it.
                let end = (end..=bytes.len())
                    .find(|e| text.is_char_boundary(*e))
                    .unwrap_or(bytes.len());
                report(&stack, hidden > 0, i, end, false, &mut on);
                i = end;
            }
        }
    }
}

/// Key and sensitivity of a value starting at the current position.
fn value_context(stack: &[Level]) -> (String, bool) {
    match stack.last() {
        Some(top) if top.object => (top.key.clone(), is_sensitive_param(&top.key)),
        Some(top) => (top.key.clone(), false),
        None => (String::new(), false),
    }
}

/// The text of a key for the comparison: decoded, at most [`MAX_KEY`] characters; a longer key
/// keeps its start and its end (the name rule compares both, like a long parameter name).
fn key_text(raw: &str) -> String {
    let head = unescape(raw, MAX_KEY);
    if raw.chars().nth(MAX_KEY).is_none() {
        return head;
    }
    let half = MAX_KEY / 2;
    let start = raw.char_indices().rev().nth(half - 1).map_or(0, |(i, _)| i);
    let tail = unescape(raw.get(start..).unwrap_or_default(), half);
    let mut key: String = head.chars().take(half).collect();
    key.push_str(&tail);
    key
}

/// Calls `on` for a scalar; `deep` when it lies in a container beyond [`MAX_DEPTH`] (masked).
fn report(
    stack: &[Level],
    deep: bool,
    start: usize,
    end: usize,
    string: bool,
    on: &mut impl FnMut(&Scalar<'_>),
) {
    let Some(top) = stack.last() else {
        // A scalar at the top level (not JSON, or a lone value): nothing to name it.
        return;
    };
    let sensitive = top.object && is_sensitive_param(&top.key);
    on(&Scalar {
        key: &top.key,
        start,
        end,
        string,
        masked: deep || top.masked || sensitive,
        depth: stack.len(),
        in_array: !top.object,
    });
}

/// End (exclusive, after the closing quote) of the string starting at `start`, or the end of the
/// text when it is cut.
fn string_end(bytes: &[u8], start: usize) -> usize {
    let mut i = start + 1;
    while let Some(&b) = bytes.get(i) {
        match b {
            b'\\' => i += 2,
            b'"' => return i + 1,
            _ => i += 1,
        }
    }
    bytes.len()
}

/// The text of a JSON string (without its quotes), escapes decoded, at most `max` characters.
fn unescape(raw: &str, max: usize) -> String {
    let mut out = String::new();
    let mut chars = raw.chars();
    let mut n = 0usize;
    while let Some(c) = chars.next() {
        if n >= max {
            break;
        }
        n += 1;
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some('b') => out.push('\u{8}'),
            Some('f') => out.push('\u{c}'),
            Some('u') => {
                let hex: String = chars.by_ref().take(4).collect();
                let unit = u32::from_str_radix(&hex, 16).ok();
                let decoded = match unit {
                    Some(hi @ 0xD800..=0xDBFF) => {
                        let rest = chars.as_str();
                        let lo = rest
                            .strip_prefix("\\u")
                            .and_then(|r| r.get(..4))
                            .and_then(|h| u32::from_str_radix(h, 16).ok())
                            .filter(|lo| (0xDC00..=0xDFFF).contains(lo));
                        if let Some(lo) = lo {
                            chars = rest.get(6..).unwrap_or_default().chars();
                            char::from_u32(0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00))
                        } else {
                            None
                        }
                    }
                    Some(u) => char::from_u32(u),
                    None => None,
                };
                out.push(decoded.unwrap_or('\u{FFFD}'));
            }
            Some(other) => out.push(other),
            None => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitive_values_are_masked_at_any_depth() {
        let text = r#"{"user": "bob", "password": "hunter2", "remember": true,
            "auth": {"type": "otp", "code": 123456}, "items": [1, 2],
            "profile": {"name": "Bob", "apiKey": "k-1", "tokens": ["a", {"x": "b"}]}}"#;
        let masked = mask_json(text);
        assert_eq!(
            masked,
            r#"{"user": "bob", "password": "<masked>", "remember": true,
            "auth": {"type": "<masked>", "code": "<masked>"}, "items": [1, 2],
            "profile": {"name": "Bob", "apiKey": "<masked>", "tokens": ["<masked>", {"x": "<masked>"}]}}"#
        );
    }

    #[test]
    fn prefixes_never_hide_the_json_after_them() {
        let masked = r#"{"access_token":"<masked>"}"#;
        for (prefix, suffix) in [
            ("\u{feff}", ""),
            ("\u{feff} \n", ""),
            (")]}',\n", ""),
            ("while(1);", ""),
            ("cb(", ");"),
            ("/**/ typeof cb === 'function' && cb(", ");"),
        ] {
            let text = format!(r#"{prefix}{{"access_token":"S"}}{suffix}"#);
            assert_eq!(
                mask_json(&text),
                format!("{prefix}{masked}{suffix}"),
                "{prefix}"
            );
        }
        assert!(looks_like_json("\u{feff}{}"));
        assert!(looks_like_json(" \u{feff} ["));
        assert!(!looks_like_json("\u{feff}x{"));
    }

    #[test]
    fn oauth_responses_are_masked() {
        let text = r#"{"access_token":"eyJhbGciOi.x.y","token_type":"Bearer","expires_in":3600,"refresh_token":"r-1","id_token":"i-1","scope":"openid"}"#;
        assert_eq!(
            mask_json(text),
            r#"{"access_token":"<masked>","token_type":"Bearer","expires_in":3600,"refresh_token":"<masked>","id_token":"<masked>","scope":"openid"}"#
        );
    }

    #[test]
    fn nothing_to_mask_is_borrowed() {
        let text = r#"{"name": "x", "list": [1, "two", null]}"#;
        assert!(matches!(mask_json(text), Cow::Borrowed(_)));
        assert!(matches!(mask_json("not json at all"), Cow::Borrowed(_)));
    }

    #[test]
    fn cut_and_broken_texts_are_tolerated() {
        // Cut inside the value of a sensitive key: masked up to the end.
        assert_eq!(
            mask_json(r#"{"user":"bob","password":"hun"#),
            r#"{"user":"bob","password":"<masked>""#
        );
        // Escaped quotes inside the value, unicode escapes in the key.
        assert_eq!(
            mask_json(r#"{"pass\u0077ord":"a\"b","k":1}"#),
            r#"{"pass\u0077ord":"<masked>","k":1}"#
        );
        // Unquoted junk after a sensitive key.
        assert_eq!(
            mask_json(r#"{"secret": abc def, "x": 1"#),
            r#"{"secret": "<masked>" "<masked>", "x": 1"#
        );
        // Stray closing brackets and a lone scalar.
        assert!(matches!(mask_json("]]}} 12 \"x\""), Cow::Borrowed(_)));
    }

    #[test]
    fn deep_nesting_is_bounded() {
        let mut text = "[".repeat(10_000);
        text.push_str(r#"{"password":"deep"}"#);
        text.push_str(&"]".repeat(10_000));
        // Hidden levels are not tracked: everything in them is masked, memory stays bounded.
        let masked = mask_json(&text);
        assert!(
            !masked.contains("deep"),
            "{}",
            masked.get(9_990..10_040).unwrap_or_default()
        );
        let mut text = "[".repeat(MAX_DEPTH);
        text.push_str(r#"{"password":"x1"}"#);
        assert!(!mask_json(&text).contains("x1"));
        // At the deepest kept level, a harmless value stays visible.
        let mut text = "[".repeat(MAX_DEPTH - 1);
        text.push_str(r#"{"name":"visible"}"#);
        assert!(mask_json(&text).contains("visible"));
        let mut text = r#"{"token":"#.to_owned();
        text.push_str(&"[".repeat(1000));
        text.push_str(r#""t""#);
        assert_eq!(mask_json(&text).matches(MASK).count(), 1);
    }

    #[test]
    fn long_keys_are_compared_by_their_start_and_their_end() {
        let key = format!("{}_password", "x".repeat(1000));
        let text = format!(r#"{{"{key}":"s1","{}":"s2"}}"#, "y".repeat(1000));
        let masked = mask_json(&text);
        assert!(!masked.contains("s1"));
        assert!(masked.contains("s2"));
        let key = format!("password_{}", "é".repeat(500));
        assert!(!mask_json(&format!(r#"{{"{key}":"s3"}}"#)).contains("s3"));
    }

    #[test]
    fn hostile_texts_never_panic() {
        for text in [
            "\"",
            "{\"",
            "{\"a",
            "{\"a\":",
            "{\"a\":\"\\",
            "{\"a\":\"\\u12",
            "\\u{d800}",
            "{\"\\ud800\\u0041\":1}",
            "{é:é}",
            "{\"a\":é,",
            "[[[[",
            "}}}}",
        ] {
            let _ = mask_json(text);
            let _ = fields(text, 10);
        }
        let noise: String = (0..4096u32)
            .map(|i| char::from_u32(i * 7919 % 0x250).unwrap_or('x'))
            .collect();
        let _ = mask_json(&noise);
    }

    #[test]
    fn fields_are_read_with_their_keys() {
        let text = r#"{"login":{"username":"carol","password":"p\"w"},"tags":["a"],"n":3}"#;
        let got: Vec<(String, String, usize)> = fields(text, 10)
            .into_iter()
            .map(|f| (f.key, f.value, f.depth))
            .collect();
        assert_eq!(
            got,
            [
                ("username".to_owned(), "carol".to_owned(), 2),
                ("password".to_owned(), "p\"w".to_owned(), 2),
                ("tags".to_owned(), "a".to_owned(), 2),
                ("n".to_owned(), "3".to_owned(), 1),
            ]
        );
        assert_eq!(fields(text, 1).len(), 1);
        assert!(looks_like_json("  \n{\"a\":1}"));
        assert!(!looks_like_json("a=1"));
    }
}
