//! Formatting of figures, sizes, times and durations in the language of the report (same rules as
//! the interface, `docs/UI_GUIDELINES.md`: IEC units, ISO timestamps, French narrow no-break space
//! as a thousands separator), and the neutralization of invisible characters.

use std::fmt::Write as _;

use crate::options::Lang;

/// Narrow no-break space (French thousands separator and space before `%`).
const NNBSP: char = '\u{202f}';
/// No-break space (between a number and its unit).
const NBSP: char = '\u{a0}';

/// Integer with thousands separators: `12,345` / `12 345`.
pub fn count(lang: Lang, n: u64) -> String {
    let digits = n.to_string();
    let sep = match lang {
        Lang::En => ',',
        Lang::Fr => NNBSP,
    };
    let mut out = String::with_capacity(digits.len() + digits.len() / 3 * 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(sep);
        }
        out.push(c);
    }
    out
}

/// One decimal, in the language: `1.5` / `1,5`.
fn decimal(lang: Lang, v: f64) -> String {
    let s = format!("{v:.1}");
    match lang {
        Lang::En => s,
        Lang::Fr => s.replace('.', ","),
    }
}

/// Size in IEC units: `512 B`, `1.5 KiB` / `512 o`, `1,5 Kio`.
pub fn bytes(lang: Lang, n: u64) -> String {
    let units: [&str; 6] = match lang {
        Lang::En => ["B", "KiB", "MiB", "GiB", "TiB", "PiB"],
        Lang::Fr => ["o", "Kio", "Mio", "Gio", "Tio", "Pio"],
    };
    if n < 1024 {
        return format!("{n}{NBSP}{}", units[0]);
    }
    #[expect(clippy::cast_precision_loss, reason = "display only")]
    let mut v = n as f64;
    let mut unit = 0;
    while v >= 1024.0 && unit < units.len() - 1 {
        v /= 1024.0;
        unit += 1;
    }
    format!(
        "{}{NBSP}{}",
        decimal(lang, v),
        units.get(unit).copied().unwrap_or("B")
    )
}

/// Share of a total: `12.5%` / `12,5 %`.
pub fn percent(lang: Lang, part: u64, total: u64) -> String {
    #[expect(clippy::cast_precision_loss, reason = "display only")]
    let v = if total == 0 {
        0.0
    } else {
        part as f64 * 100.0 / total as f64
    };
    match lang {
        Lang::En => format!("{}%", decimal(lang, v)),
        Lang::Fr => format!("{}{NNBSP}%", decimal(lang, v)),
    }
}

/// Civil date of a day count since 1970-01-01 (proleptic Gregorian calendar).
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (
        y,
        u32::try_from(m).unwrap_or(1),
        u32::try_from(d).unwrap_or(1),
    )
}

/// `2026-11-08 14:03:12` (UTC), the same in both languages.
pub fn timestamp(ns: i64) -> String {
    let secs = ns.div_euclid(1_000_000_000);
    let (y, m, d) = civil(secs.div_euclid(86_400));
    let s = secs.rem_euclid(86_400);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}",
        s / 3600,
        s % 3600 / 60,
        s % 60
    )
}

/// `2026-11-08 14:03:12.123456` (UTC, microseconds): times of evidence.
pub fn timestamp_us(ns: i64) -> String {
    let us = ns.rem_euclid(1_000_000_000) / 1000;
    format!("{}.{us:06}", timestamp(ns))
}

/// `2026-11-08` (UTC).
pub fn date(ns: i64) -> String {
    timestamp(ns).chars().take(10).collect()
}

/// Duration: `2 d 03 h`, `1 h 05 min`, `12 min 05 s`, `4.2 s` / `2 j 03 h`...
pub fn duration(lang: Lang, ns: i64) -> String {
    let ns = ns.max(0);
    let secs = ns / 1_000_000_000;
    let day = match lang {
        Lang::En => "d",
        Lang::Fr => "j",
    };
    if secs >= 86_400 {
        format!(
            "{}{NBSP}{day} {:02}{NBSP}h",
            secs / 86_400,
            secs % 86_400 / 3600
        )
    } else if secs >= 3600 {
        format!("{}{NBSP}h {:02}{NBSP}min", secs / 3600, secs % 3600 / 60)
    } else if secs >= 60 {
        format!("{}{NBSP}min {:02}{NBSP}s", secs / 60, secs % 60)
    } else {
        #[expect(clippy::cast_precision_loss, reason = "display only")]
        let s = ns as f64 / 1e9;
        format!("{}{NBSP}s", decimal(lang, s))
    }
}

/// An address `ip:port` split just before its port (`10.0.0.1`, `:443`; `[2001:db8::1]`, `:443`),
/// the only place where a renderer may break it; `None` for an address without a port (a bare IPv6
/// address stays in one piece).
pub fn address_port(s: &str) -> Option<(&str, &str)> {
    let i = s.rfind(':')?;
    let (host, port) = (s.get(..i)?, s.get(i..)?);
    let digits = port.get(1..)?;
    (!digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && (!host.contains(':') || host.ends_with(']')))
    .then_some((host, port))
}

/// True for characters that change how text displays without being visible: C0 and C1 controls
/// (tab excepted), bidirectional overrides and isolates, zero-width characters, the BOM.
fn invisible(c: char) -> bool {
    (c.is_control() && c != '\t')
        || matches!(
            c,
            '\u{00ad}' // soft hyphen
            | '\u{034f}' // combining grapheme joiner
            | '\u{061c}' // Arabic letter mark
            | '\u{115f}' | '\u{1160}' | '\u{3164}' | '\u{ffa0}' // Hangul fillers
            | '\u{180e}' // Mongolian vowel separator
            | '\u{200b}'..='\u{200f}' // zero width characters, LRM, RLM
            | '\u{202a}'..='\u{202e}' // bidirectional embeddings and overrides
            | '\u{2060}'..='\u{2069}' // word joiner, invisible operators, isolates
            | '\u{fe00}'..='\u{fe0f}' // variation selectors
            | '\u{feff}' // byte order mark
            | '\u{e0000}'..='\u{e007f}' // tag characters
            | '\u{e0100}'..='\u{e01ef}' // variation selectors supplement
        )
}

/// Text of the capture made visible: every invisible character becomes `[U+XXXX]`, so that a name
/// cannot hide part of itself or reverse its display (a right-to-left override turning `exe.pdf`
/// into `fdp.exe`). Escaping for the output format is the renderer's job.
pub fn visible(s: &str) -> String {
    if !s.chars().any(invisible) {
        return s.to_owned();
    }
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        if invisible(c) {
            let _ = write!(out, "[U+{:04X}]", u32::from(c));
        } else {
            out.push(c);
        }
    }
    out
}

/// [`visible`], bounded: the result has at most `max` characters, an ellipsis marking a cut, and a
/// `[U+XXXX]` is never cut. Text of the capture is bounded before the expansion (by the model), and
/// again after it: a name or a secret made of invisible characters (eight characters each once
/// shown) cannot grow a report by eight.
pub fn visible_within(s: &str, max: usize) -> String {
    let shown = visible(s);
    if shown.chars().count() <= max {
        return shown;
    }
    let mut out = String::with_capacity(max.saturating_mul(4).min(shown.len()));
    let mut count = 0usize;
    for c in s.chars() {
        let piece = if invisible(c) {
            format!("[U+{:04X}]", u32::from(c))
        } else {
            c.to_string()
        };
        let n = piece.chars().count();
        // Room left for the piece and the ellipsis.
        if count + n + 1 > max {
            break;
        }
        out.push_str(&piece);
        count += n;
    }
    out.push('\u{2026}');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_and_sizes() {
        assert_eq!(count(Lang::En, 0), "0");
        assert_eq!(count(Lang::En, 1_234_567), "1,234,567");
        assert_eq!(count(Lang::Fr, 12_345), "12\u{202f}345");
        assert_eq!(count(Lang::En, 999), "999");
        assert_eq!(bytes(Lang::En, 512), "512\u{a0}B");
        assert_eq!(bytes(Lang::En, 1536), "1.5\u{a0}KiB");
        assert_eq!(bytes(Lang::Fr, 1536), "1,5\u{a0}Kio");
        assert_eq!(bytes(Lang::En, 5 * 1024 * 1024 * 1024), "5.0\u{a0}GiB");
        assert_eq!(percent(Lang::En, 1, 8), "12.5%");
        assert_eq!(percent(Lang::Fr, 1, 8), "12,5\u{202f}%");
        assert_eq!(percent(Lang::Fr, 1, 0), "0,0\u{202f}%");
    }

    #[test]
    fn times() {
        assert_eq!(timestamp(0), "1970-01-01 00:00:00");
        // 2026-11-08 14:03:12 UTC.
        let ns = 1_794_146_592_000_000_000;
        assert_eq!(timestamp(ns), "2026-11-08 14:03:12");
        assert_eq!(timestamp_us(ns + 123_456_789), "2026-11-08 14:03:12.123456");
        assert_eq!(date(ns), "2026-11-08");
        assert_eq!(timestamp(-1), "1969-12-31 23:59:59");
        assert_eq!(
            timestamp(951_782_400 * 1_000_000_000),
            "2000-02-29 00:00:00"
        );
    }

    #[test]
    fn durations() {
        let s = 1_000_000_000;
        assert_eq!(duration(Lang::En, 4_200_000_000), "4.2\u{a0}s");
        assert_eq!(duration(Lang::En, 725 * s), "12\u{a0}min 05\u{a0}s");
        assert_eq!(duration(Lang::Fr, 3900 * s), "1\u{a0}h 05\u{a0}min");
        assert_eq!(
            duration(Lang::Fr, (2 * 86_400 + 3 * 3600) * s),
            "2\u{a0}j 03\u{a0}h"
        );
        assert_eq!(duration(Lang::En, -5), "0.0\u{a0}s");
    }

    #[test]
    fn addresses_split_before_their_port() {
        assert_eq!(address_port("10.0.0.1:443"), Some(("10.0.0.1", ":443")));
        assert_eq!(
            address_port("[2001:db8::1]:443"),
            Some(("[2001:db8::1]", ":443"))
        );
        assert_eq!(address_port("2001:db8::1"), None);
        assert_eq!(address_port("10.0.0.1"), None);
        assert_eq!(address_port("10.0.0.1:"), None);
        assert_eq!(address_port("host:http"), None);
    }

    #[test]
    fn expansion_is_bounded() {
        assert_eq!(visible_within("plain", 5), "plain");
        assert_eq!(visible_within("a\u{200b}b", 20), "a[U+200B]b");
        // Never cut inside a code point notation.
        assert_eq!(visible_within("ab\u{200b}cd", 8), "ab\u{2026}");
        let hostile = "\u{200b}".repeat(4096);
        let shown = visible_within(&hostile, 4096);
        assert!(shown.chars().count() <= 4096);
        assert!(shown.ends_with("[U+200B]\u{2026}"));
    }

    #[test]
    fn invisible_characters_are_shown() {
        assert_eq!(visible("plain"), "plain");
        assert_eq!(visible("invoice\u{202e}fdp.exe"), "invoice[U+202E]fdp.exe");
        assert_eq!(visible("a\u{0}b\nc"), "a[U+0000]b[U+000A]c");
        assert_eq!(visible("tab\tok"), "tab\tok");
        assert_eq!(visible("zero\u{200b}width"), "zero[U+200B]width");
        for c in [
            '\u{061c}',
            '\u{180e}',
            '\u{00ad}',
            '\u{034f}',
            '\u{e0041}',
            '\u{fe0f}',
            '\u{e0100}',
        ] {
            assert_eq!(
                visible(&format!("a{c}b")),
                format!("a[U+{:04X}]b", u32::from(c))
            );
        }
    }
}
