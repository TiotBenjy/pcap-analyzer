//! Line breaking. Text breaks between words (at plain spaces and tabs only: a no-break space
//! keeps a figure with its unit); a word wider than the line breaks anywhere, so that nothing ever
//! overflows its box (CSS `overflow-wrap: anywhere`, as in the HTML report). Cells that must stay
//! on one line (identifiers, figures, addresses, times) are kept whole when they fit and broken at
//! their natural point otherwise ([`cell`]).

use super::font::{FontId, Fonts};
use crate::doc::CellKind;

/// A piece of a line drawn with one font.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Span {
    pub(crate) font: FontId,
    pub(crate) text: String,
}

/// A line made of spans (one span unless the text mixes fonts).
pub(crate) type Line = Vec<Span>;

/// Width of a line at `size`.
pub(crate) fn line_width(fonts: &Fonts, line: &Line, size: f32) -> f32 {
    line.iter()
        .map(|s| fonts.get(s.font).width(&s.text, size))
        .sum()
}

enum Token<'a> {
    Word(FontId, &'a str),
    Space(FontId),
    Break,
}

fn tokens(runs: &[(FontId, String)]) -> Vec<Token<'_>> {
    let mut out = Vec::new();
    for (font, text) in runs {
        let mut start = None;
        for (i, c) in text.char_indices() {
            let separator = matches!(c, ' ' | '\t' | '\n');
            match (separator, start) {
                (false, None) => start = Some(i),
                (true, Some(s)) => {
                    out.push(Token::Word(*font, text.get(s..i).unwrap_or_default()));
                    start = None;
                }
                _ => {}
            }
            if separator {
                out.push(if c == '\n' {
                    Token::Break
                } else {
                    Token::Space(*font)
                });
            }
        }
        if let Some(s) = start {
            out.push(Token::Word(*font, text.get(s..).unwrap_or_default()));
        }
    }
    out
}

/// Appends text to a line, merged into its last span when the font is the same.
fn push(line: &mut Line, font: FontId, text: &str) {
    match line.last_mut() {
        Some(last) if last.font == font => last.text.push_str(text),
        _ => line.push(Span {
            font,
            text: text.to_owned(),
        }),
    }
}

/// Breaks runs of covered text (see [`super::font::Face::cover`]) into lines at most `width` wide.
/// Always at least one line (empty for an empty text).
pub(crate) fn runs(fonts: &Fonts, runs: &[(FontId, String)], size: f32, width: f32) -> Vec<Line> {
    let width = width.max(1.0);
    let mut lines = Vec::new();
    let mut line: Line = Vec::new();
    let mut line_w = 0.0f32;
    let mut space: Option<FontId> = None;
    for token in tokens(runs) {
        match token {
            Token::Break => {
                lines.push(std::mem::take(&mut line));
                line_w = 0.0;
                space = None;
            }
            Token::Space(font) => {
                if !line.is_empty() {
                    space = Some(font);
                }
            }
            Token::Word(font, word) => {
                let face = fonts.get(font);
                let word_w = face.width(word, size);
                let space_w = space.map_or(0.0, |f| fonts.get(f).width(" ", size));
                if line_w + space_w + word_w <= width + 0.01 {
                    if let Some(f) = space.take() {
                        push(&mut line, f, " ");
                    }
                    push(&mut line, font, word);
                    line_w += space_w + word_w;
                    continue;
                }
                space = None;
                if !line.is_empty() {
                    lines.push(std::mem::take(&mut line));
                }
                if word_w <= width + 0.01 {
                    push(&mut line, font, word);
                    line_w = word_w;
                    continue;
                }
                // A word wider than the line: broken anywhere.
                let mut chunk = String::new();
                let mut chunk_w = 0.0f32;
                for c in word.chars() {
                    let w = face.char_width(c, size);
                    if chunk_w + w > width && !chunk.is_empty() {
                        lines.push(vec![Span {
                            font,
                            text: std::mem::take(&mut chunk),
                        }]);
                        chunk_w = 0.0;
                    }
                    chunk.push(c);
                    chunk_w += w;
                }
                push(&mut line, font, &chunk);
                line_w = chunk_w;
            }
        }
    }
    lines.push(line);
    lines
}

/// Lines of a text drawn with one font, as strings.
pub(crate) fn text(fonts: &Fonts, font: FontId, s: &str, size: f32, width: f32) -> Vec<String> {
    runs(fonts, &[(font, s.to_owned())], size, width)
        .into_iter()
        .map(|l| l.into_iter().map(|s| s.text).collect())
        .collect()
}

/// Lines of a table cell, by the kind of its column. Identifiers and figures stay on one line,
/// addresses break only before `:port`, times between the date and the time; any of them still
/// wider than the column breaks anywhere rather than overflow it.
pub(crate) fn cell(
    fonts: &Fonts,
    font: FontId,
    kind: CellKind,
    s: &str,
    size: f32,
    width: f32,
) -> Vec<String> {
    let face = fonts.get(font);
    let fits = |t: &str| face.width(t, size) <= width + 0.01;
    let pieces: Vec<&str> = match kind {
        CellKind::Text | CellKind::Mono => return text(fonts, font, s, size, width),
        _ if fits(s) => return vec![s.to_owned()],
        CellKind::Id | CellKind::Number => vec![s],
        CellKind::Address => match crate::text::address_port(s) {
            Some((host, port)) => vec![host, port],
            None => vec![s],
        },
        CellKind::Time => match s.split_once(' ') {
            Some((date, time)) => vec![date, time],
            None => vec![s],
        },
    };
    pieces
        .into_iter()
        .flat_map(|p| {
            if fits(p) {
                vec![p.to_owned()]
            } else {
                // No break point that fits: anywhere (`text` breaks a long word by characters).
                text(fonts, font, p, size, width)
            }
        })
        .collect()
}

/// Widest piece of a cell that never breaks in a column wide enough (its minimum width).
pub(crate) fn unbreakable_width(
    fonts: &Fonts,
    font: FontId,
    kind: CellKind,
    s: &str,
    size: f32,
) -> f32 {
    let face = fonts.get(font);
    match kind {
        CellKind::Text | CellKind::Mono => 0.0,
        CellKind::Id | CellKind::Number => face.width(s, size),
        CellKind::Address => match crate::text::address_port(s) {
            Some((host, port)) => face.width(host, size).max(face.width(port, size)),
            None => face.width(s, size),
        },
        CellKind::Time => s
            .split(' ')
            .map(|p| face.width(p, size))
            .fold(0.0, f32::max),
    }
}

/// At most `max` lines (`max` >= 1): the last one kept ends with an ellipsis when lines are dropped.
pub(crate) fn cap(
    fonts: &Fonts,
    font: FontId,
    mut lines: Vec<String>,
    max: usize,
    size: f32,
    width: f32,
) -> Vec<String> {
    let max = max.max(1);
    if lines.len() <= max {
        return lines;
    }
    lines.truncate(max);
    if let Some(last) = lines.last_mut() {
        let face = fonts.get(font);
        let ellipsis = "\u{2026}";
        while !last.is_empty() && face.width(last, size) + face.width(ellipsis, size) > width {
            last.pop();
        }
        last.push_str(ellipsis);
    }
    lines
}

/// The text cut to `width` with an ellipsis (page headers, chart labels).
pub(crate) fn truncate(fonts: &Fonts, font: FontId, s: &str, size: f32, width: f32) -> String {
    let face = fonts.get(font);
    if face.width(s, size) <= width {
        return s.to_owned();
    }
    let ellipsis = "\u{2026}";
    let room = width - face.width(ellipsis, size);
    if room < 0.0 {
        // Not even the ellipsis fits: nothing.
        return String::new();
    }
    let mut out = String::new();
    let mut w = 0.0f32;
    for c in s.chars() {
        let cw = face.char_width(c, size);
        if w + cw > room {
            break;
        }
        out.push(c);
        w += cw;
    }
    out.push_str(ellipsis);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fonts() -> Fonts {
        Fonts::load().unwrap()
    }

    fn widths_ok(fonts: &Fonts, font: FontId, lines: &[String], size: f32, width: f32) {
        for l in lines {
            let w = fonts.get(font).width(l, size);
            assert!(w <= width + 0.01, "{l:?} is {w} wide, more than {width}");
        }
    }

    #[test]
    fn words_wrap_and_long_words_break_anywhere() {
        let f = fonts();
        let lines = text(&f, FontId::Sans, "the quick brown fox jumps", 10.0, 60.0);
        assert!(lines.len() > 1, "{lines:?}");
        assert_eq!(lines.join(" "), "the quick brown fox jumps");
        widths_ok(&f, FontId::Sans, &lines, 10.0, 60.0);

        let ua = format!("Mozilla/5.0 {}", "A".repeat(300));
        let lines = text(&f, FontId::Sans, &ua, 8.0, 100.0);
        assert!(lines.len() > 5);
        widths_ok(&f, FontId::Sans, &lines, 8.0, 100.0);
        assert_eq!(lines.concat().replace(' ', ""), ua.replace(' ', ""));
        assert_eq!(text(&f, FontId::Sans, "", 8.0, 100.0), [""]);
    }

    #[test]
    fn no_break_spaces_keep_figures_with_their_units() {
        let f = fonts();
        let s = "12\u{202f}345\u{a0}Kio";
        let w = f.get(FontId::Sans).width(s, 10.0);
        let lines = text(&f, FontId::Sans, &format!("a {s}"), 10.0, w + 1.0);
        assert_eq!(lines, ["a", s]);
    }

    #[test]
    fn mixed_runs_keep_their_fonts() {
        let f = fonts();
        let lines = runs(
            &f,
            &[
                (FontId::Bold, "Recommendation:".to_owned()),
                (FontId::Sans, " use TLS".to_owned()),
            ],
            9.0,
            400.0,
        );
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0][0].font, FontId::Bold);
        assert_eq!(lines[0][1].text, " use TLS");
    }

    #[test]
    fn cells_break_at_their_natural_point() {
        let f = fonts();
        let m = FontId::Mono;
        let addr = "[2001:db8::1234:5678]:443";
        let full = f.get(m).width(addr, 8.0);
        assert_eq!(cell(&f, m, CellKind::Address, addr, 8.0, full), [addr]);
        assert_eq!(
            cell(&f, m, CellKind::Address, addr, 8.0, full - 1.0),
            ["[2001:db8::1234:5678]", ":443"]
        );
        // A bare IPv6 address has no port to break before: kept whole while it fits.
        let v6 = "2001:db8::1234:5678";
        let w6 = f.get(m).width(v6, 8.0);
        assert_eq!(cell(&f, m, CellKind::Address, v6, 8.0, w6), [v6]);
        let time = "2026-11-08 14:03:12.123456";
        assert_eq!(
            cell(&f, m, CellKind::Time, time, 8.0, 80.0),
            ["2026-11-08", "14:03:12.123456"]
        );
        assert_eq!(cell(&f, m, CellKind::Id, "123456", 8.0, 100.0), ["123456"]);
        // Too narrow even for a piece: broken anywhere, never wider than the column.
        let lines = cell(&f, m, CellKind::Id, &"9".repeat(40), 8.0, 50.0);
        widths_ok(&f, m, &lines, 8.0, 50.0);
        assert!(unbreakable_width(&f, m, CellKind::Address, addr, 8.0) < f.get(m).width(addr, 8.0));
        assert!(unbreakable_width(&f, m, CellKind::Text, addr, 8.0) < 0.1);
    }

    #[test]
    fn lines_are_capped_with_an_ellipsis() {
        let f = fonts();
        let lines = text(&f, FontId::Mono, &"x".repeat(1000), 8.0, 40.0);
        assert!(lines.len() > 10);
        let capped = cap(&f, FontId::Mono, lines.clone(), 3, 8.0, 40.0);
        assert_eq!(capped.len(), 3);
        assert!(capped[2].ends_with('\u{2026}'));
        widths_ok(&f, FontId::Mono, &capped, 8.0, 40.0);
        assert_eq!(cap(&f, FontId::Mono, lines.clone(), 1000, 8.0, 40.0), lines);
    }

    #[test]
    fn truncation_adds_an_ellipsis() {
        let f = fonts();
        let t = truncate(&f, FontId::Sans, &"x".repeat(200), 8.0, 50.0);
        assert!(t.ends_with('\u{2026}'));
        assert!(f.get(FontId::Sans).width(&t, 8.0) <= 50.0);
        assert_eq!(truncate(&f, FontId::Sans, "short", 8.0, 50.0), "short");
        assert_eq!(truncate(&f, FontId::Sans, "long text", 8.0, 1.0), "");
        assert_eq!(truncate(&f, FontId::Sans, "long text", 8.0, -5.0), "");
    }
}
