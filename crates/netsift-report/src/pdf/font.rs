//! Fonts embedded in the binary and their metrics: IBM Plex Sans (regular and semibold) for the
//! text, IBM Plex Mono for addresses, hashes and identifiers (SIL Open Font License 1.1,
//! `fonts/OFL.txt`, ADR-046). krilla embeds only the glyphs used, as a subset, with a `ToUnicode`
//! map so that the text can be selected and copied.
//!
//! Text is laid out here, glyph by glyph (no shaping: no ligature nor kerning, so that a hash or an
//! address reads and copies exactly as written). A character the font does not have is written
//! `[U+XXXX]` (like the invisible characters, [`crate::text::visible`]); a missing space character
//! (no-break, narrow no-break...) is drawn with the plain space.

use std::borrow::Cow;
use std::fmt::Write as _;

use krilla::text::{Font, GlyphId, KrillaGlyph};
use skrifa::instance::{LocationRef, Size};
use skrifa::metrics::GlyphMetrics;
use skrifa::{FontRef, MetadataProvider};

static SANS: &[u8] = include_bytes!("../../fonts/IBMPlexSans-Regular.ttf");
static SANS_BOLD: &[u8] = include_bytes!("../../fonts/IBMPlexSans-SemiBold.ttf");
static MONO: &[u8] = include_bytes!("../../fonts/IBMPlexMono-Regular.ttf");

/// Which font draws a run of text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum FontId {
    Sans,
    Bold,
    Mono,
}

/// One embedded font: the krilla font that writes it, and the tables that measure it.
pub(crate) struct Face {
    pub(crate) font: Font,
    charmap: skrifa::charmap::Charmap<'static>,
    metrics: GlyphMetrics<'static>,
    upem: f32,
    /// Glyph and advance (in em) of the space, drawn for the space characters the font lacks.
    space: (u32, f32),
}

impl Face {
    fn new(data: &'static [u8]) -> Option<Self> {
        let font_ref = FontRef::new(data).ok()?;
        let upem = f32::from(
            font_ref
                .metrics(Size::unscaled(), LocationRef::default())
                .units_per_em,
        );
        if upem <= 0.0 {
            return None;
        }
        let charmap = font_ref.charmap();
        let metrics = font_ref.glyph_metrics(Size::unscaled(), LocationRef::default());
        let space_gid = charmap.map(' ')?;
        let space = (space_gid.to_u32(), metrics.advance_width(space_gid)? / upem);
        let font = Font::new(data.into(), 0)?;
        Some(Self {
            font,
            charmap,
            metrics,
            upem,
            space,
        })
    }

    /// Glyph of a character and its advance in em, if the font has it.
    fn glyph(&self, c: char) -> Option<(u32, f32)> {
        let gid = self.charmap.map(c)?;
        if gid.to_u32() == 0 {
            return None;
        }
        let advance = self.metrics.advance_width(gid).unwrap_or(0.0) / self.upem;
        Some((gid.to_u32(), advance))
    }

    /// True when the character can be drawn (by its glyph, or by the space for a space).
    pub(crate) fn has(&self, c: char) -> bool {
        is_space(c) || self.glyph(c).is_some()
    }

    /// Glyph and advance drawn for a character of a covered text.
    fn draw_glyph(&self, c: char) -> (u32, f32) {
        match self.glyph(c) {
            Some(g) => g,
            None if is_space(c) => self.space,
            // Not reached for a covered text; the `.notdef` box otherwise.
            None => (0, self.space.1),
        }
    }

    /// The text with every character the font cannot draw written `[U+XXXX]`.
    pub(crate) fn cover<'a>(&self, s: &'a str) -> Cow<'a, str> {
        if s.chars().all(|c| self.has(c)) {
            return Cow::Borrowed(s);
        }
        let mut out = String::with_capacity(s.len() + 16);
        for c in s.chars() {
            if self.has(c) {
                out.push(c);
            } else {
                let _ = write!(out, "[U+{:04X}]", u32::from(c));
            }
        }
        Cow::Owned(out)
    }

    /// Width of a covered text at `size` points.
    pub(crate) fn width(&self, s: &str, size: f32) -> f32 {
        s.chars().map(|c| self.draw_glyph(c).1).sum::<f32>() * size
    }

    /// Width of one character at `size` points.
    pub(crate) fn char_width(&self, c: char, size: f32) -> f32 {
        self.draw_glyph(c).1 * size
    }

    /// Glyphs of a covered text, each tied to its characters (`ToUnicode`, copy and paste).
    pub(crate) fn glyphs(&self, s: &str) -> Vec<KrillaGlyph> {
        s.char_indices()
            .map(|(i, c)| {
                let (gid, advance) = self.draw_glyph(c);
                KrillaGlyph::new(
                    GlyphId::new(gid),
                    advance,
                    0.0,
                    0.0,
                    0.0,
                    i..i + c.len_utf8(),
                    None,
                )
            })
            .collect()
    }
}

/// Space characters drawn with the plain space when the font lacks them.
fn is_space(c: char) -> bool {
    c == '\t' || (c.is_whitespace() && !c.is_control())
}

/// The three faces of a report.
pub(crate) struct Fonts {
    sans: Face,
    bold: Face,
    mono: Face,
}

impl Fonts {
    /// Loads the embedded fonts; `None` only if a font file is broken (a build error, tested).
    pub(crate) fn load() -> Option<Self> {
        Some(Self {
            sans: Face::new(SANS)?,
            bold: Face::new(SANS_BOLD)?,
            mono: Face::new(MONO)?,
        })
    }

    pub(crate) fn get(&self, id: FontId) -> &Face {
        match id {
            FontId::Sans => &self.sans,
            FontId::Bold => &self.bold,
            FontId::Mono => &self.mono,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fonts_load_and_cover_the_texts_of_the_reports() {
        let fonts = Fonts::load().unwrap();
        // French, typography of the figures, and the characters the renderer draws.
        let needed = "àâäçéèêëîïôöùûüÿœæÀÂÇÉÈÊËÎÏÔÖÙÛÜŸŒÆ«»’–—…•\u{a0}\u{202f}·×";
        for id in [FontId::Sans, FontId::Bold, FontId::Mono] {
            let face = fonts.get(id);
            for c in needed.chars().chain(' '..='~') {
                assert!(face.has(c), "{id:?} lacks U+{:04X}", u32::from(c));
            }
            assert_eq!(
                face.cover("2001:db8::1 [fe80::1]:443"),
                "2001:db8::1 [fe80::1]:443"
            );
        }
        // Greek and Cyrillic are in Plex Sans; CJK is not.
        let sans = fonts.get(FontId::Sans);
        assert_eq!(sans.cover("Ωπ ЖЯ"), "Ωπ ЖЯ");
        assert_eq!(sans.cover("a\u{4e2d}b"), "a[U+4E2D]b");
        assert_eq!(sans.cover("\u{1f600}"), "[U+1F600]");
    }

    #[test]
    fn widths_are_proportional_and_mono_is_fixed() {
        let fonts = Fonts::load().unwrap();
        let mono = fonts.get(FontId::Mono);
        let w = mono.width("0123456789", 10.0);
        assert!((mono.width("iiiiiiiiii", 10.0) - w).abs() < 0.01);
        assert!((w - 60.0).abs() < 0.5, "{w}");
        let sans = fonts.get(FontId::Sans);
        assert!(sans.width("iiii", 10.0) < sans.width("WWWW", 10.0));
        assert!((sans.width("ab", 10.0) - 2.0 * sans.width("ab", 5.0)).abs() < 0.001);
        // A narrow no-break space is drawn (its glyph or the space).
        assert!(sans.width("\u{202f}", 10.0) > 0.0);
        let glyphs = sans.glyphs("é1");
        assert_eq!(glyphs.len(), 2);
        assert_eq!(glyphs[0].text_range, 0..2);
        assert_eq!(glyphs[1].text_range, 2..3);
    }
}
