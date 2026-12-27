//! Page flow: the blocks are laid out top to bottom into A4 pages as a list of drawing operations
//! per page, written to the PDF once every page is known (page numbers in the footer and in the
//! table of contents, link targets).

use std::collections::HashMap;

use super::font::{FontId, Fonts};
use super::wrap::{self, Line};

/// A4, in points.
pub(crate) const PAGE_W: f32 = 595.28;
pub(crate) const PAGE_H: f32 = 841.89;
/// Text box of a page: 15 mm side margins, room for the running header and footer.
pub(crate) const LEFT: f32 = 42.5;
pub(crate) const RIGHT: f32 = PAGE_W - 42.5;
pub(crate) const TOP: f32 = 56.0;
pub(crate) const BOTTOM: f32 = PAGE_H - 52.0;
pub(crate) const WIDTH: f32 = RIGHT - LEFT;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Rgb(pub(crate) u8, pub(crate) u8, pub(crate) u8);

/// Palette of the HTML report.
pub(crate) mod color {
    use super::Rgb;

    pub(crate) const FG: Rgb = Rgb(0x18, 0x18, 0x1b);
    pub(crate) const MUTED: Rgb = Rgb(0x52, 0x52, 0x5b);
    pub(crate) const FAINT: Rgb = Rgb(0x71, 0x71, 0x7a);
    pub(crate) const LINE: Rgb = Rgb(0xe4, 0xe4, 0xe7);
    pub(crate) const SUBTLE: Rgb = Rgb(0xf4, 0xf4, 0xf5);
    pub(crate) const ACCENT: Rgb = Rgb(0x25, 0x63, 0xeb);
    pub(crate) const HIGH: Rgb = Rgb(0xdc, 0x26, 0x26);
    pub(crate) const MEDIUM: Rgb = Rgb(0xd9, 0x77, 0x06);
    pub(crate) const LOW: Rgb = Rgb(0x52, 0x52, 0x5b);
}

/// One drawing operation; `y` grows downwards from the top of the page.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Op {
    /// Covered text on its baseline.
    Text {
        x: f32,
        y: f32,
        font: FontId,
        size: f32,
        color: Rgb,
        text: String,
    },
    /// Filled rectangle, corners rounded by `radius`.
    Fill {
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        radius: f32,
        color: Rgb,
    },
    /// Outlined rectangle.
    Frame {
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        radius: f32,
        color: Rgb,
        width: f32,
    },
    Line {
        x1: f32,
        y1: f32,
        x2: f32,
        y2: f32,
        color: Rgb,
        width: f32,
    },
    /// Filled circle (marks of the charts).
    Circle {
        cx: f32,
        cy: f32,
        r: f32,
        color: Rgb,
    },
    /// Filled polygon (marks of the charts).
    Polygon { points: Vec<(f32, f32)>, color: Rgb },
    /// Internal link over a rectangle to an anchor of the document.
    Link {
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        anchor: String,
    },
    /// Number of the page of an anchor, right-aligned on `right` (table of contents).
    PageRef {
        right: f32,
        y: f32,
        size: f32,
        color: Rgb,
        anchor: String,
    },
}

/// A vertical bar beside a block that may run over several pages (severity of a finding,
/// warning): drawn as one segment per page.
struct Bar {
    x: f32,
    width: f32,
    color: Rgb,
    start: f32,
}

/// Where the blocks are laid out.
pub(crate) struct Flow<'f> {
    pub(crate) fonts: &'f Fonts,
    pub(crate) pages: Vec<Vec<Op>>,
    /// Top of the free space on the current page.
    pub(crate) y: f32,
    /// Anchor -> page index and top of its heading.
    pub(crate) anchors: HashMap<String, (usize, f32)>,
    /// Level-1 headings with an anchor: label, anchor (bookmarks of the PDF).
    pub(crate) outline: Vec<(String, String)>,
    /// Words of table cells cut across lines, at most [`MAX_CUT`] (checked by the tests: a word
    /// is cut only when it cannot fit whole).
    pub(crate) cut: Vec<String>,
    bars: Vec<Bar>,
}

/// Cut words kept by [`Flow::cut`].
pub(crate) const MAX_CUT: usize = 64;

impl<'f> Flow<'f> {
    pub(crate) fn new(fonts: &'f Fonts) -> Self {
        Self {
            fonts,
            pages: vec![Vec::new()],
            y: TOP,
            anchors: HashMap::new(),
            outline: Vec::new(),
            cut: Vec::new(),
            bars: Vec::new(),
        }
    }

    pub(crate) fn page_index(&self) -> usize {
        self.pages.len().saturating_sub(1)
    }

    pub(crate) fn push(&mut self, op: Op) {
        if let Some(page) = self.pages.last_mut() {
            page.push(op);
        }
    }

    /// Free height left on the page.
    pub(crate) fn room(&self) -> f32 {
        BOTTOM - self.y
    }

    pub(crate) fn at_top(&self) -> bool {
        self.y <= TOP + 0.5
    }

    /// Starts a new page unless `h` fits in what is left (or the page is still empty).
    pub(crate) fn ensure(&mut self, h: f32) {
        if h > self.room() + 0.01 && !self.at_top() {
            self.break_page();
        }
    }

    /// Adds vertical space, dropped at the top of a page.
    pub(crate) fn gap(&mut self, h: f32) {
        if !self.at_top() {
            self.y = (self.y + h).min(BOTTOM);
        }
    }

    pub(crate) fn break_page(&mut self) {
        let end = self.y;
        let segments: Vec<Op> = self
            .bars
            .iter()
            .filter(|b| end > b.start)
            .map(|b| Op::Fill {
                x: b.x,
                y: b.start,
                w: b.width,
                h: end - b.start,
                radius: 0.0,
                color: b.color,
            })
            .collect();
        for op in segments {
            self.push(op);
        }
        self.pages.push(Vec::new());
        self.y = TOP;
        for b in &mut self.bars {
            b.start = TOP;
        }
    }

    pub(crate) fn open_bar(&mut self, x: f32, width: f32, color: Rgb) {
        self.bars.push(Bar {
            x,
            width,
            color,
            start: self.y,
        });
    }

    /// Closes the last bar at the current position.
    pub(crate) fn close_bar(&mut self) {
        if let Some(b) = self.bars.pop()
            && self.y > b.start
        {
            self.push(Op::Fill {
                x: b.x,
                y: b.start,
                w: b.width,
                h: self.y - b.start,
                radius: 0.0,
                color: b.color,
            });
        }
    }

    /// Records an anchor at the current position.
    pub(crate) fn anchor(&mut self, name: &str) {
        let at = (self.page_index(), self.y);
        self.anchors.entry(name.to_owned()).or_insert(at);
    }

    /// Text on a baseline.
    pub(crate) fn text(&mut self, x: f32, y: f32, font: FontId, size: f32, color: Rgb, s: &str) {
        if s.is_empty() {
            return;
        }
        self.push(Op::Text {
            x,
            y,
            font,
            size,
            color,
            text: s.to_owned(),
        });
    }

    /// A line of spans on a baseline.
    pub(crate) fn spans(&mut self, x: f32, y: f32, size: f32, color: Rgb, line: &Line) {
        let mut x = x;
        for span in line {
            self.text(x, y, span.font, size, color, &span.text);
            x += self.fonts.get(span.font).width(&span.text, size);
        }
    }

    pub(crate) fn hline(&mut self, x1: f32, x2: f32, y: f32, color: Rgb, width: f32) {
        self.push(Op::Line {
            x1,
            y1: y,
            x2,
            y2: y,
            color,
            width,
        });
    }

    /// Lines of text, one per `leading`, starting at the current position; each line moves to the
    /// next page when it does not fit. Returns nothing: the position is after the last line.
    pub(crate) fn lines(&mut self, x: f32, size: f32, leading: f32, color: Rgb, lines: &[Line]) {
        for line in lines {
            self.ensure(leading);
            let base = baseline(self.y, leading, size);
            self.spans(x, base, size, color, line);
            self.y += leading;
        }
    }

    /// A paragraph of one font: covered, wrapped to `width` and laid out.
    pub(crate) fn paragraph(
        &mut self,
        x: f32,
        width: f32,
        style: (FontId, f32, f32),
        color: Rgb,
        s: &str,
    ) {
        let (font, size, leading) = style;
        let covered = self.fonts.get(font).cover(s).into_owned();
        let lines = wrap::runs(self.fonts, &[(font, covered)], size, width);
        // Two lines together at least (no orphan line at the bottom of a page).
        self.ensure(leading * count(lines.len().min(2)));
        self.lines(x, size, leading, color, &lines);
    }
}

/// A count as a length factor (exact up to 65 535, saturated beyond: counts of lines and columns).
pub(crate) fn count(n: usize) -> f32 {
    u16::try_from(n).map_or(f32::from(u16::MAX), f32::from)
}

/// Baseline of text of `size` centred in a line box `leading` high whose top is `top` (centred on
/// the height of the capitals, about 0.7 em).
pub(crate) fn baseline(top: f32, leading: f32, size: f32) -> f32 {
    top + leading / 2.0 + size * 0.35
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pages_break_and_bars_run_over_them() {
        let fonts = Fonts::load().unwrap();
        let mut flow = Flow::new(&fonts);
        flow.open_bar(LEFT, 3.0, color::HIGH);
        let long = "word ".repeat(3000);
        flow.paragraph(
            LEFT + 10.0,
            WIDTH - 10.0,
            (FontId::Sans, 9.0, 12.0),
            color::FG,
            &long,
        );
        flow.close_bar();
        assert!(flow.pages.len() > 2, "{} pages", flow.pages.len());
        for page in &flow.pages {
            let bars = page
                .iter()
                .filter(|op| matches!(op, Op::Fill { color, .. } if *color == color::HIGH))
                .count();
            assert_eq!(bars, 1, "one bar segment per page");
            for op in page {
                if let Op::Text { y, .. } = op {
                    assert!(*y > TOP && *y < BOTTOM, "{y}");
                }
            }
        }
        // `ensure` does not leave an empty page behind.
        let mut flow = Flow::new(&fonts);
        flow.ensure(PAGE_H * 2.0);
        assert_eq!(flow.pages.len(), 1);
        flow.gap(10.0);
        assert!(flow.at_top(), "no gap at the top of a page");
    }
}
