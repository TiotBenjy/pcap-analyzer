//! Geometry of the charts, shared by the renderers: the HTML report writes it as inline SVG
//! ([`crate::svg`]), the PDF report draws it as vector paths ([`crate::pdf`]). Coordinates are in a
//! box [`WIDTH`] units wide (pixels in SVG; scaled to the text width of the page in PDF). Labels are
//! cut here, so that both renderers show the same text and never overlap the bars or each other.

use crate::model::bounded_to;

/// Width of every chart, in user units.
pub const WIDTH: u32 = 640;

/// Widest label of a bar, in characters (about 160 units at size 12).
const BAR_LABEL_CHARS: usize = 24;

/// Colours of the charts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Color {
    Accent,
    Muted,
    Grid,
    Text,
}

impl Color {
    /// `#rrggbb`.
    pub fn hex(self) -> &'static str {
        match self {
            Self::Accent => "#2563eb",
            Self::Muted => "#71717a",
            Self::Grid => "#e4e4e7",
            Self::Text => "#18181b",
        }
    }

    pub fn rgb(self) -> (u8, u8, u8) {
        match self {
            Self::Accent => (0x25, 0x63, 0xeb),
            Self::Muted => (0x71, 0x71, 0x7a),
            Self::Grid => (0xe4, 0xe4, 0xe7),
            Self::Text => (0x18, 0x18, 0x1b),
        }
    }
}

/// Horizontal alignment of a label on its `x`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Anchor {
    Start,
    End,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Shape {
    /// A label; `y` is its baseline.
    Text {
        x: u32,
        y: u32,
        size: u32,
        anchor: Anchor,
        color: Color,
        text: String,
    },
    /// A filled rectangle, corners rounded by `radius` (0: square).
    Rect {
        x: u32,
        y: u32,
        width: u32,
        height: u32,
        radius: u32,
        color: Color,
    },
    /// A one-unit line.
    Line {
        x1: u32,
        y1: u32,
        x2: u32,
        y2: u32,
        color: Color,
    },
}

/// A chart laid out in a `WIDTH` x `height` box.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Geometry {
    pub width: u32,
    pub height: u32,
    pub shapes: Vec<Shape>,
}

/// Horizontal bars: label, value, formatted value.
pub fn bars(rows: &[(String, u64, String)]) -> Geometry {
    let row_h = 24u32;
    let top = 4u32;
    let height = top + row_h * u32::try_from(rows.len()).unwrap_or(0).max(1) + 4;
    // As wide as the longest label (about 7 units a character at size 12), between 48 and 170.
    let longest = rows
        .iter()
        .map(|r| r.0.chars().count().min(BAR_LABEL_CHARS))
        .max()
        .unwrap_or(0);
    let label_w = (u32::try_from(longest).unwrap_or(0) * 7 + 14).clamp(48, 170);
    let value_w = 150u32;
    let bar_x = label_w;
    let bar_max = WIDTH - label_w - value_w - 8;
    let max = rows.iter().map(|r| r.1).max().unwrap_or(0).max(1);
    let mut shapes = Vec::with_capacity(rows.len() * 3);
    let mut y = top;
    for (label, value, shown) in rows {
        let w = scale(*value, max, bar_max).max(u32::from(*value > 0));
        let mid = y + row_h / 2 + 4;
        shapes.push(Shape::Text {
            x: label_w - 8,
            y: mid,
            size: 12,
            anchor: Anchor::End,
            color: Color::Text,
            text: bounded_to(label, BAR_LABEL_CHARS),
        });
        shapes.push(Shape::Rect {
            x: bar_x,
            y: y + 5,
            width: w,
            height: row_h - 10,
            radius: 2,
            color: Color::Accent,
        });
        shapes.push(Shape::Text {
            x: bar_x + w + 6,
            y: mid,
            size: 12,
            anchor: Anchor::Start,
            color: Color::Muted,
            text: shown.clone(),
        });
        y += row_h;
    }
    Geometry {
        width: WIDTH,
        height,
        shapes,
    }
}

/// Values over time: one bar per bucket, the highest value and both ends of the axis labelled.
pub fn series(values: &[u64], max_label: &str, start: &str, end: &str) -> Geometry {
    let height = 150u32;
    let (left, right, top, bottom) = (8u32, WIDTH - 8, 22u32, 120u32);
    let plot_w = right - left;
    let plot_h = bottom - top;
    let max = values.iter().copied().max().unwrap_or(0).max(1);
    let n = u32::try_from(values.len()).unwrap_or(0).max(1);
    let mut shapes = vec![
        Shape::Line {
            x1: left,
            y1: top,
            x2: right,
            y2: top,
            color: Color::Grid,
        },
        Shape::Line {
            x1: left,
            y1: bottom,
            x2: right,
            y2: bottom,
            color: Color::Muted,
        },
        Shape::Text {
            x: left,
            y: 14,
            size: 11,
            anchor: Anchor::Start,
            color: Color::Muted,
            text: max_label.to_owned(),
        },
    ];
    for (i, v) in values.iter().enumerate() {
        let i = u32::try_from(i).unwrap_or(0);
        let x0 = left + plot_w * i / n;
        let x1 = left + plot_w * (i + 1) / n;
        let h = scale(*v, max, plot_h).max(u32::from(*v > 0));
        if h == 0 {
            continue;
        }
        shapes.push(Shape::Rect {
            x: x0,
            y: bottom - h,
            width: (x1 - x0).saturating_sub(1).max(1),
            height: h,
            radius: 0,
            color: Color::Accent,
        });
    }
    shapes.push(Shape::Text {
        x: left,
        y: 138,
        size: 11,
        anchor: Anchor::Start,
        color: Color::Muted,
        text: start.to_owned(),
    });
    shapes.push(Shape::Text {
        x: right,
        y: 138,
        size: 11,
        anchor: Anchor::End,
        color: Color::Muted,
        text: end.to_owned(),
    });
    Geometry {
        width: WIDTH,
        height,
        shapes,
    }
}

/// `value / max * span`, rounded down.
fn scale(value: u64, max: u64, span: u32) -> u32 {
    let v = u128::from(value) * u128::from(span) / u128::from(max.max(1));
    u32::try_from(v).unwrap_or(span).min(span)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bar_labels_are_cut_and_empty_bars_have_no_width() {
        let g = bars(&[
            ("a".repeat(100), 5, "5 B".to_owned()),
            ("zero".to_owned(), 0, "0 B".to_owned()),
        ]);
        assert_eq!(g.width, WIDTH);
        assert_eq!(g.height, 4 + 2 * 24 + 4);
        let Some(Shape::Text { text, .. }) = g.shapes.first() else {
            panic!("label first");
        };
        // Cut to the limit, plus the ellipsis.
        assert!(text.chars().count() <= BAR_LABEL_CHARS + 1, "{text}");
        assert!(
            g.shapes
                .iter()
                .any(|s| matches!(s, Shape::Rect { width: 0, .. }))
        );
    }

    #[test]
    fn series_scales_to_the_maximum() {
        let g = series(&[0, 50, 100], "100 B", "start", "end");
        let heights: Vec<u32> = g
            .shapes
            .iter()
            .filter_map(|s| match s {
                Shape::Rect { height, .. } => Some(*height),
                _ => None,
            })
            .collect();
        assert_eq!(heights, [49, 98]);
        assert_eq!(scale(5, 0, 10), 10);
        assert_eq!(scale(u64::MAX, u64::MAX, 10), 10);
    }
}
