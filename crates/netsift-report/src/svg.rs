//! Charts drawn as inline SVG, generated in Rust: no script, no external resource, presentation
//! attributes only (no `style` attribute, which the CSP of the report forbids). Labels are escaped
//! and cut so that they never overlap the bars or each other. Charts are drawn at their natural
//! size (640 px wide): text keeps its size, the style sheet only shrinks a chart wider than the page.

use std::fmt::Write as _;

use crate::html::escape;
use crate::model::bounded_to;

const ACCENT: &str = "#2563eb";
const MUTED: &str = "#71717a";
const GRID: &str = "#e4e4e7";
const TEXT: &str = "#18181b";

/// Widest label of a bar, in characters (about 160 px at 12 px).
const BAR_LABEL_CHARS: usize = 24;
const WIDTH: u32 = 640;

/// Horizontal bars: label, value, formatted value.
pub fn bars(title: &str, rows: &[(String, u64, String)]) -> String {
    let row_h = 24u32;
    let top = 4u32;
    let height = top + row_h * u32::try_from(rows.len()).unwrap_or(0).max(1) + 4;
    // As wide as the longest label (about 7 px a character at 12 px), between 48 and 170 px.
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
    let mut out = String::new();
    let _ = write!(
        out,
        "<svg class=\"chart\" role=\"img\" aria-label=\"{t}\" viewBox=\"0 0 {WIDTH} {height}\" \
         width=\"{WIDTH}\" height=\"{height}\" preserveAspectRatio=\"xMinYMin meet\">\
         <title>{t}</title>",
        t = escape(title)
    );
    let mut y = top;
    for (label, value, shown) in rows {
        let w = scale(*value, max, bar_max).max(u32::from(*value > 0));
        let mid = y + row_h / 2 + 4;
        let _ = write!(
            out,
            "<text x=\"{lx}\" y=\"{mid}\" font-size=\"12\" text-anchor=\"end\" fill=\"{TEXT}\">{l}</text>\
             <rect x=\"{bar_x}\" y=\"{ry}\" width=\"{w}\" height=\"{bh}\" rx=\"2\" fill=\"{ACCENT}\"/>\
             <text x=\"{vx}\" y=\"{mid}\" font-size=\"12\" fill=\"{MUTED}\">{v}</text>",
            lx = label_w - 8,
            l = escape(&bounded_to(label, BAR_LABEL_CHARS)),
            ry = y + 5,
            bh = row_h - 10,
            vx = bar_x + w + 6,
            v = escape(shown),
        );
        y += row_h;
    }
    out.push_str("</svg>");
    out
}

/// Values over time: one bar per bucket, the highest value and both ends of the axis labelled.
pub fn series(title: &str, values: &[u64], max_label: &str, start: &str, end: &str) -> String {
    let height = 150u32;
    let (left, right, top, bottom) = (8u32, WIDTH - 8, 22u32, 120u32);
    let plot_w = right - left;
    let plot_h = bottom - top;
    let max = values.iter().copied().max().unwrap_or(0).max(1);
    let n = u32::try_from(values.len()).unwrap_or(0).max(1);
    let mut out = String::new();
    let _ = write!(
        out,
        "<svg class=\"chart\" role=\"img\" aria-label=\"{t}\" viewBox=\"0 0 {WIDTH} {height}\" \
         width=\"{WIDTH}\" height=\"{height}\" preserveAspectRatio=\"xMinYMin meet\">\
         <title>{t}</title>\
         <line x1=\"{left}\" y1=\"{top}\" x2=\"{right}\" y2=\"{top}\" stroke=\"{GRID}\"/>\
         <line x1=\"{left}\" y1=\"{bottom}\" x2=\"{right}\" y2=\"{bottom}\" stroke=\"{MUTED}\"/>\
         <text x=\"{left}\" y=\"14\" font-size=\"11\" fill=\"{MUTED}\">{m}</text>",
        t = escape(title),
        m = escape(max_label),
    );
    for (i, v) in values.iter().enumerate() {
        let i = u32::try_from(i).unwrap_or(0);
        let x0 = left + plot_w * i / n;
        let x1 = left + plot_w * (i + 1) / n;
        let h = scale(*v, max, plot_h).max(u32::from(*v > 0));
        if h == 0 {
            continue;
        }
        let _ = write!(
            out,
            "<rect x=\"{x0}\" y=\"{y}\" width=\"{w}\" height=\"{h}\" fill=\"{ACCENT}\"/>",
            y = bottom - h,
            w = (x1 - x0).saturating_sub(1).max(1),
        );
    }
    let _ = write!(
        out,
        "<text x=\"{left}\" y=\"138\" font-size=\"11\" fill=\"{MUTED}\">{s}</text>\
         <text x=\"{right}\" y=\"138\" font-size=\"11\" text-anchor=\"end\" fill=\"{MUTED}\">{e}</text>\
         </svg>",
        s = escape(start),
        e = escape(end),
    );
    out
}

/// `value / max * span`, rounded down.
fn scale(value: u64, max: u64, span: u32) -> u32 {
    let v = u128::from(value) * u128::from(span) / u128::from(max.max(1));
    u32::try_from(v).unwrap_or(span).min(span)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The SVG of both charts, fixed: a change of their geometry shows here.
    #[test]
    fn charts_are_stable() {
        let rows = vec![
            ("HTTP".to_owned(), 9_000, "9.0 KiB (67.7%)".to_owned()),
            ("a".repeat(30), 1_800, "1.8 KiB (13.3%)".to_owned()),
            ("<x>".to_owned(), 0, "0 B".to_owned()),
        ];
        insta::assert_snapshot!("svg_bars", bars("Traffic by protocol", &rows));
        let values: Vec<u64> = (0..12).map(|i| (i * 37) % 11 * 100).collect();
        insta::assert_snapshot!(
            "svg_series",
            series(
                "Traffic over time",
                &values,
                "1.0 KiB",
                "2023-11-14 22:13:20",
                "2023-11-14 22:26:50"
            )
        );
    }

    #[test]
    fn bars_escape_and_cut_labels() {
        let svg = bars(
            "Traffic <by> protocol",
            &[
                (
                    "<script>alert(1)</script>".to_owned(),
                    10,
                    "10 B".to_owned(),
                ),
                ("a".repeat(100), 5, "5 B".to_owned()),
                ("zero".to_owned(), 0, "0 B".to_owned()),
            ],
        );
        assert!(!svg.contains("<script"));
        assert!(svg.contains("&lt;script&gt;"));
        assert!(svg.contains("Traffic &lt;by&gt; protocol"));
        assert!(!svg.contains(&"a".repeat(25)));
        assert!(!svg.contains("style="));
        assert!(svg.contains("width=\"0\""), "an empty bar has no width");
    }

    #[test]
    fn series_scales_to_the_maximum() {
        let svg = series("t", &[0, 50, 100], "100 B", "start", "end");
        assert_eq!(svg.matches("<rect").count(), 2);
        assert!(svg.contains("height=\"98\""), "{svg}");
        assert!(svg.contains("height=\"49\""), "{svg}");
        assert_eq!(scale(5, 0, 10), 10);
        assert_eq!(scale(u64::MAX, u64::MAX, 10), 10);
    }
}
