//! Charts drawn as inline SVG, generated in Rust from the geometry of [`crate::chart`]: no script,
//! no external resource, presentation attributes only (no `style` attribute, which the CSP of the
//! report forbids). Labels are escaped. Charts are drawn at their natural size (640 px wide): text
//! keeps its size, the style sheet only shrinks a chart wider than the page.

use std::fmt::Write as _;

use crate::chart::{self, Anchor, Geometry, Shape};
use crate::html::escape;

/// Horizontal bars: label, value, formatted value.
pub fn bars(title: &str, rows: &[(String, u64, String)]) -> String {
    svg(title, &chart::bars(rows))
}

/// Values over time: one bar per bucket, the highest value and both ends of the axis labelled.
pub fn series(title: &str, values: &[u64], max_label: &str, start: &str, end: &str) -> String {
    svg(title, &chart::series(values, max_label, start, end))
}

fn svg(title: &str, g: &Geometry) -> String {
    let mut out = String::new();
    let _ = write!(
        out,
        "<svg class=\"chart\" role=\"img\" aria-label=\"{t}\" viewBox=\"0 0 {w} {h}\" \
         width=\"{w}\" height=\"{h}\" preserveAspectRatio=\"xMinYMin meet\">\
         <title>{t}</title>",
        t = escape(title),
        w = g.width,
        h = g.height,
    );
    for shape in &g.shapes {
        match shape {
            Shape::Text {
                x,
                y,
                size,
                anchor,
                color,
                text,
            } => {
                let anchor = match anchor {
                    Anchor::Start => "",
                    Anchor::End => " text-anchor=\"end\"",
                };
                let _ = write!(
                    out,
                    "<text x=\"{x}\" y=\"{y}\" font-size=\"{size}\"{anchor} fill=\"{}\">{}</text>",
                    color.hex(),
                    escape(text)
                );
            }
            Shape::Rect {
                x,
                y,
                width,
                height,
                radius,
                color,
            } => {
                let rx = if *radius > 0 {
                    format!(" rx=\"{radius}\"")
                } else {
                    String::new()
                };
                let _ = write!(
                    out,
                    "<rect x=\"{x}\" y=\"{y}\" width=\"{width}\" height=\"{height}\"{rx} fill=\"{}\"/>",
                    color.hex()
                );
            }
            Shape::Line {
                x1,
                y1,
                x2,
                y2,
                color,
            } => {
                let _ = write!(
                    out,
                    "<line x1=\"{x1}\" y1=\"{y1}\" x2=\"{x2}\" y2=\"{y2}\" stroke=\"{}\"/>",
                    color.hex()
                );
            }
        }
    }
    out.push_str("</svg>");
    out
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
        assert!(svg.contains("rx=\"2\""));
    }

    #[test]
    fn series_scales_to_the_maximum() {
        let svg = series("t", &[0, 50, 100], "100 B", "start", "end");
        assert_eq!(svg.matches("<rect").count(), 2);
        assert!(svg.contains("height=\"98\""), "{svg}");
        assert!(svg.contains("height=\"49\""), "{svg}");
        assert!(!svg.contains("rx="));
        assert!(svg.contains("text-anchor=\"end\" fill=\"#71717a\">end</text>"));
    }
}
