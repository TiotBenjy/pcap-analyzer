//! Charts drawn as inline SVG, generated in Rust from the geometry of [`crate::chart`]: no script,
//! no external resource, presentation attributes only (no `style` attribute, which the CSP of the
//! report forbids). Labels are escaped.
//!
//! Each chart is written twice, laid out for two widths: [`chart::WIDTH`] units for a wide screen
//! and for printing, [`chart::NARROW`] for a phone; the style sheet shows one of them. Each is
//! drawn at its natural size (text keeps its size) and only shrinks, with its `viewBox`, when the
//! page is narrower.

use std::fmt::Write as _;

use crate::chart::{self, Anchor, Geometry, Mark, Shape};
use crate::doc::Chart;
use crate::html::escape;
use crate::options::Lang;

/// The two SVG elements of a chart: wide (class `wide`) then narrow (class `narrow`).
pub fn chart(c: &Chart, lang: Lang) -> String {
    let mut out = svg(c.title(), "wide", &chart::geometry(c, lang, chart::WIDTH));
    out.push_str(&svg(
        c.title(),
        "narrow",
        &chart::geometry(c, lang, chart::NARROW),
    ));
    out
}

/// One SVG element of a geometry.
pub fn svg(title: &str, class: &str, g: &Geometry) -> String {
    let mut out = String::new();
    let _ = write!(
        out,
        "<svg class=\"chart {class}\" role=\"img\" aria-label=\"{t}\" viewBox=\"0 0 {w} {h}\" \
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
                ..
            } => {
                let anchor = match anchor {
                    Anchor::Start => "",
                    Anchor::Middle => " text-anchor=\"middle\"",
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
            Shape::Mark {
                cx,
                cy,
                r,
                mark,
                color,
            } => mark_svg(&mut out, *mark, (*cx, *cy, *r), &color.hex()),
        }
    }
    out.push_str("</svg>");
    out
}

/// A severity mark centred on `(cx, cy)`, `r` its radius (same shapes as the PDF).
fn mark_svg(out: &mut String, mark: Mark, (cx, cy, r): (u32, u32, u32), fill: &str) {
    let _ = match mark {
        Mark::Circle => write!(
            out,
            "<circle cx=\"{cx}\" cy=\"{cy}\" r=\"{r}\" fill=\"{fill}\"/>"
        ),
        Mark::Square => {
            // A square of the same area as the circle looks the same size.
            let half = r * 7 / 8;
            write!(
                out,
                "<rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" fill=\"{fill}\"/>",
                cx.saturating_sub(half),
                cy.saturating_sub(half),
                half * 2,
                half * 2
            )
        }
        Mark::Diamond => {
            let d = r + r / 4;
            write!(
                out,
                "<polygon points=\"{cx},{} {},{cy} {cx},{} {},{cy}\" fill=\"{fill}\"/>",
                cy.saturating_sub(d),
                cx + d,
                cy + d,
                cx.saturating_sub(d)
            )
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doc::{BarRow, EventRow, Part, Series, Tone, Unit};

    fn bar(label: &str, value: u64, shown: &str) -> BarRow {
        BarRow {
            label: label.to_owned(),
            value,
            shown: shown.to_owned(),
            tone: Tone::Series(0),
        }
    }

    /// The SVG of every kind of chart, fixed: a change of their geometry shows here.
    #[test]
    fn charts_are_stable() {
        let bars = Chart::Bars {
            title: "Traffic by protocol".to_owned(),
            rows: vec![
                bar("HTTP", 9_000, "9.0 KiB (67.7%)"),
                bar(&"a".repeat(30), 1_800, "1.8 KiB (13.3%)"),
                bar("<x>", 0, "0 B"),
            ],
            legend: Vec::new(),
        };
        insta::assert_snapshot!("svg_bars", chart(&bars, Lang::En));
        let series = Chart::TimeSeries {
            title: "Traffic over time".to_owned(),
            start_s: 1_700_000_000,
            step_s: 10,
            unit: Unit::Bytes,
            series: vec![
                Series {
                    label: "TLS".to_owned(),
                    tone: Tone::Series(0),
                    values: (0..12).map(|i| (i * 37) % 11 * 100).collect(),
                },
                Series {
                    label: "Other".to_owned(),
                    tone: Tone::Other,
                    values: (0..12).map(|i| i * 20).collect(),
                },
            ],
        };
        insta::assert_snapshot!("svg_series", chart(&series, Lang::Fr));
        let events = Chart::Events {
            title: "Proofs over time".to_owned(),
            from_ns: 1_700_000_000_000_000_000,
            to_ns: 1_700_000_600_000_000_000,
            legend: vec![
                Part {
                    label: "High".to_owned(),
                    tone: Tone::High,
                },
                Part {
                    label: "Medium".to_owned(),
                    tone: Tone::Medium,
                },
            ],
            rows: vec![
                EventRow {
                    label: "Credentials in clear text".to_owned(),
                    tone: Tone::High,
                    times_ns: vec![1_700_000_100_000_000_000, 1_700_000_400_000_000_000],
                },
                EventRow {
                    label: "Obsolete TLS".to_owned(),
                    tone: Tone::Medium,
                    times_ns: vec![1_700_000_300_000_000_000],
                },
            ],
        };
        insta::assert_snapshot!("svg_events", chart(&events, Lang::En));
    }

    #[test]
    fn labels_are_escaped_and_cut() {
        let c = Chart::Bars {
            title: "Traffic <by> protocol".to_owned(),
            rows: vec![
                bar("<script>alert(1)</script>", 10, "10 B"),
                bar(&"a".repeat(100), 5, "5 B"),
                bar("zero", 0, "0 B"),
            ],
            legend: Vec::new(),
        };
        let svg = chart(&c, Lang::En);
        assert!(!svg.contains("<script"));
        assert!(svg.contains("&lt;script&gt;"));
        assert!(svg.contains("Traffic &lt;by&gt; protocol"));
        assert!(!svg.contains(&"a".repeat(100)), "cut to the width");
        assert!(!svg.contains("style="));
        assert_eq!(svg.matches("<svg").count(), 2, "wide and narrow");
        assert!(svg.contains("class=\"chart wide\""));
        assert!(svg.contains("class=\"chart narrow\""));
        assert!(svg.contains("viewBox=\"0 0 640 "));
        assert!(svg.contains("viewBox=\"0 0 360 "));
    }

    #[test]
    fn marks_are_drawn_by_shape() {
        let events = Chart::Events {
            title: "t".to_owned(),
            from_ns: 0,
            to_ns: 10_000_000_000,
            legend: Vec::new(),
            rows: [Tone::High, Tone::Medium, Tone::Low]
                .into_iter()
                .map(|tone| EventRow {
                    label: "x".to_owned(),
                    tone,
                    times_ns: vec![5_000_000_000],
                })
                .collect(),
        };
        let svg = svg("t", "wide", &chart::geometry(&events, Lang::En, 640));
        assert_eq!(svg.matches("<circle").count(), 2, "mark and ring");
        assert_eq!(svg.matches("<polygon").count(), 2);
        assert!(svg.contains("fill=\"#ffffff\""), "rings in the page colour");
    }
}
