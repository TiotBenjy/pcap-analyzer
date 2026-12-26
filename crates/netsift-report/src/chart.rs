//! Geometry of the charts, shared by the renderers: the HTML report writes it as inline SVG
//! ([`crate::svg`]), the PDF report draws it as vector paths ([`crate::pdf`]). One computation of
//! the marks, axes, legends and labels for both, so that the two formats show the same chart.
//!
//! Coordinates are in a box `width` units wide: [`WIDTH`] for the PDF (scaled to the width of the
//! text, so 1 unit is about 0.8 pt) and for the HTML report on a wide screen, [`NARROW`] for the
//! HTML report on a phone. Labels are cut here to the room they have, from an estimate of their
//! width ([`estimate`], generous for Latin text, a full em for wide scripts); each text also
//! carries its room (`max_width`) so that the PDF renderer, which measures the real glyphs, can
//! cut again. Labels never overlap each other or the marks: value axes are rounded to 1, 2 or 5
//! times a power of ten (of 1024 for bytes), time axes to a round step whose labels fit.
//!
//! Readability rules (ADR-066): text at least [`MIN_SIZE`] units (7.2 pt in the PDF), a fixed
//! series order whose neighbours differ in hue for colour-blind readers and alternate dark and
//! light in grey (black and white printing), the folded rest in light grey, severities with a mark
//! shape of their own besides their colour, a legend for every chart of several colours, values
//! written on the bars.
//!
//! Every input is bounded here as well (rows, series, points, instants): any document gives a
//! chart that fits a page.

use crate::doc::{BarRow, Chart, EventRow, Part, Series, StackedRow, Tone, Unit};
use crate::options::Lang;
use crate::text;

/// Width of a chart in the PDF and in the HTML report on a wide screen, in user units.
pub const WIDTH: u32 = 640;
/// Width of a chart in the HTML report on a narrow screen (a phone).
pub const NARROW: u32 = 360;
/// Smallest text, in units: 7.2 pt in the PDF.
pub const MIN_SIZE: u32 = 9;

/// Size of the labels of bars, legends and rows.
const LABEL: u32 = 11;
/// Size of the graduations of the axes.
const TICK: u32 = 10;
/// Rows of a bar chart or of an event chart drawn at most (the model keeps 10).
pub const MAX_ROWS: usize = 24;
/// Series of a chart over time, parts of a stacked bar or of a share, at most.
pub const MAX_SERIES: usize = 8;
/// Buckets of a chart over time at most (the model keeps 120).
pub const MAX_POINTS: usize = 240;
/// Instants of an event row at most (the model keeps 10 proofs per finding).
pub const MAX_EVENTS: usize = 50;
/// Lines of a legend at most.
const MAX_LEGEND_LINES: u32 = 4;
/// Characters of a label considered at most (the model cuts texts at 160).
const MAX_CHARS: usize = 200;

/// Colours of the charts, the same in both formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Color {
    Text,
    Muted,
    /// Gridlines.
    Grid,
    /// Baselines and tick marks.
    Axis,
    /// The page: rings around marks.
    Surface,
    /// Series slot (0 to 4).
    Series(u8),
    /// The folded rest of a series or a share.
    Other,
    High,
    Medium,
    Low,
}

/// Series colours, in this order (validated for colour-blind readers on adjacent pairs, and
/// alternating dark and light once printed in grey: relative luminance 0.20, 0.46, 0.14, 0.36,
/// 0.18, then 0.66 for the rest).
const SERIES: [(u8, u8, u8); 5] = [
    (0x25, 0x7d, 0xe0), // blue
    (0xf2, 0xa6, 0x00), // yellow
    (0x6a, 0x4c, 0xe2), // violet
    (0xee, 0x7f, 0xac), // magenta
    (0x00, 0x8a, 0x17), // green
];

impl Color {
    pub fn rgb(self) -> (u8, u8, u8) {
        match self {
            Self::Text => (0x18, 0x18, 0x1b),
            // Low severity is drawn in the muted ink, its mark shape tells it apart.
            Self::Muted | Self::Low => (0x52, 0x52, 0x5b),
            Self::Grid => (0xe4, 0xe4, 0xe7),
            Self::Axis => (0xa1, 0xa1, 0xaa),
            Self::Surface => (0xff, 0xff, 0xff),
            Self::Series(i) => SERIES
                .get(usize::from(i) % SERIES.len())
                .copied()
                .unwrap_or((0, 0, 0)),
            Self::Other => (0xc4, 0xc4, 0xcc),
            Self::High => (0xdc, 0x26, 0x26),
            Self::Medium => (0xd9, 0x77, 0x06),
        }
    }

    /// `#rrggbb`.
    pub fn hex(self) -> String {
        let (r, g, b) = self.rgb();
        format!("#{r:02x}{g:02x}{b:02x}")
    }

    fn of(tone: Tone) -> Self {
        match tone {
            Tone::Series(i) => Self::Series(i % 5),
            Tone::Other => Self::Other,
            Tone::High => Self::High,
            Tone::Medium => Self::Medium,
            Tone::Low => Self::Low,
        }
    }
}

/// Shape of a mark: the severities differ by shape as well as by colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    Circle,
    Diamond,
    Square,
}

impl Mark {
    fn of(tone: Tone) -> Self {
        match tone {
            Tone::Medium => Self::Diamond,
            Tone::Low => Self::Square,
            _ => Self::Circle,
        }
    }
}

/// Horizontal alignment of a label on its `x`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Anchor {
    Start,
    Middle,
    End,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Shape {
    /// A label; `y` is its baseline; it may take `max_width` units from its anchor (centred on it
    /// for [`Anchor::Middle`]).
    Text {
        x: u32,
        y: u32,
        size: u32,
        anchor: Anchor,
        color: Color,
        max_width: u32,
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
    /// A filled mark centred on `(cx, cy)`, `r` units from its centre to its edge.
    Mark {
        cx: u32,
        cy: u32,
        r: u32,
        mark: Mark,
        color: Color,
    },
}

/// A chart laid out in a `width` x `height` box.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Geometry {
    pub width: u32,
    pub height: u32,
    pub shapes: Vec<Shape>,
}

/// The geometry of a chart `width` units wide (at least [`NARROW`] / 2).
pub fn geometry(chart: &Chart, lang: Lang, width: u32) -> Geometry {
    let width = width.clamp(NARROW / 2, 4 * WIDTH);
    match chart {
        Chart::Bars { rows, legend, .. } => bars(rows, legend, width),
        Chart::StackedBars { parts, rows, .. } => stacked_bars(parts, rows, width),
        Chart::Share { parts, .. } => share(parts, width),
        Chart::TimeSeries {
            start_s,
            step_s,
            unit,
            series,
            ..
        } => time_series(series, *start_s, *step_s, *unit, lang, width),
        Chart::Events {
            from_ns,
            to_ns,
            legend,
            rows,
            ..
        } => events(rows, legend, *from_ns, *to_ns, width),
    }
}

// ---------------------------------------------------------------------------------------------
// Text

/// Width of a character, in thousandths of an em, at least as wide as in the fonts the reports may
/// be read with: IBM Plex Sans (PDF), the system sans fonts (HTML), and a monospaced font when the
/// reader's system has no sans font (every character 0.6 em, punctuation and spaces included).
/// Wide scripts (CJK, Hangul, full-width forms, emoji) take a full em.
fn char_width(c: char) -> u32 {
    match c {
        'M' | 'W' | 'm' | 'w' | '@' | '%' => 950,
        'A'..='Z' => 740,
        '0'..='9' => 640,
        c if c.is_ascii() => 620,
        '\u{1100}'..='\u{115f}'
        | '\u{2e80}'..='\u{a4cf}'
        | '\u{ac00}'..='\u{d7a3}'
        | '\u{f900}'..='\u{faff}'
        | '\u{fe30}'..='\u{fe4f}'
        | '\u{ff00}'..='\u{ff60}'
        | '\u{ffe0}'..='\u{ffe6}'
        | '\u{1f000}'.. => 1000,
        // Narrow and no-break spaces of the formatted figures.
        '\u{a0}' | '\u{202f}' | '\u{2009}' => 620,
        _ => 850,
    }
}

/// Estimated width of a text of `size`, in units.
pub fn estimate(s: &str, size: u32) -> u32 {
    let milli: u64 = s
        .chars()
        .take(MAX_CHARS)
        .map(|c| u64::from(char_width(c)))
        .sum();
    u32::try_from((milli * u64::from(size)).div_ceil(1000)).unwrap_or(u32::MAX)
}

/// `s` cut, an ellipsis marking the cut, to an estimated width of at most `max` units.
pub fn fit(s: &str, size: u32, max: u32) -> String {
    let s: String = s.chars().take(MAX_CHARS).collect();
    if estimate(&s, size) <= max {
        return s;
    }
    let ellipsis = estimate("\u{2026}", size);
    let mut out = String::new();
    let mut used = 0u32;
    for c in s.chars() {
        let w = (char_width(c) * size).div_ceil(1000);
        if used + w + ellipsis > max {
            break;
        }
        used += w;
        out.push(c);
    }
    out.push('\u{2026}');
    out
}

fn label(x: u32, y: u32, size: u32, anchor: Anchor, color: Color, room: u32, s: &str) -> Shape {
    Shape::Text {
        x,
        y,
        size,
        anchor,
        color,
        max_width: room,
        text: fit(s, size, room),
    }
}

// ---------------------------------------------------------------------------------------------
// Scales

/// `value / max * span`, rounded down.
fn scale(value: u128, max: u128, span: u32) -> u32 {
    let v = value.saturating_mul(u128::from(span)) / max.max(1);
    u32::try_from(v).unwrap_or(span).min(span)
}

fn count32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// Smallest of 1, 2, 5 times a power of ten at least `raw` (at least 1).
fn nice_125(raw: u128) -> u128 {
    let mut p: u128 = 1;
    loop {
        for m in [1u128, 2, 5] {
            let v = m.saturating_mul(p);
            if v >= raw || v == u128::MAX {
                return v;
            }
        }
        p = p.saturating_mul(10);
    }
}

/// A rounded value axis: the step between graduations and their count (the top is `step * n`, at
/// least `max`), at most `ticks` steps. Bytes step by 1, 2, 5, 10... times a power of 1024 (one
/// KiB, never 1000 B), or half the next power when the axis crosses it.
fn nice_axis(max: u64, unit: Unit, ticks: u32) -> (u128, u32) {
    let max = u128::from(max.max(1));
    let raw = max.div_ceil(u128::from(ticks.max(1)));
    let step = match unit {
        Unit::Count => nice_125(raw),
        Unit::Bytes => {
            let mut base: u128 = 1;
            while base.saturating_mul(1024) <= raw && base < (1 << 60) {
                base *= 1024;
            }
            let m = nice_125(raw.div_ceil(base));
            if m > 512 {
                base.saturating_mul(1024)
            } else if m == 500 && max > base.saturating_mul(1000) {
                // Crossing into the next unit: half of it, so that the graduations read 1 GiB,
                // 1.5 GiB, 2 GiB (500 MiB steps would read 1.4 GiB for 1500 MiB).
                base.saturating_mul(512)
            } else {
                m.saturating_mul(base)
            }
        }
    };
    let n = u32::try_from(max.div_ceil(step.max(1))).unwrap_or(ticks.max(1));
    (step.max(1), n.max(1))
}

/// A graduation of a value axis: `2 MiB`, `1.5 KiB`, `12,000` / `2 Mio`, `1,5 Kio`, `12 000`.
fn tick_label(lang: Lang, v: u128, unit: Unit) -> String {
    match unit {
        Unit::Count => text::count(lang, u64::try_from(v).unwrap_or(u64::MAX)),
        Unit::Bytes => {
            let units: [&str; 6] = match lang {
                Lang::En => ["B", "KiB", "MiB", "GiB", "TiB", "PiB"],
                Lang::Fr => ["o", "Kio", "Mio", "Gio", "Tio", "Pio"],
            };
            let mut base: u128 = 1;
            let mut i = 0usize;
            while i + 1 < units.len() && v >= base.saturating_mul(1024) {
                base *= 1024;
                i += 1;
            }
            let unit = units.get(i).copied().unwrap_or("B");
            let whole = v / base;
            let tenths = (v % base).saturating_mul(10) / base;
            if tenths == 0 {
                format!("{whole}\u{a0}{unit}")
            } else {
                let sep = match lang {
                    Lang::En => '.',
                    Lang::Fr => ',',
                };
                format!("{whole}{sep}{tenths}\u{a0}{unit}")
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Time axis

/// Round steps of a time axis, seconds.
const TIME_STEPS: [i64; 22] = [
    1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10_800, 21_600, 43_200, 86_400,
    172_800, 604_800, 2_592_000, 31_536_000,
];

/// How the graduations of a time axis read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TimeFormat {
    /// `14:03:12`
    Seconds,
    /// `14:03`
    Minutes,
    /// `11-08 14:03`
    DayMinutes,
    /// `2026-11-08`
    Date,
}

fn time_label(s: i64, f: TimeFormat) -> String {
    let t = text::timestamp(s.saturating_mul(1_000_000_000));
    let part = match f {
        TimeFormat::Seconds => t.get(11..19),
        TimeFormat::Minutes => t.get(11..16),
        TimeFormat::DayMinutes => t.get(5..16),
        TimeFormat::Date => t.get(..10),
    };
    part.unwrap_or(&t).to_owned()
}

fn day(s: i64) -> i64 {
    s.div_euclid(86_400)
}

/// Graduations of a time axis over `[from_s, to_s]` drawn `width` units wide: a round step whose
/// labels fit with a gap, ticks on multiples of it (UTC), and the caption that gives the date when
/// the labels do not.
fn time_ticks(from_s: i64, to_s: i64, width: u32) -> (Vec<(i64, String)>, String) {
    let span = to_s.saturating_sub(from_s).max(0);
    let same_day = day(from_s) == day(to_s);
    let caption = if same_day {
        format!("{} (UTC)", time_label(from_s, TimeFormat::Date))
    } else {
        "UTC".to_owned()
    };
    if span == 0 {
        // Under a second: no graduation, the instant in the caption.
        let t = text::timestamp(from_s.saturating_mul(NS));
        return (Vec::new(), format!("{t} (UTC)"));
    }
    for &step in &TIME_STEPS {
        let format = if step >= 86_400 {
            TimeFormat::Date
        } else if !same_day {
            TimeFormat::DayMinutes
        } else if step < 60 {
            TimeFormat::Seconds
        } else {
            TimeFormat::Minutes
        };
        // A label every two label widths at most: graduations that read at a glance.
        let label_w = estimate(&time_label(from_s, format), TICK) * 2 + 10;
        let fits = u64::from(width / label_w.max(1));
        let first = from_s
            .div_euclid(step)
            .saturating_add(1)
            .saturating_mul(step);
        let first = if from_s.rem_euclid(step) == 0 {
            from_s
        } else {
            first
        };
        let n = u64::try_from(to_s.saturating_sub(first).div_euclid(step) + 1).unwrap_or(0);
        if n <= fits.max(1) || TIME_STEPS.last() == Some(&step) {
            let mut ticks = Vec::new();
            let mut t = first;
            while t <= to_s && ticks.len() < 64 {
                ticks.push((t, time_label(t, format)));
                t = t.saturating_add(step);
                if t == i64::MAX {
                    break;
                }
            }
            return (ticks, caption);
        }
    }
    (Vec::new(), caption)
}

const NS: i64 = 1_000_000_000;

/// Draws a time axis under a plot from `x0` to `x1` whose baseline is `y`, for the instants
/// `[from_ns, to_ns]`; returns its height.
fn time_axis(
    shapes: &mut Vec<Shape>,
    (x0, x1, y): (u32, u32, u32),
    (from_ns, to_ns): (i64, i64),
    box_width: u32,
    with_caption: bool,
) -> u32 {
    let plot_w = x1.saturating_sub(x0);
    let (from_s, to_s) = (from_ns.div_euclid(NS), to_ns.div_euclid(NS));
    let (ticks, caption) = time_ticks(from_s, to_s, plot_w);
    let span = i128::from(to_ns) - i128::from(from_ns);
    let mut last_end = 0u32;
    for (t, text) in ticks {
        let t_ns = i128::from(t) * i128::from(NS);
        if t_ns < i128::from(from_ns) || t_ns > i128::from(to_ns) {
            continue;
        }
        let x = if span <= 0 {
            x0 + plot_w / 2
        } else {
            let off = (t_ns - i128::from(from_ns)) * i128::from(plot_w) / span;
            x0 + u32::try_from(off.clamp(0, i128::from(plot_w))).unwrap_or(0)
        };
        shapes.push(Shape::Line {
            x1: x,
            y1: y,
            x2: x,
            y2: y + 4,
            color: Color::Axis,
        });
        let w = estimate(&text, TICK);
        // Centred on its tick, kept inside the box and clear of the previous label.
        let cx = x.clamp(
            w / 2 + 1,
            box_width.saturating_sub(w / 2 + 1).max(w / 2 + 1),
        );
        if last_end > 0 && cx.saturating_sub(w / 2) < last_end + 6 {
            continue;
        }
        last_end = cx + w / 2;
        shapes.push(label(
            cx,
            y + 16,
            TICK,
            Anchor::Middle,
            Color::Muted,
            w + 2,
            &text,
        ));
    }
    if !with_caption {
        return 21;
    }
    shapes.push(label(
        x0,
        y + 31,
        TICK,
        Anchor::Start,
        Color::Muted,
        box_width.saturating_sub(x0),
        &caption,
    ));
    36
}

// ---------------------------------------------------------------------------------------------
// Legend

/// Height of a legend, and where its first line ends (room is left after it on that line).
struct LegendBox {
    height: u32,
    first_end: u32,
}

/// A legend from `y`, `width` units wide: a swatch (the mark of a severity) and a label per
/// entry, on as many lines as needed (at most four). Returns its height.
fn legend(shapes: &mut Vec<Shape>, items: &[(String, Tone)], y: u32, width: u32) -> u32 {
    legend_box(shapes, items, y, width).height
}

fn legend_box(shapes: &mut Vec<Shape>, items: &[(String, Tone)], y: u32, width: u32) -> LegendBox {
    if items.is_empty() {
        return LegendBox {
            height: 0,
            first_end: 0,
        };
    }
    let line_h = 16u32;
    let (mut x, mut line) = (0u32, 0u32);
    let mut first_end = 0u32;
    for (text, tone) in items.iter().take(MAX_SERIES) {
        let room = width.saturating_sub(16);
        let w = estimate(text, LABEL).min(room);
        if x > 0 && x + 14 + w > width {
            line += 1;
            x = 0;
        }
        if line >= MAX_LEGEND_LINES {
            break;
        }
        let base = y + line * line_h + 11;
        let color = Color::of(*tone);
        match tone {
            Tone::High | Tone::Medium | Tone::Low => shapes.push(Shape::Mark {
                cx: x + 5,
                cy: base - 4,
                r: 4,
                mark: Mark::of(*tone),
                color,
            }),
            _ => shapes.push(Shape::Rect {
                x,
                y: base - 9,
                width: 10,
                height: 10,
                radius: 2,
                color,
            }),
        }
        shapes.push(label(
            x + 14,
            base,
            LABEL,
            Anchor::Start,
            Color::Text,
            width.saturating_sub(x + 14),
            text,
        ));
        if line == 0 {
            first_end = x + 14 + w;
        }
        x += 14 + w + 16;
    }
    LegendBox {
        height: (line + 1).min(MAX_LEGEND_LINES) * line_h + 6,
        first_end,
    }
}

fn parts_legend(parts: &[Part]) -> Vec<(String, Tone)> {
    parts.iter().map(|p| (p.label.clone(), p.tone)).collect()
}

// ---------------------------------------------------------------------------------------------
// Horizontal bars

/// A bar of [`bar_rows`]: label, parts (value and colour), formatted value.
struct Row<'a> {
    label: &'a str,
    parts: Vec<(u64, Color)>,
    shown: &'a str,
}

fn bars(rows: &[BarRow], legend_parts: &[Part], width: u32) -> Geometry {
    let rows: Vec<Row<'_>> = rows
        .iter()
        .take(MAX_ROWS)
        .map(|r| Row {
            label: &r.label,
            parts: vec![(r.value, Color::of(r.tone))],
            shown: &r.shown,
        })
        .collect();
    bar_rows(&rows, &parts_legend(legend_parts), width)
}

fn stacked_bars(parts: &[Part], rows: &[StackedRow], width: u32) -> Geometry {
    let colors: Vec<Color> = parts
        .iter()
        .take(MAX_SERIES)
        .map(|p| Color::of(p.tone))
        .collect();
    let rows: Vec<Row<'_>> = rows
        .iter()
        .take(MAX_ROWS)
        .map(|r| Row {
            label: &r.label,
            parts: r
                .values
                .iter()
                .zip(&colors)
                .map(|(v, c)| (*v, *c))
                .collect(),
            shown: &r.shown,
        })
        .collect();
    bar_rows(&rows, &parts_legend(parts), width)
}

/// Bars beside their labels when the labels are short enough (at most 36 % of the width), else
/// each label on its own line above its bar (long names, narrow screens). The value is written
/// after the bar; the longest bar leaves room for the widest value.
fn bar_rows(rows: &[Row<'_>], legend_items: &[(String, Tone)], width: u32) -> Geometry {
    let mut shapes = Vec::new();
    let mut y = legend(&mut shapes, legend_items, 2, width);
    let longest = rows
        .iter()
        .map(|r| estimate(r.label, LABEL))
        .max()
        .unwrap_or(0);
    let value_w = rows
        .iter()
        .map(|r| estimate(r.shown, LABEL))
        .max()
        .unwrap_or(0)
        .min(width / 3)
        + 8;
    // Many rows on a wide chart: beside, labels cut at 40 % of the width (a chart of findings
    // twice as tall would push the next one to another page; the tables keep the full texts).
    let many = rows.len() > 6 && width >= 500;
    let beside = longest + 10 <= width * 36 / 100 || many;
    let (bar_x, row_h, bar_h) = if beside {
        ((longest + 10).clamp(36, width * 40 / 100), 22u32, 12u32)
    } else {
        (0, 30, 12)
    };
    let bar_max = width.saturating_sub(bar_x + value_w).max(24);
    let max: u128 = rows
        .iter()
        .map(|r| r.parts.iter().map(|p| u128::from(p.0)).sum::<u128>())
        .max()
        .unwrap_or(0)
        .max(1);
    y += 2;
    for r in rows {
        let bar_y = if beside {
            shapes.push(label(
                bar_x - 8,
                y + 15,
                LABEL,
                Anchor::End,
                Color::Text,
                bar_x - 8,
                r.label,
            ));
            y + 5
        } else {
            shapes.push(label(
                0,
                y + 11,
                LABEL,
                Anchor::Start,
                Color::Text,
                width,
                r.label,
            ));
            y + 15
        };
        // Parts end where their running total ends: no rounding drift, a one-unit gap between
        // two parts.
        let mut total: u128 = 0;
        let mut end = 0u32;
        let n_parts = r.parts.iter().filter(|p| p.0 > 0).count();
        let mut drawn = 0usize;
        for (value, color) in &r.parts {
            if *value == 0 {
                continue;
            }
            total += u128::from(*value);
            drawn += 1;
            let start = end;
            end = scale(total, max, bar_max).max(start + 1);
            let gap = u32::from(drawn < n_parts && end - start >= 3);
            shapes.push(Shape::Rect {
                x: bar_x + start,
                y: bar_y,
                width: end - start - gap,
                height: bar_h,
                radius: if n_parts == 1 { 2 } else { 0 },
                color: *color,
            });
        }
        shapes.push(label(
            bar_x + end + 5,
            bar_y + 10,
            LABEL,
            Anchor::Start,
            Color::Muted,
            width.saturating_sub(bar_x + end + 5),
            r.shown,
        ));
        y += row_h;
    }
    Geometry {
        width,
        height: y + 4,
        shapes,
    }
}

// ---------------------------------------------------------------------------------------------
// Share

/// One bar the whole width, a part per entry (a one-unit gap between parts), then a legend with
/// the share of each part (`HTTP 45.2%`).
fn share(parts: &[BarRow], width: u32) -> Geometry {
    let parts: Vec<&BarRow> = parts.iter().take(MAX_SERIES).collect();
    let mut shapes = Vec::new();
    let total: u128 = parts.iter().map(|p| u128::from(p.value)).sum::<u128>();
    let (top, bar_h) = (2u32, 14u32);
    let n = parts.iter().filter(|p| p.value > 0).count();
    let (mut sum, mut end, mut drawn) = (0u128, 0u32, 0usize);
    for p in &parts {
        if p.value == 0 {
            continue;
        }
        sum += u128::from(p.value);
        drawn += 1;
        let start = end;
        end = scale(sum, total, width).max(start + 1).min(width);
        let gap = u32::from(drawn < n && end - start >= 3);
        shapes.push(Shape::Rect {
            x: start,
            y: top,
            width: (end - start).saturating_sub(gap).max(1),
            height: bar_h,
            radius: 0,
            color: Color::of(p.tone),
        });
    }
    let items: Vec<(String, Tone)> = parts
        .iter()
        .map(|p| (format!("{} {}", p.label, p.shown), p.tone))
        .collect();
    let h = legend(&mut shapes, &items, top + bar_h + 8, width);
    Geometry {
        width,
        height: top + bar_h + 8 + h,
        shapes,
    }
}

// ---------------------------------------------------------------------------------------------
// Values over time

fn time_series(
    series: &[Series],
    start_s: i64,
    step_s: i64,
    unit: Unit,
    lang: Lang,
    width: u32,
) -> Geometry {
    let series: Vec<&Series> = series.iter().take(MAX_SERIES).collect();
    let points = series
        .iter()
        .map(|s| s.values.len().min(MAX_POINTS))
        .max()
        .unwrap_or(0);
    let mut shapes = Vec::new();
    let mut y = 2u32;
    // The date of the axis (or `UTC`) goes at the end of the first line of the legend when it
    // fits there, else under the graduations.
    let step_s = step_s.max(1);
    let end_s = start_s.saturating_add(step_s.saturating_mul(i64::from(count32(points).max(1))));
    let (from_ns, to_ns) = (start_s.saturating_mul(NS), end_s.saturating_mul(NS));
    let caption = time_ticks(from_ns.div_euclid(NS), to_ns.div_euclid(NS), width).1;
    let mut caption_drawn = false;
    if series.len() > 1 {
        let (height, drawn) = legend_with_caption(&mut shapes, &series, &caption, y, width);
        y += height;
        caption_drawn = drawn;
    }
    // Stacked total of each bucket.
    let totals: Vec<u128> = (0..points)
        .map(|i| {
            series
                .iter()
                .map(|s| u128::from(s.values.get(i).copied().unwrap_or(0)))
                .sum()
        })
        .collect();
    let max = u64::try_from(totals.iter().copied().max().unwrap_or(0)).unwrap_or(u64::MAX);
    let plot_h = 92;
    let (step, n) = nice_axis(max, unit, 4);
    let top_value = step.saturating_mul(u128::from(n));
    let labels: Vec<String> = (0..=n)
        .map(|k| tick_label(lang, step.saturating_mul(u128::from(k)), unit))
        .collect();
    let left = labels
        .iter()
        .map(|l| estimate(l, TICK))
        .max()
        .unwrap_or(0)
        .min(width / 4)
        + 8;
    let (x0, x1) = (left, width.saturating_sub(4).max(left + 1));
    let top = y + 6;
    let bottom = top + plot_h;
    for (index, text) in labels.iter().enumerate() {
        let k = count32(index);
        let gy = bottom - plot_h * k / n;
        shapes.push(Shape::Line {
            x1: x0,
            y1: gy,
            x2: x1,
            y2: gy,
            color: if k == 0 { Color::Axis } else { Color::Grid },
        });
        shapes.push(label(
            left - 6,
            gy + 4,
            TICK,
            Anchor::End,
            Color::Muted,
            left - 6,
            text,
        ));
    }
    stacked_columns(
        &mut shapes,
        &series,
        &totals,
        (x0, x1, bottom, plot_h),
        top_value,
    );
    let h = time_axis(
        &mut shapes,
        (x0, x1, bottom),
        (from_ns, to_ns),
        width,
        !caption_drawn,
    );
    Geometry {
        width,
        height: bottom + h,
        shapes,
    }
}

/// Legend of a time series with the date of its axis at the end of its first line when it fits
/// there. Returns the height of the legend and whether the date was drawn.
fn legend_with_caption(
    shapes: &mut Vec<Shape>,
    series: &[&Series],
    caption: &str,
    y: u32,
    width: u32,
) -> (u32, bool) {
    let items: Vec<(String, Tone)> = series.iter().map(|s| (s.label.clone(), s.tone)).collect();
    let legend = legend_box(shapes, &items, y, width);
    let caption_w = estimate(caption, TICK);
    let fits = legend.first_end + 24 + caption_w <= width;
    if fits {
        shapes.push(label(
            width,
            y + 11,
            TICK,
            Anchor::End,
            Color::Muted,
            caption_w,
            caption,
        ));
    }
    (legend.height, fits)
}

/// The stacked columns of a time series, one per bucket, between `x0` and `x1` above `bottom`.
fn stacked_columns(
    shapes: &mut Vec<Shape>,
    series: &[&Series],
    totals: &[u128],
    (x0, x1, bottom, plot_h): (u32, u32, u32, u32),
    top_value: u128,
) {
    let plot_w = x1 - x0;
    let nb = count32(totals.len()).max(1);
    for (index, total) in totals.iter().enumerate() {
        if *total == 0 {
            continue;
        }
        let i = count32(index);
        let bx0 = x0 + plot_w * i / nb;
        let bx1 = x0 + plot_w * (i + 1) / nb;
        let w = (bx1 - bx0).saturating_sub(u32::from(bx1 - bx0 >= 3)).max(1);
        let mut cum: u128 = 0;
        let mut prev = 0u32;
        for s in series {
            let v = u128::from(s.values.get(index).copied().unwrap_or(0));
            if v == 0 {
                continue;
            }
            cum += v;
            let h = scale(cum, top_value, plot_h).max(prev + u32::from(prev == 0));
            if h > prev {
                shapes.push(Shape::Rect {
                    x: bx0,
                    y: bottom - h,
                    width: w,
                    height: h - prev,
                    radius: 0,
                    color: Color::of(s.tone),
                });
            }
            prev = h;
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Instants

/// One row per item: its label (beside the track when short, above it otherwise), a light track,
/// and a mark per instant, ringed by the page colour so that close marks stay apart; a time axis
/// under the rows.
fn events(
    rows: &[EventRow],
    legend_parts: &[Part],
    from_ns: i64,
    to_ns: i64,
    width: u32,
) -> Geometry {
    let rows: Vec<&EventRow> = rows.iter().take(MAX_ROWS).collect();
    let mut shapes = Vec::new();
    let mut y = 2 + legend(&mut shapes, &parts_legend(legend_parts), 2, width);
    let longest = rows
        .iter()
        .map(|r| estimate(&r.label, LABEL))
        .max()
        .unwrap_or(0);
    // Beside the track on a wide chart (labels cut at 40 % of the width: the findings that follow
    // give their full titles), above it on a narrow one when they are long.
    let beside = longest + 12 <= width * 36 / 100 || width >= 500;
    let x0 = if beside {
        (longest + 12).clamp(36, width * 40 / 100)
    } else {
        8
    };
    let x1 = width.saturating_sub(8).max(x0 + 1);
    let plot_w = x1 - x0;
    let (from, to) = (from_ns.min(to_ns), from_ns.max(to_ns));
    let span = i128::from(to) - i128::from(from);
    for r in rows {
        let track_y = if beside {
            shapes.push(label(
                x0 - 10,
                y + 14,
                LABEL,
                Anchor::End,
                Color::Text,
                x0 - 10,
                &r.label,
            ));
            y + 10
        } else {
            shapes.push(label(
                0,
                y + 11,
                LABEL,
                Anchor::Start,
                Color::Text,
                width,
                &r.label,
            ));
            y + 22
        };
        shapes.push(Shape::Line {
            x1: x0,
            y1: track_y,
            x2: x1,
            y2: track_y,
            color: Color::Grid,
        });
        let mut xs: Vec<u32> = r
            .times_ns
            .iter()
            .take(MAX_EVENTS)
            .filter(|t| **t >= from && **t <= to)
            .map(|t| {
                if span <= 0 {
                    x0 + plot_w / 2
                } else {
                    let off = (i128::from(*t) - i128::from(from)) * i128::from(plot_w) / span;
                    x0 + u32::try_from(off.clamp(0, i128::from(plot_w))).unwrap_or(0)
                }
            })
            .collect();
        xs.sort_unstable();
        xs.dedup();
        let (mark, color) = (Mark::of(r.tone), Color::of(r.tone));
        for x in xs {
            shapes.push(Shape::Mark {
                cx: x,
                cy: track_y,
                r: 6,
                mark,
                color: Color::Surface,
            });
            shapes.push(Shape::Mark {
                cx: x,
                cy: track_y,
                r: 4,
                mark,
                color,
            });
        }
        y = track_y + 10;
    }
    let axis_y = y + 2;
    shapes.push(Shape::Line {
        x1: x0,
        y1: axis_y,
        x2: x1,
        y2: axis_y,
        color: Color::Axis,
    });
    let h = time_axis(&mut shapes, (x0, x1, axis_y), (from, to), width, true);
    Geometry {
        width,
        height: axis_y + h,
        shapes,
    }
}

#[cfg(test)]
mod tests;
