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
//! Readability rules (ADR-066): text at least [`MIN_SIZE`] units (7.2 pt in the PDF), the hues
//! of the application, one per protocol family, distinct for colour-blind readers and as greys
//! (black and white printing), the folded rest in light grey, one-colour rankings in a neutral
//! grey, severities with a mark shape of their own besides their colour, a legend for every chart
//! of several colours (never leaving an entry out), values written on the bars.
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

/// Sizes of the labels (bars, legends, rows) and of the graduations of a chart `width` units
/// wide: larger on a narrow chart, which the HTML report shows on a phone at about its size.
fn sizes(width: u32) -> (u32, u32) {
    if width < 500 { (12, 11) } else { (11, 10) }
}
/// Rows of a bar chart or of an event chart drawn at most (the model keeps 10).
pub const MAX_ROWS: usize = 24;
/// Series of a chart over time, parts of a stacked bar or of a share, at most.
pub const MAX_SERIES: usize = 8;
/// Buckets of a chart over time at most (the model keeps 120).
pub const MAX_POINTS: usize = 240;
/// Instants of an event row at most (the model keeps 10 proofs per finding).
pub const MAX_EVENTS: usize = 50;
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
    /// Hue of the palette (0 to 6).
    Series(u8),
    /// One-colour rankings (names, ports, countries).
    Neutral,
    /// The folded rest of a series or a share.
    Other,
    High,
    Medium,
    Low,
}

/// The hues, in the order and families of the application's palette (`ui/src/charts/palette.ts`):
/// HTTP blue, encrypted sessions teal, DNS amber, SMB violet, transport pink, network management
/// green, NetBIOS cyan. Their lightness is set for black and white printing: the five frequent
/// families and the grey of the rest are at least 22 apart in Rec. 601 luma, the grey of the
/// conversions to grey levels (62, 108, 157, 130, 84, and 215 for the rest). All pairs checked with
/// the palette validator: colour-blind separation at least 13.3, normal vision at least 15.7
/// (`OKLab` x 100), `OKLCH` lightness 0.43 to 0.78, chroma at least 0.10.
const SERIES: [(u8, u8, u8); 7] = [
    (0x05, 0x41, 0xc3), // blue
    (0x11, 0x93, 0x90), // teal
    (0xe9, 0x8a, 0x34), // amber
    (0x76, 0x73, 0xee), // violet
    (0x86, 0x37, 0x63), // pink
    (0x64, 0x71, 0x02), // green
    (0x6e, 0xbb, 0xe8), // cyan
];

impl Color {
    pub fn rgb(self) -> (u8, u8, u8) {
        match self {
            Self::Text => (0x18, 0x18, 0x1b),
            Self::Muted => (0x52, 0x52, 0x5b),
            Self::Neutral => (0x71, 0x71, 0x7a),
            Self::Grid => (0xe4, 0xe4, 0xe7),
            Self::Axis => (0xa1, 0xa1, 0xaa),
            Self::Surface => (0xff, 0xff, 0xff),
            Self::Series(i) => SERIES
                .get(usize::from(i) % SERIES.len())
                .copied()
                .unwrap_or((0, 0, 0)),
            Self::Other => (0xd7, 0xd7, 0xd9),
            // Severities: three greys apart in black and white (luma 69, 170, 139), and a mark
            // shape each.
            Self::High => (0xa7, 0x1b, 0x1b),
            Self::Medium => (0xf2, 0xa6, 0x00),
            Self::Low => (0x8a, 0x8a, 0x93),
        }
    }

    /// `#rrggbb`.
    pub fn hex(self) -> String {
        let (r, g, b) = self.rgb();
        format!("#{r:02x}{g:02x}{b:02x}")
    }

    fn of(tone: Tone) -> Self {
        match tone {
            Tone::Series(i) => Self::Series(i % 7),
            Tone::Neutral => Self::Neutral,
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
    /// `14:03`, or `11-08` at midnight: the day is read on the midnight graduation.
    DayMinutes,
    /// `2026-11-08`
    Date,
}

fn time_label(s: i64, f: TimeFormat) -> String {
    let t = text::timestamp(s.saturating_mul(1_000_000_000));
    let part = match f {
        TimeFormat::Seconds => t.get(11..19),
        TimeFormat::DayMinutes if s.rem_euclid(86_400) == 0 => t.get(5..10),
        TimeFormat::Minutes | TimeFormat::DayMinutes => t.get(11..16),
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
fn time_ticks(from_s: i64, to_s: i64, width: u32, size: u32) -> (Vec<(i64, String)>, String) {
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
        // Labels a gap apart, seven at most: graduations that read at a glance.
        let label_w = estimate(&time_label(from_s, format), size) + 12;
        let fits = u64::from((width / label_w.max(1)).min(7));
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

/// Draws a time axis under a plot whose instants `[from_ns, to_ns]` map to `x0`..`x1`, baseline
/// `y`, with the caption (date and UTC) starting at `caption_x` when given; returns its height.
fn time_axis(
    shapes: &mut Vec<Shape>,
    (x0, x1, y): (u32, u32, u32),
    (from_ns, to_ns): (i64, i64),
    box_width: u32,
    caption_x: Option<u32>,
) -> u32 {
    let plot_w = x1.saturating_sub(x0);
    let tick = sizes(box_width).1;
    let (from_s, to_s) = (from_ns.div_euclid(NS), to_ns.div_euclid(NS));
    let (ticks, caption) = time_ticks(from_s, to_s, plot_w, tick);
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
        let w = estimate(&text, tick);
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
            tick,
            Anchor::Middle,
            Color::Muted,
            w + 2,
            &text,
        ));
    }
    let Some(cx) = caption_x else {
        return 21;
    };
    shapes.push(label(
        cx,
        y + 31,
        tick,
        Anchor::Start,
        Color::Muted,
        box_width.saturating_sub(cx),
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
/// entry, in columns of the same width (the widest entry), on as many lines as the entries need:
/// a legend never leaves an entry out. Returns its height.
fn legend(shapes: &mut Vec<Shape>, items: &[(String, Tone)], y: u32, width: u32) -> u32 {
    legend_box(shapes, items, y, width).height
}

fn legend_box(shapes: &mut Vec<Shape>, items: &[(String, Tone)], y: u32, width: u32) -> LegendBox {
    // As many entries as the parts a chart draws (at most [`MAX_SERIES`]): callers give fewer
    // (series, parts, severities); the bound is for a hostile document.
    let items = items.get(..items.len().min(MAX_SERIES)).unwrap_or_default();
    if items.is_empty() {
        return LegendBox {
            height: 0,
            first_end: 0,
        };
    }
    let size = sizes(width).0;
    let line_h = size + 5;
    let widest = items
        .iter()
        .map(|(text, _)| estimate(text, size))
        .max()
        .unwrap_or(0);
    let column = (14 + widest + 18).clamp(48, width.max(48));
    let columns = (width / column).clamp(1, count32(items.len()));
    let mut first_end = 0u32;
    for (index, (text, tone)) in items.iter().enumerate() {
        let i = count32(index);
        let (x, line) = ((i % columns) * column, i / columns);
        let base = y + line * line_h + size;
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
        let room = column
            .saturating_sub(14 + 8)
            .min(width.saturating_sub(x + 14));
        shapes.push(label(
            x + 14,
            base,
            size,
            Anchor::Start,
            Color::Text,
            room,
            text,
        ));
        if line == 0 {
            first_end = x + 14 + estimate(text, size).min(room);
        }
    }
    let lines = count32(items.len()).div_ceil(columns);
    LegendBox {
        height: lines * line_h + 6,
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

/// Labels beside their bars (or tracks) when they are short enough (at most 36 % of the width), or
/// when a wide chart has more than ten rows (the findings: twice as tall, the chart would push
/// the next one to another page; their titles follow in full). The bar and the event charts of
/// the same rows take the same decision, so a label is cut the same way in both.
fn labels_beside(longest: u32, rows: usize, width: u32) -> bool {
    longest + 10 <= width * 36 / 100 || (rows > 10 && width >= 500)
}

/// Where the bars (or tracks) start when the labels stand beside them; a label ends 8 units
/// before, cut to the room left of that.
fn label_column(longest: u32, width: u32) -> u32 {
    (longest + 10).clamp(36, width * 40 / 100)
}

/// Bars beside their labels when the labels are short enough (at most 36 % of the width), else
/// each label on its own line above its bar (long names, narrow screens). The value is written
/// after the bar; the longest bar leaves room for the widest value.
fn bar_rows(rows: &[Row<'_>], legend_items: &[(String, Tone)], width: u32) -> Geometry {
    let size = sizes(width).0;
    let mut shapes = Vec::new();
    let mut y = legend(&mut shapes, legend_items, 2, width);
    let longest = rows
        .iter()
        .map(|r| estimate(r.label, size))
        .max()
        .unwrap_or(0);
    // Room for the widest value after the longest bar (its label starts 5 units after the bar).
    let value_w = rows
        .iter()
        .map(|r| estimate(r.shown, size))
        .max()
        .unwrap_or(0)
        .min(width * 2 / 5)
        + 10;
    let beside = labels_beside(longest, rows.len(), width);
    let (bar_x, row_h, bar_h) = if beside {
        (label_column(longest, width), 22u32, 12u32)
    } else {
        (0, size + 19, 12)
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
                size,
                Anchor::End,
                Color::Text,
                bar_x - 8,
                r.label,
            ));
            y + 5
        } else {
            shapes.push(label(
                0,
                y + size,
                size,
                Anchor::Start,
                Color::Text,
                width,
                r.label,
            ));
            y + size + 4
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
            size,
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
/// the share of each part (`HTTP 45.2%`), every part in it.
fn share(parts: &[BarRow], width: u32) -> Geometry {
    // Every part drawn is named in the legend (at most [`MAX_SERIES`]: the composer folds the
    // rest into « other »).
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
    let tick = sizes(width).1;
    let caption = time_ticks(from_ns.div_euclid(NS), to_ns.div_euclid(NS), width, tick).1;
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
        .map(|l| estimate(l, tick))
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
            tick,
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
        (!caption_drawn).then_some(x0),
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
    let tick = sizes(width).1;
    let caption_w = estimate(caption, tick);
    let fits = legend.first_end + 24 + caption_w <= width;
    if fits {
        shapes.push(label(
            width,
            y + 11,
            tick,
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
/// and a mark per instant, ringed by the page colour. Marks closer than a mark (or whose count
/// would touch the next one) are grouped: one mark at their mean, their number beside it. A time
/// axis under the rows.
fn events(
    rows: &[EventRow],
    legend_parts: &[Part],
    from_ns: i64,
    to_ns: i64,
    width: u32,
) -> Geometry {
    let (size, tick) = sizes(width);
    let rows: Vec<&EventRow> = rows.iter().take(MAX_ROWS).collect();
    let mut shapes = Vec::new();
    let mut y = 2 + legend(&mut shapes, &parts_legend(legend_parts), 2, width);
    let longest = rows
        .iter()
        .map(|r| estimate(&r.label, size))
        .max()
        .unwrap_or(0);
    let beside = labels_beside(longest, rows.len(), width);
    let x0 = if beside {
        label_column(longest, width)
    } else {
        8
    };
    let x1 = width.saturating_sub(8).max(x0 + 1);
    // Instants map inside the track: a mark at either end stays clear of the labels and of the
    // edge, and a two-digit count fits right of the last one.
    let (m0, m1) = event_domain(x0, x1, width, tick);
    let plot_w = m1 - m0;
    let (from, to) = (from_ns.min(to_ns), from_ns.max(to_ns));
    let span = i128::from(to) - i128::from(from);
    for r in rows {
        let track_y = if beside {
            shapes.push(label(
                x0 - 8,
                y + 14,
                size,
                Anchor::End,
                Color::Text,
                x0 - 8,
                &r.label,
            ));
            y + 10
        } else {
            shapes.push(label(
                0,
                y + size,
                size,
                Anchor::Start,
                Color::Text,
                width,
                &r.label,
            ));
            y + size + 11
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
                    m0 + plot_w / 2
                } else {
                    let off = (i128::from(*t) - i128::from(from)) * i128::from(plot_w) / span;
                    m0 + u32::try_from(off.clamp(0, i128::from(plot_w))).unwrap_or(0)
                }
            })
            .collect();
        xs.sort_unstable();
        event_marks(
            &mut shapes,
            &clusters(&xs, tick, width),
            track_y,
            r.tone,
            tick,
        );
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
    let h = time_axis(&mut shapes, (m0, m1, axis_y), (from, to), width, Some(x0));
    Geometry {
        width,
        height: axis_y + h,
        shapes,
    }
}

/// Units between the label column and the outer edge of a mark at the start of a track.
pub const EVENT_GAP: u32 = 4;
/// Half the side of the ringed mark of an instant.
const EVENT_MARK: u32 = 6;

/// The span of a track `x0..x1` where instants are placed: the start inset by a ringed mark and
/// [`EVENT_GAP`], the end by enough for a mark and a two-digit count before the edge of the box
/// (at least a mark and the gap).
fn event_domain(x0: u32, x1: u32, width: u32, tick: u32) -> (u32, u32) {
    let start = x0 + EVENT_MARK + EVENT_GAP;
    let count = 9 + estimate("10", tick) + 1;
    let end_room = count.saturating_sub(width.saturating_sub(x1));
    let end = x1.saturating_sub(end_room.max(EVENT_MARK + EVENT_GAP));
    if end > start {
        (start, end)
    } else {
        (x0, x1.max(x0 + 1))
    }
}

/// The marks of an event row on its track, ringed by the page colour, each group's number beside
/// its mark.
fn event_marks(shapes: &mut Vec<Shape>, groups: &[Cluster], track_y: u32, tone: Tone, tick: u32) {
    let (mark, color) = (Mark::of(tone), Color::of(tone));
    for g in groups {
        shapes.push(Shape::Mark {
            cx: g.x,
            cy: track_y,
            r: EVENT_MARK,
            mark,
            color: Color::Surface,
        });
        shapes.push(Shape::Mark {
            cx: g.x,
            cy: track_y,
            r: 4,
            mark,
            color,
        });
        if g.n > 1 {
            let text = g.n.to_string();
            let (x, anchor) = if g.left {
                (g.x - 9, Anchor::End)
            } else {
                (g.x + 9, Anchor::Start)
            };
            shapes.push(label(
                x,
                track_y + 4,
                tick,
                anchor,
                Color::Muted,
                estimate(&text, tick) + 1,
                &text,
            ));
        }
    }
}

/// Marks of an event row after grouping: position, number of instants, count written left of the
/// mark (at the right edge of the box).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Cluster {
    x: u32,
    n: u32,
    left: bool,
}

/// Groups sorted positions: an instant closer than a mark (10 units) to the first of a group joins
/// it, then two groups whose marks or counts would touch are merged, until none do. Each group is
/// drawn at the mean of its positions.
fn clusters(xs: &[u32], tick: u32, width: u32) -> Vec<Cluster> {
    let mut groups: Vec<(u64, u32, u32)> = Vec::new(); // (sum, count, first)
    for &x in xs {
        match groups.last_mut() {
            Some((sum, n, first)) if x.saturating_sub(*first) < 10 => {
                *sum += u64::from(x);
                *n += 1;
            }
            _ => groups.push((u64::from(x), 1, x)),
        }
    }
    let extent = |(sum, n, _): (u64, u32, u32)| {
        let x = u32::try_from(sum / u64::from(n.max(1))).unwrap_or(0);
        let w = if n > 1 {
            9 + estimate(&n.to_string(), tick)
        } else {
            6
        };
        let left = x + w > width;
        let (start, end) = if left {
            (x.saturating_sub(w), x + 6)
        } else {
            (x.saturating_sub(6), x + w)
        };
        (Cluster { x, n, left }, start, end)
    };
    loop {
        let touching = groups.windows(2).position(|pair| match pair {
            [a, b] => extent(*a).2 + 3 > extent(*b).1,
            _ => false,
        });
        let Some(i) = touching else { break };
        let (s2, n2, _) = groups.remove(i + 1);
        if let Some(g) = groups.get_mut(i) {
            g.0 += s2;
            g.1 += n2;
        }
    }
    groups.into_iter().map(|g| extent(g).0).collect()
}

#[cfg(test)]
mod tests;
