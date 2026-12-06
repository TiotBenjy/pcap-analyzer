//! Layout of the blocks of a [`Document`]: the same blocks, in the same order, as the HTML report,
//! with the sizes of its print style sheet.

use super::font::FontId;
use super::layout::{Flow, LEFT, Op, Rgb, WIDTH, baseline, color, count};
use super::table::table;
use super::wrap::{self, Line};
use crate::chart::{self, Anchor, Geometry, Shape};
use crate::doc::{Block, Chart, Document, FindingBlock};
use crate::model::Severity;

const BODY: (FontId, f32, f32) = (FontId::Sans, 9.0, 12.6);
const SMALL: (FontId, f32, f32) = (FontId::Sans, 8.5, 11.5);

/// Lays out the whole document.
pub(crate) fn document(flow: &mut Flow<'_>, doc: &Document) {
    header(flow, doc);
    for block in &doc.blocks {
        self::block(flow, block);
    }
}

fn header(flow: &mut Flow<'_>, doc: &Document) {
    flow.paragraph(
        LEFT,
        WIDTH,
        (FontId::Bold, 18.0, 22.0),
        color::FG,
        &doc.title,
    );
    flow.y += 2.0;
    flow.paragraph(
        LEFT,
        WIDTH,
        (FontId::Sans, 10.0, 13.5),
        color::MUTED,
        &doc.subtitle,
    );
    flow.y += 6.0;
    pairs(flow, &doc.header);
}

fn block(flow: &mut Flow<'_>, block: &Block) {
    match block {
        Block::Heading {
            level,
            text,
            anchor,
        } => heading(flow, *level, text, anchor.as_deref()),
        Block::Paragraph(t) => {
            flow.gap(2.0);
            flow.paragraph(LEFT, WIDTH, BODY, color::FG, t);
            flow.gap(2.0);
        }
        Block::Note(t) => {
            flow.gap(2.0);
            flow.paragraph(LEFT, WIDTH, SMALL, color::MUTED, t);
            flow.gap(2.0);
        }
        Block::Warning(t) => {
            flow.gap(4.0);
            flow.open_bar(LEFT, 2.5, color::MEDIUM);
            flow.y += 2.0;
            flow.paragraph(LEFT + 9.0, WIDTH - 9.0, SMALL, color::FG, t);
            flow.y += 2.0;
            flow.close_bar();
            flow.gap(4.0);
        }
        Block::List(items) => list(flow, items),
        Block::Stats(pairs) => stats(flow, pairs),
        Block::Pairs(p) => {
            flow.gap(2.0);
            pairs(flow, p);
            flow.gap(2.0);
        }
        Block::Table(t) => table(flow, t, LEFT, WIDTH),
        Block::Chart(c) => chart(flow, c),
        Block::Finding(f) => finding(flow, f),
        Block::Contents(entries) => contents(flow, entries),
    }
}

fn heading(flow: &mut Flow<'_>, level: u8, text: &str, anchor: Option<&str>) {
    let (size, leading, before, after) = match level {
        1 => (13.0, 16.5, 14.0, 6.0),
        2 => (11.0, 14.0, 10.0, 3.0),
        _ => (9.5, 12.5, 6.0, 2.0),
    };
    let covered = flow.fonts.get(FontId::Bold).cover(text).into_owned();
    let lines = wrap::runs(flow.fonts, &[(FontId::Bold, covered.clone())], size, WIDTH);
    let h = count(lines.len()) * leading;
    flow.gap(before);
    // A heading never ends a page: kept with a few lines of what follows.
    flow.ensure(h + after + 48.0);
    if let Some(a) = anchor {
        flow.anchor(a);
        if level == 1 {
            flow.outline.push((covered, a.to_owned()));
        }
    }
    flow.lines(LEFT, size, leading, color::FG, &lines);
    if level == 1 {
        flow.y += 3.0;
        flow.hline(LEFT, LEFT + WIDTH, flow.y, color::LINE, 0.75);
    }
    flow.y += after;
}

fn list(flow: &mut Flow<'_>, items: &[String]) {
    let (font, size, leading) = BODY;
    flow.gap(2.0);
    for item in items {
        let covered = flow.fonts.get(font).cover(item).into_owned();
        let lines = wrap::runs(flow.fonts, &[(font, covered)], size, WIDTH - 12.0);
        flow.ensure(leading * count(lines.len().min(2)));
        let top = flow.y;
        flow.text(
            LEFT + 2.0,
            baseline(top, leading, size),
            FontId::Sans,
            size,
            color::MUTED,
            "\u{2022}",
        );
        flow.lines(LEFT + 12.0, size, leading, color::FG, &lines);
        flow.y += 1.5;
    }
    flow.gap(2.0);
}

/// Label and value pairs in two columns (header of the document, details).
fn pairs(flow: &mut Flow<'_>, pairs: &[(String, String)]) {
    let (font, size, leading) = (FontId::Sans, 8.5, 11.5);
    let face = flow.fonts.get(font);
    let labels: Vec<String> = pairs
        .iter()
        .map(|(k, _)| face.cover(k).into_owned())
        .collect();
    let widest = labels
        .iter()
        .map(|k| face.width(k, size))
        .fold(0.0, f32::max);
    let key_w = (widest + 14.0).min(WIDTH * 0.32);
    for ((_, value), label) in pairs.iter().zip(&labels) {
        let key_lines = wrap::text(flow.fonts, font, label, size, key_w - 12.0);
        let key_lines = wrap::cap(flow.fonts, font, key_lines, 4, size, key_w - 12.0);
        let value_lines = wrap::runs(
            flow.fonts,
            &[(font, face.cover(value).into_owned())],
            size,
            WIDTH - key_w,
        );
        let n = key_lines.len().max(value_lines.len());
        flow.ensure(count(n.min(3)) * leading);
        let top = flow.y;
        for (j, k) in key_lines.iter().enumerate() {
            let y = baseline(top + count(j) * leading, leading, size);
            flow.text(LEFT, y, font, size, color::MUTED, k);
        }
        flow.lines(LEFT + key_w, size, leading, color::FG, &value_lines);
        flow.y = flow.y.max(top + count(key_lines.len()) * leading);
    }
}

/// Figures shown large, in boxes: six on a row on A4.
fn stats(flow: &mut Flow<'_>, pairs: &[(String, String)]) {
    if pairs.is_empty() {
        return;
    }
    let gap = 5.0;
    let per_row = pairs.len().min(6);
    let box_w = (WIDTH - gap * count(per_row - 1)) / count(per_row);
    let (label_size, value_size) = (7.5, 12.0);
    flow.gap(6.0);
    for chunk in pairs.chunks(per_row) {
        let cells: Vec<(Vec<String>, String)> = chunk
            .iter()
            .map(|(k, v)| {
                let k = flow.fonts.get(FontId::Sans).cover(k).into_owned();
                let v = flow.fonts.get(FontId::Bold).cover(v).into_owned();
                let label = wrap::text(flow.fonts, FontId::Sans, &k, label_size, box_w - 12.0);
                let label = wrap::cap(flow.fonts, FontId::Sans, label, 2, label_size, box_w - 12.0);
                let value = wrap::truncate(flow.fonts, FontId::Bold, &v, value_size, box_w - 12.0);
                (label, value)
            })
            .collect();
        let label_lines = cells.iter().map(|c| c.0.len()).max().unwrap_or(1);
        let h = 8.0 + count(label_lines) * 10.0 + 16.0;
        flow.ensure(h);
        let top = flow.y;
        for (i, (label, value)) in cells.iter().enumerate() {
            let x = LEFT + count(i) * (box_w + gap);
            flow.push(Op::Frame {
                x,
                y: top,
                w: box_w,
                h,
                radius: 4.0,
                color: color::LINE,
                width: 0.75,
            });
            for (j, l) in label.iter().enumerate() {
                let y = baseline(top + 5.0 + count(j) * 10.0, 10.0, label_size);
                flow.text(x + 6.0, y, FontId::Sans, label_size, color::MUTED, l);
            }
            let y = baseline(top + 6.0 + count(label_lines) * 10.0, 16.0, value_size);
            flow.text(x + 6.0, y, FontId::Bold, value_size, color::FG, value);
        }
        flow.y = top + h + gap;
    }
    flow.gap(2.0);
}

fn contents(flow: &mut Flow<'_>, entries: &[(String, String)]) {
    let (size, leading) = (9.0, 14.0);
    let face = flow.fonts.get(FontId::Sans);
    flow.gap(2.0);
    for (anchor, label) in entries {
        let label = face.cover(label).into_owned();
        let label = wrap::truncate(flow.fonts, FontId::Sans, &label, size, WIDTH - 40.0);
        flow.ensure(leading);
        let top = flow.y;
        let y = baseline(top, leading, size);
        flow.text(LEFT, y, FontId::Sans, size, color::ACCENT, &label);
        flow.push(Op::PageRef {
            right: LEFT + WIDTH,
            y,
            size,
            color: color::MUTED,
            anchor: anchor.clone(),
        });
        flow.push(Op::Link {
            x: LEFT,
            y: top,
            w: WIDTH,
            h: leading,
            anchor: anchor.clone(),
        });
        flow.y += leading;
    }
    flow.gap(4.0);
}

fn chart(flow: &mut Flow<'_>, c: &Chart) {
    let (title, geometry) = match c {
        Chart::Bars { title, rows } => (title, chart::bars(rows)),
        Chart::Series {
            title,
            values,
            max_label,
            start_label,
            end_label,
        } => (
            title,
            chart::series(values, max_label, start_label, end_label),
        ),
    };
    let scale = WIDTH / count(usize::try_from(geometry.width).unwrap_or(1).max(1));
    let h = count(usize::try_from(geometry.height).unwrap_or(0)) * scale;
    let caption = flow.fonts.get(FontId::Bold).cover(title).into_owned();
    let lines = wrap::runs(flow.fonts, &[(FontId::Bold, caption)], 8.5, WIDTH);
    flow.gap(6.0);
    flow.ensure(count(lines.len()) * 12.0 + 3.0 + h);
    flow.lines(LEFT, 8.5, 12.0, color::FG, &lines);
    flow.y += 3.0;
    draw_geometry(flow, &geometry, LEFT, flow.y, scale);
    flow.y += h;
    flow.gap(6.0);
}

fn rgb(c: chart::Color) -> Rgb {
    let (r, g, b) = c.rgb();
    Rgb(r, g, b)
}

fn units(v: u32) -> f32 {
    count(usize::try_from(v).unwrap_or(usize::MAX))
}

/// Draws a chart from its geometry, scaled into the text box. Labels are cut to the room they
/// have (the chart box is narrower in points than in pixels).
fn draw_geometry(flow: &mut Flow<'_>, g: &Geometry, x0: f32, y0: f32, scale: f32) {
    let width = units(g.width) * scale;
    for shape in &g.shapes {
        match shape {
            Shape::Text {
                x,
                y,
                size,
                anchor,
                color: c,
                text,
            } => {
                let size = units(*size) * scale;
                let x = units(*x) * scale;
                let covered = flow.fonts.get(FontId::Sans).cover(text).into_owned();
                let room = match anchor {
                    Anchor::Start => width - x,
                    Anchor::End => x,
                };
                let text = wrap::truncate(flow.fonts, FontId::Sans, &covered, size, room - 1.0);
                let w = flow.fonts.get(FontId::Sans).width(&text, size);
                // Never outside the box of the chart, whatever the geometry.
                let tx = match anchor {
                    Anchor::Start => x0 + x,
                    Anchor::End => x0 + x - w,
                }
                .clamp(x0, (x0 + width - w).max(x0));
                flow.text(
                    tx,
                    y0 + units(*y) * scale,
                    FontId::Sans,
                    size,
                    rgb(*c),
                    &text,
                );
            }
            Shape::Rect {
                x,
                y,
                width,
                height,
                radius,
                color: c,
            } => {
                if *width == 0 || *height == 0 {
                    continue;
                }
                flow.push(Op::Fill {
                    x: x0 + units(*x) * scale,
                    y: y0 + units(*y) * scale,
                    w: units(*width) * scale,
                    h: units(*height) * scale,
                    radius: units(*radius) * scale,
                    color: rgb(*c),
                });
            }
            Shape::Line {
                x1,
                y1,
                x2,
                y2,
                color: c,
            } => flow.push(Op::Line {
                x1: x0 + units(*x1) * scale,
                y1: y0 + units(*y1) * scale,
                x2: x0 + units(*x2) * scale,
                y2: y0 + units(*y2) * scale,
                color: rgb(*c),
                width: 0.75,
            }),
        }
    }
}

fn severity_color(s: Severity) -> Rgb {
    match s {
        Severity::High => color::HIGH,
        Severity::Medium => color::MEDIUM,
        Severity::Low => color::LOW,
    }
}

/// Lines of the head of a finding (title beside the badge, then the total) and their x.
struct Head {
    badge: String,
    badge_w: f32,
    title: Vec<Line>,
    total: String,
    total_inline: bool,
}

const TITLE: f32 = 10.0;
const TITLE_LEAD: f32 = 13.5;
const BADGE: f32 = 7.5;

fn head(flow: &Flow<'_>, f: &FindingBlock, width: f32) -> Head {
    let fonts = flow.fonts;
    let badge = fonts
        .get(FontId::Bold)
        .cover(&f.severity_label)
        .into_owned();
    // A badge is a word: never more than a fifth of the line.
    let badge = wrap::truncate(fonts, FontId::Bold, &badge, BADGE, width / 5.0);
    let badge_w = fonts.get(FontId::Bold).width(&badge, BADGE) + 10.0;
    let title_w = width - badge_w - 8.0;
    let covered = fonts.get(FontId::Bold).cover(&f.title).into_owned();
    let title = wrap::text(fonts, FontId::Bold, &covered, TITLE, title_w);
    let title: Vec<Line> = wrap::cap(fonts, FontId::Bold, title, 4, TITLE, title_w)
        .into_iter()
        .map(|t| {
            vec![wrap::Span {
                font: FontId::Bold,
                text: t,
            }]
        })
        .collect();
    let total = fonts.get(FontId::Sans).cover(&f.total).into_owned();
    let last_w = title
        .last()
        .map_or(0.0, |l| wrap::line_width(fonts, l, TITLE));
    let total_inline = last_w + 10.0 + fonts.get(FontId::Sans).width(&total, 8.5) <= title_w;
    Head {
        badge,
        badge_w,
        title,
        total,
        total_inline,
    }
}

impl Head {
    fn height(&self) -> f32 {
        let lines = self.title.len() + usize::from(!self.total_inline);
        count(lines) * TITLE_LEAD
    }
}

fn draw_head(flow: &mut Flow<'_>, h: &Head, x: f32, sev: Rgb) {
    let top = flow.y;
    flow.push(Op::Frame {
        x,
        y: top + 1.5,
        w: h.badge_w,
        h: TITLE_LEAD - 3.0,
        radius: 2.5,
        color: sev,
        width: 0.75,
    });
    flow.text(
        x + 5.0,
        baseline(top, TITLE_LEAD, BADGE),
        FontId::Bold,
        BADGE,
        sev,
        &h.badge,
    );
    let tx = x + h.badge_w + 8.0;
    for (j, line) in h.title.iter().enumerate() {
        let y = baseline(top + count(j) * TITLE_LEAD, TITLE_LEAD, TITLE);
        flow.spans(tx, y, TITLE, color::FG, line);
    }
    let last = h.title.len().saturating_sub(1);
    let (total_x, total_line) = if h.total_inline {
        let w = h
            .title
            .last()
            .map_or(0.0, |l| wrap::line_width(flow.fonts, l, TITLE));
        (tx + w + 10.0, last)
    } else {
        (tx, h.title.len())
    };
    let y = baseline(top + count(total_line) * TITLE_LEAD, TITLE_LEAD, 8.5);
    flow.text(total_x, y, FontId::Sans, 8.5, color::MUTED, &h.total);
    flow.y = top + h.height();
}

fn finding(flow: &mut Flow<'_>, f: &FindingBlock) {
    let sev = severity_color(f.severity);
    let x = LEFT + 10.0;
    let width = WIDTH - 10.0;
    let head = head(flow, f, width);
    let (font, size, leading) = BODY;
    let explanation = wrap::runs(
        flow.fonts,
        &[(
            font,
            flow.fonts.get(font).cover(&f.explanation).into_owned(),
        )],
        size,
        width,
    );
    let compact = f.evidence.is_none() && f.recommendation.is_none();
    let body_h = head.height() + 2.0 + count(explanation.len()) * leading;
    flow.gap(if compact { 4.0 } else { 8.0 });
    if compact {
        // Never split (summary).
        flow.ensure(body_h + 6.0);
    } else {
        flow.ensure(head.height() + 2.0 + count(explanation.len().min(3)) * leading + 6.0);
    }
    flow.open_bar(LEFT, 3.0, sev);
    flow.y += 3.0;
    draw_head(flow, &head, x, sev);
    flow.y += 2.0;
    flow.lines(x, size, leading, color::FG, &explanation);
    if let Some((label, text)) = &f.recommendation {
        let runs = [
            (
                FontId::Bold,
                flow.fonts.get(FontId::Bold).cover(label).into_owned(),
            ),
            (
                FontId::Sans,
                format!(" {}", flow.fonts.get(FontId::Sans).cover(text)),
            ),
        ];
        let lines = wrap::runs(flow.fonts, &runs, 8.5, width);
        flow.y += 3.0;
        flow.lines(x, 8.5, 11.5, color::FG, &lines);
    }
    if let Some(t) = &f.evidence {
        table(flow, t, x, width);
    }
    flow.y += 3.0;
    flow.close_bar();
    flow.gap(if compact { 2.0 } else { 6.0 });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pdf::font::Fonts;
    use crate::pdf::layout::{BOTTOM, TOP};

    fn finding_block(evidence: bool) -> FindingBlock {
        FindingBlock {
            severity: Severity::High,
            severity_label: "High".to_owned(),
            title: "Credentials sent in clear text".to_owned(),
            explanation: "A password crossed the network without encryption. ".repeat(3),
            recommendation: evidence.then(|| ("Recommendation:".to_owned(), "Use TLS.".to_owned())),
            total: "3 flows".to_owned(),
            evidence: None,
        }
    }

    #[test]
    fn compact_findings_are_never_split() {
        let fonts = Fonts::load().unwrap();
        let mut flow = Flow::new(&fonts);
        for _ in 0..40 {
            finding(&mut flow, &finding_block(false));
        }
        assert!(flow.pages.len() > 1);
        for page in &flow.pages {
            // Each bar segment holds a whole finding: one badge per bar.
            let bars = page
                .iter()
                .filter(|op| matches!(op, Op::Fill { color, .. } if *color == color::HIGH))
                .count();
            let badges = page
                .iter()
                .filter(|op| matches!(op, Op::Text { text, .. } if text == "High"))
                .count();
            assert_eq!(bars, badges);
        }
    }

    #[test]
    fn headings_record_their_anchor_and_stay_with_the_next_lines() {
        let fonts = Fonts::load().unwrap();
        let mut flow = Flow::new(&fonts);
        flow.y = BOTTOM - 30.0;
        heading(&mut flow, 1, "Appendix", Some("appendix"));
        assert_eq!(flow.pages.len(), 2, "moved to the next page");
        assert_eq!(flow.anchors.get("appendix"), Some(&(1, TOP)));
        assert_eq!(
            flow.outline,
            [("Appendix".to_owned(), "appendix".to_owned())]
        );
    }

    #[test]
    fn right_aligned_labels_never_cross_the_left_edge() {
        let fonts = Fonts::load().unwrap();
        let mut flow = Flow::new(&fonts);
        let g = Geometry {
            width: 640,
            height: 40,
            shapes: vec![
                Shape::Text {
                    x: 2,
                    y: 20,
                    size: 12,
                    anchor: Anchor::End,
                    color: chart::Color::Text,
                    text: "a label much wider than its room".to_owned(),
                },
                Shape::Text {
                    x: 640,
                    y: 30,
                    size: 12,
                    anchor: Anchor::Start,
                    color: chart::Color::Text,
                    text: "beyond the right edge".to_owned(),
                },
            ],
        };
        let top = flow.y;
        draw_geometry(&mut flow, &g, LEFT, top, WIDTH / 640.0);
        for op in &flow.pages[0] {
            if let Op::Text {
                x,
                font,
                size,
                text,
                ..
            } = op
            {
                let w = fonts.get(*font).width(text, *size);
                assert!(
                    *x >= LEFT && x + w <= LEFT + WIDTH + 0.01,
                    "{text:?} at {x}"
                );
            }
        }
    }

    #[test]
    fn charts_stay_in_the_text_box() {
        let fonts = Fonts::load().unwrap();
        let mut flow = Flow::new(&fonts);
        let rows = vec![
            ("W".repeat(24), 100, "100 GiB (99.9%)".repeat(4)),
            ("x".to_owned(), 0, "0 B".to_owned()),
        ];
        chart(
            &mut flow,
            &Chart::Bars {
                title: "Protocols".to_owned(),
                rows,
            },
        );
        for op in &flow.pages[0] {
            if let Op::Text {
                x,
                font,
                size,
                text,
                ..
            } = op
            {
                let w = fonts.get(*font).width(text, *size);
                assert!(
                    *x >= LEFT - 0.01 && x + w <= LEFT + WIDTH + 0.01,
                    "{text:?}"
                );
            }
        }
    }
}
