//! Tables: column widths from their content (identifiers, figures, addresses and times kept on one
//! line when the page allows it, the text columns taking the rest), header repeated at the top of
//! every page, a row moved whole to the next page when it fits there, split between pages only
//! when it is taller than a page (a long secret, a hostile text).

use super::font::FontId;
use super::layout::{BOTTOM, Flow, MAX_CUT, Op, TOP, baseline, color, count};
use super::wrap;
use crate::doc::{CellKind, Table};

const SIZE: f32 = 7.8;
const MONO_SIZE: f32 = 7.2;
const HEAD_SIZE: f32 = 7.2;
const PITCH: f32 = 9.8;
const PAD_X: f32 = 4.0;
const PAD_Y: f32 = 2.6;
/// Narrowest a text column gets when its words must be cut (inner width), unless its longest word
/// is narrower; and the narrowest a column that breaks anywhere gets (hashes, secrets, file names).
const MIN_TEXT: f32 = 44.0;
/// Text sizes tried for a table with many columns, largest first.
const SCALES: [f32; 4] = [1.0, 0.92, 0.84, SMALLEST];
const SMALLEST: f32 = 0.76;
/// Lines of a header cell; the last one ends with an ellipsis when cut.
const MAX_HEAD_LINES: usize = 3;
/// Lines of a body cell (a secret of 4,096 characters takes fewer in a narrow column); beyond, an
/// ellipsis: a hostile cell cannot fill hundreds of pages.
pub(crate) const MAX_CELL_LINES: usize = 240;
/// Lines of a caption.
const MAX_CAPTION_LINES: usize = 3;
/// Narrowest column (inner width) of a table too wide for the page, when the page allows it.
const MIN_COLUMN: f32 = 24.0;

/// Font and size of the cells of a column, at a scale of the table.
fn cell_font(kind: CellKind, scale: f32) -> (FontId, f32) {
    match kind {
        CellKind::Text | CellKind::Number => (FontId::Sans, SIZE * scale),
        CellKind::Mono | CellKind::Id | CellKind::Address | CellKind::Time => {
            (FontId::Mono, MONO_SIZE * scale)
        }
    }
}

/// Gives `spare` to the columns that lack width, the smallest needs first (max-min fairness): a
/// short column gets its whole width, the long ones share what is left evenly.
fn fill(widths: &mut [f32], lack: &[f32], spare: f32, eligible: impl Fn(usize) -> bool) {
    let mut order: Vec<usize> = (0..widths.len())
        .filter(|i| eligible(*i) && lack.get(*i).is_some_and(|l| *l > 0.0))
        .collect();
    order.sort_by(|a, b| {
        lack.get(*a)
            .partial_cmp(&lack.get(*b))
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    let mut spare = spare.max(0.0);
    let n = order.len();
    for (k, i) in order.into_iter().enumerate() {
        let share = spare / count(n - k);
        let give = lack.get(i).copied().unwrap_or(0.0).min(share);
        if let Some(w) = widths.get_mut(i) {
            *w += give;
        }
        spare -= give;
    }
}

/// Narrows the widest of `min` (the columns where `cut` holds) to their `floor`, the widest first,
/// until the columns sum to at most `inner`: only the longest words of the text columns are cut,
/// the others stay whole. The columns narrowed, or `None` when even the floors do
/// not fit.
fn cut_widest(
    min: &mut [f32],
    floor: &[f32],
    cut: impl Fn(usize) -> bool,
    inner: f32,
) -> Option<Vec<bool>> {
    let mut narrowed = vec![false; min.len()];
    let mut order: Vec<usize> = (0..min.len()).filter(|i| cut(*i)).collect();
    order.sort_by(|a, b| {
        min.get(*b)
            .partial_cmp(&min.get(*a))
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    // A hundredth short of `inner`: the sum of the narrowed widths must not exceed it by a rounding.
    let mut excess = min.iter().sum::<f32>() - (inner - 0.01);
    for i in order {
        if excess <= 0.0 {
            break;
        }
        if let (Some(m), Some(f)) = (min.get_mut(i), floor.get(i)) {
            // Down to its floor: the width it gives back is shared fairly with the other columns,
            // the shortest needs first, so that a column of short words is not squeezed for it.
            let give = *m - f.min(*m);
            *m -= give;
            excess -= give;
            if give > 0.0
                && let Some(n) = narrowed.get_mut(i)
            {
                *n = true;
            }
        }
    }
    (excess <= 0.0).then_some(narrowed)
}

/// Text scale, inner widths of the columns, and the text columns narrowed below their longest
/// word (where words are cut).
struct Plan {
    scale: f32,
    widths: Vec<f32>,
    narrowed: Vec<bool>,
}

/// Inner widths of the columns (padding excluded) for a table `width` wide, with its text at
/// `scale`; `None` when the pieces that never break do not fit side by side. The words of the text
/// columns stay whole, those columns widened at the expense of the ones that break anywhere
/// (hashes, secrets, file names); with `cut_words`, the longest words are cut when they cannot all
/// fit, down to [`MIN_TEXT`].
fn widths(
    flow: &Flow<'_>,
    t: &Table,
    heads: &[String],
    cells: &[Vec<String>],
    (width, scale): (f32, f32),
    cut_words: bool,
) -> Option<(Vec<f32>, Vec<bool>)> {
    let fonts = flow.fonts;
    let n = t.columns.len();
    let inner = width - 2.0 * PAD_X * count(n);
    let bold = fonts.get(FontId::Bold);
    let head_size = HEAD_SIZE * scale;
    let mut natural = Vec::with_capacity(n);
    let mut minimum = Vec::with_capacity(n);
    // The narrowest a text column gets when its longest words are cut.
    let mut floor = Vec::with_capacity(n);
    for (i, col) in t.columns.iter().enumerate() {
        let head = heads.get(i).map_or("", String::as_str);
        let (font, size) = cell_font(col.kind, scale);
        let face = fonts.get(font);
        let mut nat = bold.width(head, head_size);
        // A header breaks between its words only.
        let head_min = head
            .split(' ')
            .map(|w| bold.width(w, head_size))
            .fold(0.0, f32::max);
        let mut min = head_min;
        for row in cells {
            let cell = row.get(i).map_or("", String::as_str);
            nat = nat.max(face.width(cell, size));
            min = min.max(match col.kind {
                // Whole words, however long: cut only by `cut_widest`.
                CellKind::Text => cell
                    .split(' ')
                    .map(|w| face.width(w, size))
                    .fold(0.0, f32::max),
                CellKind::Mono => cell
                    .split(' ')
                    .map(|w| face.width(w, size).min(MIN_TEXT))
                    .fold(0.0, f32::max),
                _ => wrap::unbreakable_width(fonts, font, col.kind, cell, size),
            });
        }
        // A little slack: widths are sums of glyph advances.
        natural.push(nat + 0.5);
        minimum.push(min + 0.5);
        floor.push(head_min.max(MIN_TEXT.min(min)) + 0.5);
    }
    let is_text = |i: usize| t.columns.get(i).map(|c| c.kind) == Some(CellKind::Text);
    let mut narrowed = vec![false; n];
    if minimum.iter().sum::<f32>() > inner {
        if !cut_words {
            return None;
        }
        narrowed = cut_widest(&mut minimum, &floor, is_text, inner)?;
    }
    let flexible = |i: usize| {
        matches!(
            t.columns.get(i).map(|c| c.kind),
            Some(CellKind::Text | CellKind::Mono)
        )
    };
    let total_natural: f32 = natural.iter().sum();
    if total_natural <= inner {
        // Everything on one line: the spare width goes to the columns in proportion.
        let spare = inner - total_natural;
        return Some((
            natural
                .iter()
                .map(|w| w + spare * w / total_natural.max(1.0))
                .collect(),
            narrowed,
        ));
    }
    let lack: Vec<f32> = natural.iter().zip(&minimum).map(|(n, m)| n - m).collect();
    // Identifiers, figures, addresses and times whole, the text columns sharing the rest.
    let mut w: Vec<f32> = natural
        .iter()
        .zip(&minimum)
        .enumerate()
        .map(|(i, (nat, min))| if flexible(i) { *min } else { *nat })
        .collect();
    let fixed: f32 = w.iter().sum();
    if fixed <= inner {
        fill(&mut w, &lack, inner - fixed, flexible);
        return Some((w, narrowed));
    }
    // Then the pieces that never break (an address before its port, a date above its time).
    let total_min: f32 = minimum.iter().sum();
    if total_min <= inner {
        let mut w = minimum;
        fill(&mut w, &lack, inner - total_min, |_| true);
        return Some((w, narrowed));
    }
    None
}

/// Text scale and column widths of a table: the largest text whose unbreakable pieces and whole
/// words fit, then the text whose unbreakable pieces fit with the fewest columns of cut words (the
/// largest among those), or, for
/// a table too wide even at the smallest size, widths in proportion to the content where cells
/// break anywhere rather than overflow.
fn plan(flow: &Flow<'_>, t: &Table, heads: &[String], cells: &[Vec<String>], width: f32) -> Plan {
    // Smaller text before cut words, cut words before broken identifiers.
    for scale in SCALES {
        if let Some((widths, narrowed)) = widths(flow, t, heads, cells, (width, scale), false) {
            return Plan {
                scale,
                widths,
                narrowed,
            };
        }
    }
    let mut best: Option<Plan> = None;
    for scale in SCALES {
        if let Some((widths, narrowed)) = widths(flow, t, heads, cells, (width, scale), true) {
            let cut = |p: &[bool]| p.iter().filter(|c| **c).count();
            if best
                .as_ref()
                .is_none_or(|b| cut(&narrowed) < cut(&b.narrowed))
            {
                best = Some(Plan {
                    scale,
                    widths,
                    narrowed,
                });
            }
        }
    }
    if let Some(plan) = best {
        return plan;
    }
    let scale = SMALLEST;
    let n = t.columns.len();
    let inner = (width - 2.0 * PAD_X * count(n)).max(count(n));
    let natural: Vec<f32> = t
        .columns
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let (font, size) = cell_font(c.kind, scale);
            cells
                .iter()
                .map(|r| {
                    flow.fonts
                        .get(font)
                        .width(r.get(i).map_or("", String::as_str), size)
                })
                .fold(10.0, f32::max)
                .min(inner / 2.0)
        })
        .collect();
    // Every column gets a floor (when the page allows it), the rest in proportion to the content.
    let floor = MIN_COLUMN.min(inner / count(n.max(1)));
    let spare = inner - floor * count(n);
    let total: f32 = natural.iter().sum();
    Plan {
        scale,
        widths: natural
            .iter()
            .map(|w| floor + spare * w / total.max(1.0))
            .collect(),
        narrowed: vec![true; n],
    }
}

struct Layout {
    x: f32,
    widths: Vec<f32>,
    kinds: Vec<CellKind>,
    head: Vec<Vec<String>>,
    head_h: f32,
    /// Text scale of the table and the line pitch at that scale.
    scale: f32,
    pitch: f32,
}

impl Layout {
    fn col_x(&self, i: usize) -> f32 {
        self.x
            + self
                .widths
                .iter()
                .take(i)
                .map(|w| w + 2.0 * PAD_X)
                .sum::<f32>()
    }

    fn full_width(&self) -> f32 {
        self.widths.iter().map(|w| w + 2.0 * PAD_X).sum()
    }
}

fn draw_head(flow: &mut Flow<'_>, l: &Layout) {
    let top = flow.y;
    flow.push(Op::Fill {
        x: l.x,
        y: top,
        w: l.full_width(),
        h: l.head_h,
        radius: 0.0,
        color: color::SUBTLE,
    });
    for (i, lines) in l.head.iter().enumerate() {
        let x = l.col_x(i);
        let w = l.widths.get(i).copied().unwrap_or(0.0);
        let numeric = l.kinds.get(i) == Some(&CellKind::Number);
        let size = HEAD_SIZE * l.scale;
        for (j, line) in lines.iter().enumerate() {
            let y = baseline(top + PAD_Y + count(j) * l.pitch, l.pitch, size);
            let tx = if numeric {
                x + PAD_X + w - flow.fonts.get(FontId::Bold).width(line, size)
            } else {
                x + PAD_X
            };
            flow.text(tx, y, FontId::Bold, size, color::MUTED, line);
        }
    }
    flow.hline(l.x, l.x + l.full_width(), top + l.head_h, color::LINE, 0.6);
    flow.y = top + l.head_h;
}

/// Draws lines `from..to` of a row at the current position.
fn draw_row_part(flow: &mut Flow<'_>, l: &Layout, cells: &[Vec<String>], from: usize, to: usize) {
    let top = flow.y;
    for (i, lines) in cells.iter().enumerate() {
        let kind = l.kinds.get(i).copied().unwrap_or(CellKind::Text);
        let (font, size) = cell_font(kind, l.scale);
        let x = l.col_x(i);
        let w = l.widths.get(i).copied().unwrap_or(0.0);
        for (j, line) in lines.iter().enumerate().take(to).skip(from) {
            let y = baseline(top + PAD_Y + count(j - from) * l.pitch, l.pitch, size);
            let tx = if kind == CellKind::Number {
                x + PAD_X + w - flow.fonts.get(font).width(line, size)
            } else {
                x + PAD_X
            };
            flow.text(tx, y, font, size, color::FG, line);
        }
    }
    let h = count(to - from) * l.pitch + 2.0 * PAD_Y;
    flow.hline(l.x, l.x + l.full_width(), top + h, color::LINE, 0.5);
    flow.y = top + h;
}

/// Draws the rows, each moved whole to the next page when it fits there, split otherwise; the
/// header is repeated after every page break.
fn draw_rows(flow: &mut Flow<'_>, layout: &Layout, rows: &[Vec<Vec<String>>]) {
    let pitch = layout.pitch;
    let row_lines = |r: &Vec<Vec<String>>| r.iter().map(Vec::len).max().unwrap_or(1);
    let fresh = BOTTOM - TOP - layout.head_h;
    for row in rows {
        let total = row_lines(row);
        let mut from = 0;
        while from < total {
            let need = count(total - from) * pitch + 2.0 * PAD_Y;
            if need <= flow.room() + 0.01 {
                draw_row_part(flow, layout, row, from, total);
                break;
            }
            let fits = ((flow.room() - 2.0 * PAD_Y) / pitch).floor();
            if need <= fresh || fits < 2.0 {
                // Moved whole to the next page (or too little room left to start it here).
                flow.break_page();
                draw_head(flow, layout);
                if need <= fresh {
                    continue;
                }
            }
            let fits = ((flow.room() - 2.0 * PAD_Y) / pitch).floor().max(1.0);
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "a small positive count of lines, floored"
            )]
            let k = (fits as usize).min(total - from);
            draw_row_part(flow, layout, row, from, from + k);
            from += k;
            if from < total {
                flow.break_page();
                draw_head(flow, layout);
            }
        }
    }
}

/// Notes in [`Flow::cut`] the words of prose cut across lines, except those wider than half the
/// table (a long URI, a hostile run: no room beside the other columns), and the figures and
/// identifiers cut (hashes, secrets, file names, addresses and times have their own break points).
fn note_cut_words(
    flow: &mut Flow<'_>,
    (kinds, scale, inner): (&[CellKind], f32, f32),
    cells: &[Vec<String>],
    rows: &[Vec<Vec<String>>],
) {
    let fonts = flow.fonts;
    for (cells, lines) in cells.iter().zip(rows) {
        for ((kind, cell), lines) in kinds.iter().zip(cells).zip(lines) {
            if flow.cut.len() >= MAX_CUT {
                return;
            }
            match kind {
                CellKind::Text => {
                    let (font, size) = cell_font(*kind, scale);
                    let kept: Vec<&str> = lines.iter().flat_map(|l| l.split_whitespace()).collect();
                    for word in cell.split_whitespace() {
                        let short = fonts.get(font).width(word, size) <= inner / 2.0;
                        if short && !kept.contains(&word) && flow.cut.len() < MAX_CUT {
                            flow.cut.push(word.to_owned());
                        }
                    }
                }
                CellKind::Id | CellKind::Number if lines.len() > 1 => flow.cut.push(cell.clone()),
                _ => {}
            }
        }
    }
}

/// The cells of a table, one per column (a missing cell is empty, an extra one is dropped), their
/// characters missing from the fonts written `[U+XXXX]`.
fn covered_cells(flow: &Flow<'_>, t: &Table, kinds: &[CellKind]) -> Vec<Vec<String>> {
    t.rows
        .iter()
        .map(|row| {
            kinds
                .iter()
                .enumerate()
                .map(|(i, kind)| {
                    let (font, _) = cell_font(*kind, 1.0);
                    flow.fonts
                        .get(font)
                        .cover(row.get(i).map_or("", String::as_str))
                        .into_owned()
                })
                .collect()
        })
        .collect()
}

/// Lays out a table at `x`, `width` wide.
pub(crate) fn table(flow: &mut Flow<'_>, t: &Table, x: f32, width: f32) {
    let fonts = flow.fonts;
    if t.rows.is_empty() {
        if let Some(c) = &t.caption {
            flow.gap(4.0);
            flow.paragraph(x, width, (FontId::Bold, 8.5, 12.0), color::FG, c);
        }
        flow.paragraph(x, width, (FontId::Sans, 8.0, 11.0), color::FAINT, &t.empty);
        flow.gap(4.0);
        return;
    }
    let kinds: Vec<CellKind> = t.columns.iter().map(|c| c.kind).collect();
    let heads: Vec<String> = t
        .columns
        .iter()
        .map(|c| fonts.get(FontId::Bold).cover(&c.label).into_owned())
        .collect();
    let cells = covered_cells(flow, t, &kinds);
    let Plan { scale, widths, .. } = plan(flow, t, &heads, &cells, width);
    let pitch = PITCH * scale;
    let head: Vec<Vec<String>> = heads
        .iter()
        .zip(&widths)
        .map(|(h, w)| {
            let size = HEAD_SIZE * scale;
            let lines = wrap::text(fonts, FontId::Bold, h, size, *w);
            wrap::cap(fonts, FontId::Bold, lines, MAX_HEAD_LINES, size, *w)
        })
        .collect();
    let head_lines = head.iter().map(Vec::len).max().unwrap_or(1);
    let layout = Layout {
        x,
        widths,
        kinds,
        head,
        head_h: count(head_lines) * pitch + 2.0 * PAD_Y,
        scale,
        pitch,
    };
    let rows: Vec<Vec<Vec<String>>> = cells
        .iter()
        .map(|row| {
            row.iter()
                .enumerate()
                .map(|(i, cell)| {
                    let kind = layout.kinds.get(i).copied().unwrap_or(CellKind::Text);
                    let (font, size) = cell_font(kind, scale);
                    let w = layout.widths.get(i).copied().unwrap_or(0.0);
                    let lines = wrap::cell(fonts, font, kind, cell, size, w);
                    wrap::cap(fonts, font, lines, MAX_CELL_LINES, size, w)
                })
                .collect()
        })
        .collect();
    note_cut_words(
        flow,
        (&layout.kinds, scale, width - 2.0 * PAD_X),
        &cells,
        &rows,
    );
    let row_lines = |r: &Vec<Vec<String>>| r.iter().map(Vec::len).max().unwrap_or(1);

    // Caption, header and the first row together.
    let caption_lines = t.caption.as_ref().map(|c| {
        let covered = fonts.get(FontId::Bold).cover(c).into_owned();
        let lines = wrap::text(fonts, FontId::Bold, &covered, 8.5, width);
        wrap::cap(fonts, FontId::Bold, lines, MAX_CAPTION_LINES, 8.5, width)
            .into_iter()
            .map(|l| {
                vec![wrap::Span {
                    font: FontId::Bold,
                    text: l,
                }]
            })
            .collect::<Vec<_>>()
    });
    let caption_h = caption_lines
        .as_ref()
        .map_or(0.0, |l| count(l.len()) * 12.0 + 2.0);
    let first = rows.first().map_or(1, row_lines).min(4);
    flow.gap(4.0);
    flow.ensure(caption_h + layout.head_h + count(first) * pitch + 2.0 * PAD_Y);
    if let Some(lines) = &caption_lines {
        flow.lines(x, 8.5, 12.0, color::FG, lines);
        flow.y += 2.0;
    }
    draw_head(flow, &layout);
    draw_rows(flow, &layout, &rows);
    if let Some(m) = &t.more {
        flow.y += 2.0;
        flow.paragraph(x, width, (FontId::Sans, 7.5, 10.0), color::FAINT, m);
    }
    flow.gap(6.0);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doc::Column;
    use crate::pdf::font::Fonts;
    use crate::pdf::layout::{LEFT, WIDTH};

    fn texts(page: &[Op]) -> Vec<&str> {
        page.iter()
            .filter_map(|op| match op {
                Op::Text { text, .. } => Some(text.as_str()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn header_repeats_on_every_page_and_cells_stay_in_their_columns() {
        let fonts = Fonts::load().unwrap();
        let mut flow = Flow::new(&fonts);
        let t = Table {
            caption: Some("Evidence".to_owned()),
            columns: vec![
                Column::id("Frame"),
                Column::address("Source"),
                Column::time("Time"),
                Column::text("Details"),
            ],
            rows: (0..200)
                .map(|i| {
                    vec![
                        i.to_string(),
                        "[2001:db8::1234:5678]:44321".to_owned(),
                        "2026-11-08 14:03:12.123456".to_owned(),
                        format!("user-agent {}", "<script>\u{202e}".repeat(20)),
                    ]
                })
                .collect(),
            empty: "None".to_owned(),
            more: Some("200 of 4,000 shown.".to_owned()),
        };
        table(&mut flow, &t, LEFT, WIDTH);
        assert!(flow.pages.len() > 3);
        for page in &flow.pages {
            assert!(texts(page).contains(&"Frame"), "header on every page");
            for op in page {
                if let Op::Text {
                    x,
                    y,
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
                    assert!(*y < BOTTOM, "{text:?}");
                }
            }
        }
        // The long word of the details stays whole (narrower than the page), the address breaks
        // only before its port.
        let all: Vec<&str> = flow.pages.iter().flat_map(|p| texts(p)).collect();
        assert!(
            all.contains(&"[2001:db8::1234:5678]:44321")
                || (all.contains(&"[2001:db8::1234:5678]") && all.contains(&":44321")),
            "{all:?}"
        );
        assert_eq!(flow.cut, Vec::<String>::new());
        assert!(all.contains(&"200 of 4,000 shown."));
    }

    #[test]
    fn a_row_taller_than_a_page_is_split() {
        let fonts = Fonts::load().unwrap();
        let mut flow = Flow::new(&fonts);
        let t = Table {
            caption: None,
            columns: vec![Column::text("User"), Column::mono("Secret")],
            rows: vec![vec!["bob".to_owned(), "f".repeat(4096)]],
            empty: String::new(),
            more: None,
        };
        // Narrow: the secret takes many lines.
        table(&mut flow, &t, LEFT, 160.0);
        assert!(flow.pages.len() >= 2, "{} pages", flow.pages.len());
        let secret: usize = flow
            .pages
            .iter()
            .flat_map(|p| texts(p))
            .filter(|t| t.starts_with('f'))
            .map(str::len)
            .sum();
        assert_eq!(secret, 4096, "every character drawn once");
    }

    #[test]
    fn wide_tables_shrink_their_text_before_breaking_identifiers() {
        let fonts = Fonts::load().unwrap();
        let mut flow = Flow::new(&fonts);
        let mut columns = vec![
            Column::text("Protocol"),
            Column::text("Kind"),
            Column::text("State"),
            Column::address("Client"),
            Column::address("Server"),
            Column::text("User"),
            Column::text("Domain"),
            Column::mono("Secret"),
            Column::id("Flow"),
            Column::time("Time"),
            Column::number("Seen"),
        ];
        let row = vec![
            "TELNET".to_owned(),
            "Basic authentication".to_owned(),
            "Secret in clear".to_owned(),
            "[2001:db8::1:31]:49780".to_owned(),
            "192.168.100.200:8080".to_owned(),
            "anonymous".to_owned(),
            "WORKGROUP".to_owned(),
            "hidden".to_owned(),
            "16664".to_owned(),
            "2023-11-14 22:13:20".to_owned(),
            "296".to_owned(),
        ];
        let t = Table {
            caption: None,
            columns: columns.clone(),
            rows: vec![row.clone(); 3],
            empty: String::new(),
            more: None,
        };
        table(&mut flow, &t, LEFT, WIDTH);
        let all = texts(&flow.pages[0]);
        for whole in [
            "16664",
            "hidden",
            "Domain",
            "2023-11-14",
            "22:13:20",
            "[2001:db8::1:31]",
        ] {
            assert!(all.contains(&whole), "{whole} broken: {all:?}");
        }
        // Wider than any scale: still inside the page.
        columns.extend((0..12).map(|i| Column::id(format!("Id {i}"))));
        let t = Table {
            caption: None,
            rows: vec![
                row.into_iter()
                    .chain((0..12).map(|_| "123456789012".to_owned()))
                    .collect(),
            ],
            columns,
            empty: String::new(),
            more: None,
        };
        let mut flow = Flow::new(&fonts);
        table(&mut flow, &t, LEFT, WIDTH);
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
                assert!(x + w <= LEFT + WIDTH + 0.01, "{text:?}");
            }
        }
    }

    #[test]
    fn short_text_columns_keep_their_words() {
        let fonts = Fonts::load().unwrap();
        let mut flow = Flow::new(&fonts);
        let t = Table {
            caption: None,
            columns: vec![
                Column::mono("SHA-256"),
                Column::text("Subject"),
                Column::text("Issuer"),
                Column::time("Expires"),
            ],
            rows: vec![vec![
                "a".repeat(64),
                "intranet.example.test".to_owned(),
                "printer.example.test".to_owned(),
                "2033-01-01".to_owned(),
            ]],
            empty: String::new(),
            more: None,
        };
        table(&mut flow, &t, LEFT, WIDTH);
        let all = texts(&flow.pages[0]);
        assert!(all.contains(&"intranet.example.test"), "{all:?}");
        assert!(all.contains(&"printer.example.test"), "{all:?}");
    }

    /// A credentials table: the kind keeps its words whole, the hash column takes the lines; a
    /// word wider than the page is cut, alone (last resort).
    #[test]
    fn words_stay_whole_unless_wider_than_the_page() {
        let fonts = Fonts::load().unwrap();
        let mut flow = Flow::new(&fonts);
        let t = Table {
            caption: None,
            columns: vec![
                Column::id("Frame"),
                Column::address("Client"),
                Column::address("Server"),
                Column::text("Protocol"),
                Column::text("Kind"),
                Column::text("State"),
                Column::text("User"),
                Column::text("Domain"),
                Column::mono("Secret"),
            ],
            rows: vec![vec![
                "12345".to_owned(),
                "192.168.100.200:49152".to_owned(),
                "203.0.113.250:445".to_owned(),
                "SMB".to_owned(),
                "NTLMv2 authentication".to_owned(),
                "Hash to crack".to_owned(),
                "administrator".to_owned(),
                "WORKGROUP".to_owned(),
                format!("administrator::WORKGROUP:{}", "a1b2c3d4".repeat(24)),
            ]],
            empty: String::new(),
            more: None,
        };
        table(&mut flow, &t, LEFT, WIDTH);
        assert_eq!(flow.cut, Vec::<String>::new());
        let all = texts(&flow.pages[0]);
        for word in ["authentication", "administrator", "WORKGROUP"] {
            assert!(
                all.iter().any(|l| l.split(' ').any(|w| w == word)),
                "{word}: {all:?}"
            );
        }
        // A word wider than the page is cut: the words of the other columns stay whole, and a
        // long word narrower than the page too.
        let mut flow = Flow::new(&fonts);
        let mut wide = t.clone();
        if let Some(row) = wide.rows.first_mut() {
            row[6] = "w".repeat(200);
            row[7] = "a-rather-long-domain-name.example.test".to_owned();
        }
        table(&mut flow, &wide, LEFT, WIDTH);
        assert_eq!(flow.cut, Vec::<String>::new());
        let all = texts(&flow.pages[0]);
        for word in ["authentication", "a-rather-long-domain-name.example.test"] {
            assert!(
                all.iter().any(|l| l.split(' ').any(|w| w == word)),
                "{word}: {all:?}"
            );
        }
    }

    /// Found by the proptest of `pdf::tests::hostile`: a header and cells of thousands of characters
    /// in many columns. The header was taller than a page and repeated on each of thousands of pages.
    #[test]
    fn huge_headers_and_cells_stay_bounded() {
        let fonts = Fonts::load().unwrap();
        let mut flow = Flow::new(&fonts);
        let kinds = [
            CellKind::Text,
            CellKind::Mono,
            CellKind::Id,
            CellKind::Address,
            CellKind::Time,
            CellKind::Number,
        ];
        let t = Table {
            caption: Some("c".repeat(3000)),
            columns: (0..14)
                .map(|i| Column {
                    label: "h".repeat(3000),
                    kind: kinds[i % kinds.len()],
                })
                .collect(),
            rows: vec![vec!["x".repeat(3000); 16]; 8],
            empty: String::new(),
            more: Some("m".repeat(3000)),
        };
        table(&mut flow, &t, LEFT, WIDTH);
        let ops: usize = flow.pages.iter().map(Vec::len).sum();
        assert!(flow.pages.len() < 150, "{} pages", flow.pages.len());
        assert!(ops < 60_000, "{ops} operations");
        for page in &flow.pages {
            for op in page {
                if let Op::Text { y, .. } = op {
                    assert!(*y < BOTTOM, "text below the text box");
                }
            }
        }
    }

    #[test]
    fn empty_tables_show_their_caption_and_message() {
        let fonts = Fonts::load().unwrap();
        let mut flow = Flow::new(&fonts);
        let t = Table {
            caption: Some("Hosts".to_owned()),
            columns: vec![Column::text("Name")],
            rows: Vec::new(),
            empty: "Nothing observed.".to_owned(),
            more: None,
        };
        table(&mut flow, &t, LEFT, WIDTH);
        assert_eq!(texts(&flow.pages[0]), ["Hosts", "Nothing observed."]);
    }
}
