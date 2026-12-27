//! Native PDF rendering of a [`Document`] (P5.19, ADR-046), with krilla: the same document as the
//! HTML report, laid out on A4 pages.
//!
//! - Fonts embedded as subsets (IBM Plex Sans and Mono, [`font`]); text drawn glyph by glyph with a
//!   `ToUnicode` map, so it can be selected, searched and copied.
//! - Running header (title, session) from the second page, footer with the generator and the page
//!   number; tables whose header repeats on each page; charts drawn as vector paths from the
//!   geometry shared with the SVG of the HTML report ([`crate::chart`]).
//! - Table of contents with internal links and page numbers, bookmarks for the sections.
//! - Metadata: the title of the report and its language only (no capture data, not even the
//!   session name).
//! - Nothing active: no JavaScript, no action other than internal links, no attachment, no
//!   form, no external link. Capture texts are only ever drawn as text; invisible characters were
//!   already made visible by [`crate::compose`].

mod blocks;
pub(crate) mod font;
mod layout;
mod table;
mod wrap;

use krilla::annotation::{Annotation, LinkAnnotation, Target};
use krilla::color::rgb;
use krilla::destination::{Destination, XyzDestination};
use krilla::geom::{PathBuilder, Point, Rect};
use krilla::metadata::Metadata;
use krilla::num::NormalizedF32;
use krilla::outline::{Outline, OutlineNode};
use krilla::page::PageSettings;
use krilla::paint::{Fill, FillRule, Stroke};
use krilla::surface::Surface;
use krilla::{Document as PdfDocument, SerializeSettings};

use self::font::{FontId, Fonts};
use self::layout::{BOTTOM, Flow, LEFT, Op, PAGE_H, PAGE_W, RIGHT, Rgb, TOP, WIDTH, color};
use crate::doc::Document;
use crate::i18n;

#[derive(Debug, thiserror::Error)]
pub enum PdfError {
    #[error("the embedded fonts cannot be read")]
    Fonts,
    #[error("cannot write the PDF: {0}")]
    Write(String),
}

/// Renders the document as a PDF file.
pub fn render(doc: &Document) -> Result<Vec<u8>, PdfError> {
    let fonts = Fonts::load().ok_or(PdfError::Fonts)?;
    let mut flow = Flow::new(&fonts);
    blocks::document(&mut flow, doc);
    write(doc, &fonts, &flow)
}

/// Words of table cells cut across lines in the PDF of the document (prose, figures and
/// identifiers; hashes, secrets and file names break anywhere and are not listed).
pub fn cut_words(doc: &Document) -> Result<Vec<String>, PdfError> {
    let fonts = Fonts::load().ok_or(PdfError::Fonts)?;
    let mut flow = Flow::new(&fonts);
    blocks::document(&mut flow, doc);
    Ok(flow.cut)
}

fn paint(c: Rgb) -> krilla::paint::Paint {
    rgb::Color::new(c.0, c.1, c.2).into()
}

fn fill(s: &mut Surface<'_>, c: Rgb) {
    s.set_stroke(None);
    s.set_fill(Some(Fill {
        paint: paint(c),
        opacity: NormalizedF32::ONE,
        rule: FillRule::NonZero,
    }));
}

fn stroke(s: &mut Surface<'_>, c: Rgb, width: f32) {
    s.set_fill(None);
    s.set_stroke(Some(Stroke {
        paint: paint(c),
        width,
        ..Stroke::default()
    }));
}

/// A rectangle, corners rounded by `radius`.
fn rect_path(
    left: f32,
    top: f32,
    width: f32,
    height: f32,
    radius: f32,
) -> Option<krilla::geom::Path> {
    let mut pb = PathBuilder::new();
    let radius = radius.min(width / 2.0).min(height / 2.0).max(0.0);
    let (right, bottom) = (left + width, top + height);
    if radius <= 0.0 {
        pb.push_rect(Rect::from_xywh(left, top, width, height)?);
    } else {
        // Quarter circles as cubic curves.
        let r = radius;
        let kappa = 0.552_284_8 * r;
        pb.move_to(left + r, top);
        pb.line_to(right - r, top);
        pb.cubic_to(
            right - r + kappa,
            top,
            right,
            top + r - kappa,
            right,
            top + r,
        );
        pb.line_to(right, bottom - r);
        pb.cubic_to(
            right,
            bottom - r + kappa,
            right - r + kappa,
            bottom,
            right - r,
            bottom,
        );
        pb.line_to(left + r, bottom);
        pb.cubic_to(
            left + r - kappa,
            bottom,
            left,
            bottom - r + kappa,
            left,
            bottom - r,
        );
        pb.line_to(left, top + r);
        pb.cubic_to(left, top + r - kappa, left + r - kappa, top, left + r, top);
        pb.close();
    }
    pb.finish()
}

fn text(surface: &mut Surface<'_>, fonts: &Fonts, at: (f32, f32, FontId, f32, Rgb), content: &str) {
    let (x, y, font, size, rgb) = at;
    if content.is_empty() {
        return;
    }
    let face = fonts.get(font);
    fill(surface, rgb);
    surface.draw_glyphs(
        Point::from_xy(x, y),
        &face.glyphs(content),
        face.font.clone(),
        content,
        size,
        false,
    );
}

fn draw(s: &mut Surface<'_>, fonts: &Fonts, flow: &Flow<'_>, op: &Op) {
    match op {
        Op::Text {
            x,
            y,
            font,
            size,
            color,
            text: t,
        } => text(s, fonts, (*x, *y, *font, *size, *color), t),
        Op::Fill {
            x,
            y,
            w,
            h,
            radius,
            color,
        } => {
            if let Some(p) = rect_path(*x, *y, *w, *h, *radius) {
                fill(s, *color);
                s.draw_path(&p);
            }
        }
        Op::Frame {
            x,
            y,
            w,
            h,
            radius,
            color,
            width,
        } => {
            if let Some(p) = rect_path(*x, *y, *w, *h, *radius) {
                stroke(s, *color, *width);
                s.draw_path(&p);
            }
        }
        Op::Line {
            x1,
            y1,
            x2,
            y2,
            color,
            width,
        } => {
            let mut pb = PathBuilder::new();
            pb.move_to(*x1, *y1);
            pb.line_to(*x2, *y2);
            if let Some(p) = pb.finish() {
                stroke(s, *color, *width);
                s.draw_path(&p);
            }
        }
        Op::Circle { cx, cy, r, color } => fill_path(s, circle_path(*cx, *cy, *r), *color),
        Op::Polygon { points, color } => fill_path(s, polygon_path(points), *color),
        Op::PageRef {
            right,
            y,
            size,
            color,
            anchor,
        } => {
            if let Some((page, _)) = flow.anchors.get(anchor) {
                let label = (page + 1).to_string();
                let w = fonts.get(FontId::Sans).width(&label, *size);
                text(
                    s,
                    fonts,
                    (right - w, *y, FontId::Sans, *size, *color),
                    &label,
                );
            }
        }
        Op::Link { .. } => {}
    }
}

fn fill_path(s: &mut Surface<'_>, path: Option<krilla::geom::Path>, color: Rgb) {
    if let Some(p) = path {
        fill(s, color);
        s.draw_path(&p);
    }
}

/// A circle of four cubic curves.
fn circle_path(cx: f32, cy: f32, r: f32) -> Option<krilla::geom::Path> {
    let k = 0.552_284_8 * r;
    let mut pb = PathBuilder::new();
    pb.move_to(cx + r, cy);
    pb.cubic_to(cx + r, cy + k, cx + k, cy + r, cx, cy + r);
    pb.cubic_to(cx - k, cy + r, cx - r, cy + k, cx - r, cy);
    pb.cubic_to(cx - r, cy - k, cx - k, cy - r, cx, cy - r);
    pb.cubic_to(cx + k, cy - r, cx + r, cy - k, cx + r, cy);
    pb.close();
    pb.finish()
}

fn polygon_path(points: &[(f32, f32)]) -> Option<krilla::geom::Path> {
    let mut pb = PathBuilder::new();
    for (i, (x, y)) in points.iter().enumerate() {
        if i == 0 {
            pb.move_to(*x, *y);
        } else {
            pb.line_to(*x, *y);
        }
    }
    pb.close();
    pb.finish()
}

/// Running header (from the second page) and footer.
fn furniture(s: &mut Surface<'_>, fonts: &Fonts, doc: &Document, page: usize, total: usize) {
    let size = 7.5;
    let half = WIDTH / 2.0 - 8.0;
    if page > 0 {
        let title = fonts.get(FontId::Sans).cover(&doc.title).into_owned();
        let title = wrap::truncate(fonts, FontId::Sans, &title, size, half);
        let y = TOP - 22.0;
        text(
            s,
            fonts,
            (LEFT, y, FontId::Sans, size, color::FAINT),
            &title,
        );
        let sub = fonts.get(FontId::Sans).cover(&doc.subtitle).into_owned();
        let sub = wrap::truncate(fonts, FontId::Sans, &sub, size, half);
        let w = fonts.get(FontId::Sans).width(&sub, size);
        text(
            s,
            fonts,
            (RIGHT - w, y, FontId::Sans, size, color::FAINT),
            &sub,
        );
        draw_rule(s, TOP - 15.0);
    }
    draw_rule(s, BOTTOM + 14.0);
    let y = BOTTOM + 25.0;
    let label = i18n::page_of(doc.lang, page + 1, total);
    let label_w = fonts.get(FontId::Sans).width(&label, size);
    text(
        s,
        fonts,
        (RIGHT - label_w, y, FontId::Sans, size, color::FAINT),
        &label,
    );
    // The footer (generator, confidentiality) on two lines at most.
    let room = WIDTH - label_w - 16.0;
    let footer = fonts.get(FontId::Sans).cover(&doc.footer).into_owned();
    let mut lines = wrap::text(fonts, FontId::Sans, &footer, size, room);
    if lines.len() > 2 {
        let rest = lines.split_off(1).join(" ");
        lines.push(wrap::truncate(fonts, FontId::Sans, &rest, size, room));
    }
    for (i, line) in lines.iter().enumerate() {
        let y = y + layout::count(i) * 9.5;
        text(s, fonts, (LEFT, y, FontId::Sans, size, color::FAINT), line);
    }
}

fn draw_rule(s: &mut Surface<'_>, y: f32) {
    let mut pb = PathBuilder::new();
    pb.move_to(LEFT, y);
    pb.line_to(RIGHT, y);
    if let Some(p) = pb.finish() {
        stroke(s, color::LINE, 0.6);
        s.draw_path(&p);
    }
}

fn destination(flow: &Flow<'_>, anchor: &str) -> Option<XyzDestination> {
    let (page, y) = flow.anchors.get(anchor)?;
    (*page < flow.pages.len()).then(|| XyzDestination::new(*page, Point::from_xy(0.0, y - 6.0)))
}

fn write(doc: &Document, fonts: &Fonts, flow: &Flow<'_>) -> Result<Vec<u8>, PdfError> {
    let settings = SerializeSettings {
        // No structure tree: the reading order is the drawing order.
        enable_tagging: false,
        ..SerializeSettings::default()
    };
    let mut pdf = PdfDocument::new_with(settings);
    let total = flow.pages.len();
    let size = PageSettings::from_wh(PAGE_W, PAGE_H)
        .ok_or_else(|| PdfError::Write("page size".to_owned()))?;
    for (i, ops) in flow.pages.iter().enumerate() {
        let mut page = pdf.start_page_with(size.clone());
        {
            let mut s = page.surface();
            for op in ops {
                draw(&mut s, fonts, flow, op);
            }
            furniture(&mut s, fonts, doc, i, total);
            s.finish();
        }
        for op in ops {
            if let Op::Link { x, y, w, h, anchor } = op
                && let (Some(dest), Some(rect)) =
                    (destination(flow, anchor), Rect::from_xywh(*x, *y, *w, *h))
            {
                page.add_annotation(Annotation::new_link(
                    LinkAnnotation::new(rect, Target::Destination(Destination::Xyz(dest))),
                    None,
                ));
            }
        }
        page.finish();
    }
    let mut outline = Outline::new();
    for (label, anchor) in &flow.outline {
        if let Some(dest) = destination(flow, anchor) {
            outline.push_child(OutlineNode::new(label.clone(), dest));
        }
    }
    pdf.set_outline(outline);
    pdf.set_metadata(
        Metadata::new()
            .title(doc.title.clone())
            .language(doc.lang.as_str().to_owned())
            .creator("NetSift".to_owned()),
    );
    pdf.finish().map_err(|e| PdfError::Write(format!("{e:?}")))
}

#[cfg(test)]
pub(crate) mod tests;
