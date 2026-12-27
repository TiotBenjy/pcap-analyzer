//! Self-contained HTML rendering of a [`Document`]: one file, no script, no external resource
//! (fonts, images, styles), a restrictive Content Security Policy in a `meta` element whose only
//! allowance is the hash of the inline style sheet, every text escaped, SVG charts inline, and a
//! print layout (`@media print`, A4).

use std::fmt::Write as _;

use base64::Engine as _;
use sha2::{Digest, Sha256};

use crate::doc::{Block, CellKind, Document, FindingBlock, Table};
use crate::model::Severity;
use crate::options::Lang;

/// Style sheet of every report (no `url()`, no `@import`, no web font: system fonts only).
const CSS: &str = r#"
:root{--sans:system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,"Liberation Sans","Noto Sans","DejaVu Sans",sans-serif;--fg:#18181b;--muted:#52525b;--faint:#71717a;--line:#e4e4e7;--bg:#fff;--subtle:#f4f4f5;--accent:#2563eb;--high:#dc2626;--medium:#d97706;--low:#52525b}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 var(--sans)}
.page{max-width:1080px;margin:0 auto;padding:32px 24px 48px}
h1,h2,h3,h4{line-height:1.25;margin:0}
.doc-title{font-size:22px;font-weight:600}
.doc-subtitle{color:var(--muted);margin:4px 0 16px;overflow-wrap:anywhere}
section.s1{margin-top:32px}
h2.h1{font-size:18px;font-weight:600;padding-bottom:6px;border-bottom:1px solid var(--line);margin-bottom:12px}
h3.h2{font-size:15px;font-weight:600;margin:20px 0 8px}
h4.h3{font-size:14px;font-weight:600;margin:16px 0 6px}
p{margin:8px 0}
.note{color:var(--muted);font-size:13px}
.warning{border-left:3px solid var(--medium);padding:6px 10px;background:#fffbeb;font-size:13px}
dl.meta{display:grid;grid-template-columns:max-content 1fr;gap:2px 16px;margin:0;font-size:13px}
dl.meta dt{color:var(--muted)}
dl.meta dd{margin:0;overflow-wrap:anywhere}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:8px;margin:12px 0}
.stat{border:1px solid var(--line);border-radius:8px;padding:10px 12px}
.stat .label{color:var(--muted);font-size:12px}
.stat .value{font-size:18px;font-weight:600;font-variant-numeric:tabular-nums}
ul{margin:8px 0;padding-left:20px}
li{margin:4px 0}
.contents a{color:var(--accent);text-decoration:none}
.table-wrap{overflow-x:auto;margin:8px 0 12px}
table{border-collapse:collapse;width:100%;font-size:12.5px}
caption{text-align:left;font-weight:600;font-size:13px;padding:4px 0}
th,td{border-bottom:1px solid var(--line);padding:4px 8px;text-align:left;vertical-align:top;overflow-wrap:anywhere}
th{color:var(--muted);font-weight:600;background:var(--subtle)}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
th,td.nowrap{white-space:nowrap;overflow-wrap:normal}
.mono{font-family:ui-monospace,"SFMono-Regular",Menlo,Consolas,"Liberation Mono",monospace;font-size:12px}
.empty,.more{color:var(--faint);font-size:12px;margin:4px 0 12px}
figure{margin:12px 0}
figcaption{font-size:13px;font-weight:600;margin-bottom:4px}
svg.chart{display:block;width:100%;max-width:800px;height:auto;font-family:inherit}
svg.chart.narrow{display:none;max-width:480px}
@media (max-width:600px){svg.chart.wide{display:none}svg.chart.narrow{display:block}.page{padding:20px 16px 32px}}
@media screen{
td:not(.mono){overflow-wrap:break-word}
.table-wrap{background:linear-gradient(to right,var(--bg) 30%,rgba(255,255,255,0)),linear-gradient(to left,var(--bg) 30%,rgba(255,255,255,0)) 100% 0,radial-gradient(farthest-side at 0 50%,rgba(0,0,0,.2),rgba(0,0,0,0)),radial-gradient(farthest-side at 100% 50%,rgba(0,0,0,.2),rgba(0,0,0,0)) 100% 0;background-repeat:no-repeat;background-size:40px 100%,40px 100%,12px 100%,12px 100%;background-attachment:local,local,scroll,scroll}
}
@media screen and (max-width:600px){
.table-wrap.cards{overflow:visible;background:none}
table.cards,table.cards tbody,table.cards tr,table.cards td,table.cards caption{display:block}
table.cards thead{display:none}
table.cards tr{border:1px solid var(--line);border-radius:8px;padding:6px 10px;margin:0 0 8px}
table.cards td,table.cards td.num,table.cards td.nowrap{border:0;padding:1px 0 1px 7rem;line-height:18px;text-indent:-7rem;text-align:left;white-space:normal;overflow-wrap:anywhere}
table.cards td::before{content:attr(data-label);display:inline-block;width:6.5rem;margin-right:.5rem;text-indent:0;vertical-align:top;color:var(--muted);font:12px/18px var(--sans);overflow-wrap:normal;word-break:normal}
table.cards td.mono{word-break:break-all}
table.cards td:empty{display:none}
}
.finding{border:1px solid var(--line);border-left-width:4px;border-radius:8px;padding:10px 14px;margin:12px 0}
.finding.high{border-left-color:var(--high)}
.finding.medium{border-left-color:var(--medium)}
.finding.low{border-left-color:var(--low)}
.finding.compact{padding:6px 12px;margin:6px 0}
.finding.compact p{margin:2px 0}
.finding.compact{break-inside:avoid}
.finding-head{display:flex;flex-wrap:wrap;gap:4px 12px;align-items:baseline}
.finding-title{font-size:15px;font-weight:600}
.badge{font-size:12px;font-weight:600;border:1px solid currentColor;border-radius:4px;padding:0 6px}
.badge.high{color:var(--high)}
.badge.medium{color:var(--medium)}
.badge.low{color:var(--low)}
.total{color:var(--muted);font-size:13px}
.rec{font-size:13px}
.rec b{font-weight:600}
footer{margin-top:40px;padding-top:8px;border-top:1px solid var(--line);color:var(--faint);font-size:12px}
@page{size:A4;margin:14mm 12mm}
@media print{
body{font-size:9pt;line-height:1.4}
p{margin:4px 0}
li{margin:0}
dl.meta{font-size:8.5pt}
.doc-subtitle{margin-bottom:8px}
figure{margin:6px 0}
.finding.compact{padding:2px 10px;margin:3px 0}
.finding.compact .finding-title{font-size:10pt}
footer{margin-top:10px;padding-top:4px;font-size:8pt}
.stats{grid-template-columns:repeat(6,minmax(0,1fr));gap:4px;margin:6px 0}
td.time{white-space:normal;font-size:7.5pt}
.stat{padding:4px 8px}
.stat .value{font-size:12pt}
section.s1{margin-top:16px}
h2.h1{font-size:13pt}
.page{max-width:none;padding:0 2px}
.table-wrap{overflow:visible}
table{font-size:8.5pt}
thead{display:table-header-group}
tr,.stat,.finding-head,figure,svg.chart{break-inside:avoid}
svg.chart.wide{display:block;width:100%;max-width:100%}
svg.chart.narrow{display:none}
h2.h1,h3.h2,h4.h3{break-after:avoid}
.contents a{color:inherit}
.warning{background:none}
}
"#;

/// `'sha256-<base64>'` source of the style sheet, for the CSP.
fn style_hash() -> String {
    let digest = Sha256::digest(CSS.as_bytes());
    format!(
        "'sha256-{}'",
        base64::engine::general_purpose::STANDARD.encode(digest)
    )
}

/// Content Security Policy of every report: nothing may load, run or be submitted; only the
/// inline style sheet applies.
pub fn content_security_policy() -> String {
    format!(
        "default-src 'none'; style-src {}; img-src 'none'; font-src 'none'; script-src 'none'; \
         connect-src 'none'; object-src 'none'; media-src 'none'; frame-src 'none'; \
         base-uri 'none'; form-action 'none'",
        style_hash()
    )
}

/// Escapes text for an HTML element or a quoted attribute.
pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// Anchors are ours (section ids), but filtered anyway: `[a-z0-9-]` only.
fn anchor(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-')
        .collect()
}

/// Renders the document.
pub fn render(doc: &Document) -> String {
    let mut out = String::with_capacity(64 * 1024);
    let _ = write!(
        out,
        "<!DOCTYPE html>\n<html lang=\"{lang}\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta http-equiv=\"Content-Security-Policy\" content=\"{csp}\">\n\
         <meta name=\"referrer\" content=\"no-referrer\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>{title}</title>\n<style>{CSS}</style>\n</head>\n<body>\n<div class=\"page\">\n\
         <header>\n<h1 class=\"doc-title\">{title}</h1>\n<p class=\"doc-subtitle\">{sub}</p>\n<dl class=\"meta\">",
        lang = doc.lang.as_str(),
        csp = escape(&content_security_policy()),
        title = escape(&doc.title),
        sub = escape(&doc.subtitle),
    );
    for (k, v) in &doc.header {
        let _ = write!(out, "<dt>{}</dt><dd>{}</dd>", escape(k), escape(v));
    }
    out.push_str("</dl>\n</header>\n<main>\n");
    let mut open_section = false;
    for block in &doc.blocks {
        if let Block::Heading { level: 1, .. } = block {
            if open_section {
                out.push_str("</section>\n");
            }
            out.push_str("<section class=\"s1\">\n");
            open_section = true;
        }
        block_html(&mut out, block, doc.lang);
    }
    if open_section {
        out.push_str("</section>\n");
    }
    let _ = write!(
        out,
        "</main>\n<footer>{}</footer>\n</div>\n</body>\n</html>\n",
        escape(&doc.footer)
    );
    out
}

fn block_html(out: &mut String, block: &Block, lang: Lang) {
    match block {
        Block::Heading {
            level,
            text,
            anchor: a,
        } => {
            let (tag, class) = match level {
                1 => ("h2", "h1"),
                2 => ("h3", "h2"),
                _ => ("h4", "h3"),
            };
            let id = a
                .as_deref()
                .map(|a| format!(" id=\"{}\"", anchor(a)))
                .unwrap_or_default();
            let _ = writeln!(out, "<{tag} class=\"{class}\"{id}>{}</{tag}>", escape(text));
        }
        Block::Paragraph(t) => {
            let _ = writeln!(out, "<p>{}</p>", escape(t));
        }
        Block::Note(t) => {
            let _ = writeln!(out, "<p class=\"note\">{}</p>", escape(t));
        }
        Block::Warning(t) => {
            let _ = writeln!(out, "<p class=\"warning\" role=\"note\">{}</p>", escape(t));
        }
        Block::List(items) => {
            out.push_str("<ul>");
            for i in items {
                let _ = write!(out, "<li>{}</li>", escape(i));
            }
            out.push_str("</ul>\n");
        }
        Block::Stats(pairs) => {
            out.push_str("<div class=\"stats\">");
            for (k, v) in pairs {
                let _ = write!(
                    out,
                    "<div class=\"stat\"><div class=\"label\">{}</div><div class=\"value\">{}</div></div>",
                    escape(k),
                    escape(v)
                );
            }
            out.push_str("</div>\n");
        }
        Block::Pairs(pairs) => {
            out.push_str("<dl class=\"meta\">");
            for (k, v) in pairs {
                let _ = write!(out, "<dt>{}</dt><dd>{}</dd>", escape(k), escape(v));
            }
            out.push_str("</dl>\n");
        }
        Block::Contents(entries) => {
            out.push_str("<ul class=\"contents\">");
            for (a, label) in entries {
                let _ = write!(
                    out,
                    "<li><a href=\"#{}\">{}</a></li>",
                    anchor(a),
                    escape(label)
                );
            }
            out.push_str("</ul>\n");
        }
        Block::Table(t) => table_html(out, t),
        Block::Chart(c) => {
            let _ = writeln!(
                out,
                "<figure><figcaption>{}</figcaption>{}</figure>",
                escape(c.title()),
                crate::svg::chart(c, lang)
            );
        }
        Block::Finding(f) => finding_html(out, f),
    }
}

fn severity_class(s: Severity) -> &'static str {
    s.as_str()
}

fn finding_html(out: &mut String, f: &FindingBlock) {
    let class = severity_class(f.severity);
    let compact = if f.evidence.is_none() { " compact" } else { "" };
    let _ = write!(
        out,
        "<article class=\"finding {class}{compact}\">\n<div class=\"finding-head\">\
         <span class=\"badge {class}\">{sev}</span><h4 class=\"finding-title\">{title}</h4>\
         <span class=\"total\">{total}</span></div>\n<p>{exp}</p>\n",
        sev = escape(&f.severity_label),
        title = escape(&f.title),
        total = escape(&f.total),
        exp = escape(&f.explanation),
    );
    if let Some((label, rec)) = &f.recommendation {
        let _ = writeln!(
            out,
            "<p class=\"rec\"><b>{}</b> {}</p>",
            escape(label),
            escape(rec)
        );
    }
    if let Some(t) = &f.evidence {
        table_html(out, t);
    }
    out.push_str("</article>\n");
}

/// Class attribute of the cells of a column.
fn cell_class(kind: CellKind) -> &'static str {
    match kind {
        CellKind::Text => "",
        CellKind::Mono => " class=\"mono\"",
        CellKind::Id => " class=\"mono nowrap\"",
        CellKind::Address => " class=\"mono nowrap addr\"",
        CellKind::Time => " class=\"mono nowrap time\"",
        CellKind::Number => " class=\"num\"",
    }
}

/// Columns from which a table becomes a list of cards on a narrow screen (one card per row, each
/// value after its column name): squeezed into a phone, such a table broke words in the middle.
const CARD_COLUMNS: usize = 4;

/// An address escaped, a line break allowed only before its port (`10.0.0.1<wbr>:443`,
/// `[2001:db8::1]<wbr>:443`); a bare IPv6 address stays in one piece.
fn address(s: &str) -> String {
    match crate::text::address_port(s) {
        Some((host, port)) => format!("{}<wbr>{}", escape(host), escape(port)),
        None => escape(s),
    }
}

fn table_html(out: &mut String, t: &Table) {
    if t.rows.is_empty() {
        if let Some(c) = &t.caption {
            let _ = writeln!(out, "<h4 class=\"h3\">{}</h4>", escape(c));
        }
        let _ = writeln!(out, "<p class=\"empty\">{}</p>", escape(&t.empty));
        return;
    }
    let cards = t.columns.len() >= CARD_COLUMNS;
    out.push_str(if cards {
        "<div class=\"table-wrap cards\"><table class=\"cards\">"
    } else {
        "<div class=\"table-wrap\"><table>"
    });
    if let Some(c) = &t.caption {
        let _ = write!(out, "<caption>{}</caption>", escape(c));
    }
    out.push_str("<thead><tr>");
    let classes: Vec<&str> = t.columns.iter().map(|c| cell_class(c.kind)).collect();
    // The column name of each cell, shown before its value in a card.
    let labels: Vec<String> = t
        .columns
        .iter()
        .map(|c| {
            if cards {
                format!(" data-label=\"{}\"", escape(&c.label))
            } else {
                String::new()
            }
        })
        .collect();
    for c in &t.columns {
        let th_class = if c.kind == CellKind::Number {
            " class=\"num\""
        } else {
            ""
        };
        let _ = write!(out, "<th scope=\"col\"{th_class}>{}</th>", escape(&c.label));
    }
    out.push_str("</tr></thead><tbody>");
    for row in &t.rows {
        out.push_str("<tr>");
        for (i, cell) in row.iter().enumerate() {
            let class = classes.get(i).copied().unwrap_or("");
            let label = labels.get(i).map_or("", String::as_str);
            let text = match t.columns.get(i).map(|c| c.kind) {
                Some(CellKind::Address) => address(cell),
                _ => escape(cell),
            };
            let _ = write!(out, "<td{class}{label}>{text}</td>");
        }
        out.push_str("</tr>");
    }
    out.push_str("</tbody></table></div>\n");
    if let Some(m) = &t.more {
        let _ = writeln!(out, "<p class=\"more\">{}</p>", escape(m));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_markup_and_quotes() {
        assert_eq!(
            escape("<script>alert(\"x\")</script> & 'y'"),
            "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt; &amp; &#39;y&#39;"
        );
        assert_eq!(escape("</style>"), "&lt;/style&gt;");
        assert_eq!(anchor("web\" onclick=\"x"), "webonclickx");
    }

    #[test]
    fn addresses_break_only_before_their_port() {
        assert_eq!(address("10.0.0.1:443"), "10.0.0.1<wbr>:443");
        assert_eq!(address("[2001:db8::1]:443"), "[2001:db8::1]<wbr>:443");
        assert_eq!(address("2001:db8::1"), "2001:db8::1");
        assert_eq!(address("10.0.0.1"), "10.0.0.1");
        assert_eq!(address("<b>:80"), "&lt;b&gt;<wbr>:80");
    }

    #[test]
    fn style_sheet_is_self_contained() {
        assert!(!CSS.contains("url("));
        assert!(!CSS.contains("@import"));
        assert!(!CSS.contains("</"));
        let csp = content_security_policy();
        assert!(csp.starts_with("default-src 'none'; style-src 'sha256-"));
        assert!(!csp.contains("unsafe"));
    }
}
