//! Model -> document: translates the keys, formats the figures, lays out the two reports.
//!
//! The summary is short and plain: period, volume, what was seen, risks in plain language,
//! recommendations. The technical report has every selected section, the evidence of each
//! finding and an appendix with the exact condition of every rule.

// Layout code: one short name per argument read everywhere (`r` report, `s` strings, `l` language),
// and one function per section, as long as the section.
#![allow(clippy::many_single_char_names, clippy::too_many_lines)]

use crate::doc::{
    BarRow, Block, Chart, Column, Document, EventRow, FindingBlock, Part, Series, StackedRow,
    Table, Tone, Unit,
};
use crate::i18n::{self, Strings, observed, strings};
use crate::model::{
    Count, CredentialsData, Evidence, FactKey, Finding, HostsData, Indicators, ListKey, ModuleData,
    Report, Severity, Sources, TrafficData,
};
use crate::options::{Lang, ReportKind, Section};
use crate::text;

/// Composes the document of a report.
pub fn compose(r: &Report) -> Document {
    let s = strings(r.lang);
    let mut doc = Document {
        lang: r.lang,
        title: match r.kind {
            ReportKind::Summary => s.title_summary,
            ReportKind::Technical => s.title_technical,
        }
        .to_owned(),
        subtitle: r.session.name.clone(),
        header: header(r, s),
        blocks: Vec::new(),
        footer: format!("{} {}", s.footer, r.generator),
    };
    notices(r, s, &mut doc.blocks);
    match r.kind {
        ReportKind::Summary => summary(r, s, &mut doc.blocks),
        ReportKind::Technical => technical(r, s, &mut doc.blocks),
    }
    sanitize(&mut doc);
    doc
}

fn colon(lang: Lang) -> &'static str {
    match lang {
        Lang::En => ": ",
        Lang::Fr => "\u{a0}: ",
    }
}

fn period_text(r: &Report, s: &Strings) -> String {
    match r.period.bounds() {
        Some((a, b)) => format!("{} \u{2013} {} UTC", text::timestamp(a), text::timestamp(b)),
        None => s.empty_table.to_owned(),
    }
}

fn header(r: &Report, s: &Strings) -> Vec<(String, String)> {
    let mut h = vec![
        (s.session_id.to_owned(), r.session.id.clone()),
        (s.period.to_owned(), {
            let p = period_text(r, s);
            if r.period.range_from_ns.is_none() {
                format!("{p} ({})", s.whole_session)
            } else {
                p
            }
        }),
        (
            s.generated.to_owned(),
            format!("{} UTC", text::timestamp(r.generated_at_ns)),
        ),
        (s.generator.to_owned(), r.generator.clone()),
    ];
    if !r.session.sources.is_empty() {
        h.push((s.sources.to_owned(), r.session.sources.join(", ")));
    }
    h
}

fn notices(r: &Report, s: &Strings, out: &mut Vec<Block>) {
    if r.session.state == "incomplete" {
        out.push(Block::Warning(s.incomplete.to_owned()));
    }
    if r.period.range_from_ns.is_some() {
        out.push(Block::Note(s.range_note.to_owned()));
        if r.period.bounds().is_none() {
            out.push(Block::Warning(s.empty_range.to_owned()));
        }
    }
    // The summary has every time in its header, marked UTC.
    if r.kind == ReportKind::Technical {
        out.push(Block::Note(s.times_utc.to_owned()));
    }
}

fn h(level: u8, text: impl Into<String>, anchor: Option<&str>) -> Block {
    Block::Heading {
        level,
        text: text.into(),
        anchor: anchor.map(str::to_owned),
    }
}

fn duration_ns(r: &Report) -> i64 {
    r.period.bounds().map_or(0, |(a, b)| b.saturating_sub(a))
}

fn stats(r: &Report, s: &Strings) -> Block {
    let l = r.lang;
    let v = &r.volume;
    Block::Stats(vec![
        (s.duration.to_owned(), text::duration(l, duration_ns(r))),
        (s.packets.to_owned(), text::count(l, v.packets)),
        (s.volume.to_owned(), text::bytes(l, v.bytes)),
        (s.hosts.to_owned(), text::count(l, v.hosts)),
        (s.flows.to_owned(), text::count(l, v.flows)),
        (s.risks.to_owned(), text::count(l, r.findings.len() as u64)),
    ])
}

/// Tone of a protocol: the slot of its rank among the series of the traffic chart, the colour of
/// the rest otherwise (the same protocol has the same colour in every chart of a report).
fn protocol_tone(t: &TrafficData, label: &str) -> Tone {
    t.series
        .iter()
        .filter(|x| x.label != "other")
        .position(|x| x.label == label)
        .and_then(|i| u8::try_from(i).ok())
        .map_or(Tone::Other, Tone::Series)
}

/// Bytes over time, stacked per protocol (the largest at the bottom), with rounded axes.
fn traffic_chart(t: &TrafficData, s: &Strings) -> Block {
    let series = if t.series.is_empty() {
        vec![Series {
            label: s.volume.to_owned(),
            tone: Tone::Series(0),
            values: t.bytes.clone(),
        }]
    } else {
        t.series
            .iter()
            .map(|x| Series {
                label: protocol_label(&x.label, s),
                tone: protocol_tone(t, &x.label),
                values: x.bytes.clone(),
            })
            .collect()
    };
    Block::Chart(Chart::TimeSeries {
        title: s.traffic_chart.to_owned(),
        start_s: t.start_s,
        step_s: t.step_s,
        unit: Unit::Bytes,
        series,
    })
}

fn protocol_label(label: &str, s: &Strings) -> String {
    match label {
        "other" => s.other.to_owned(),
        "" => s.unknown.to_owned(),
        l => l.to_uppercase().replace('_', "-"),
    }
}

fn sum(values: impl IntoIterator<Item = u64>) -> u64 {
    values.into_iter().fold(0, u64::saturating_add)
}

/// Bytes per protocol, with their share (technical report).
fn protocols_chart(t: &TrafficData, lang: Lang, s: &Strings) -> Option<Block> {
    let total = sum(t.protocols.iter().map(|c| c.value));
    (total > 0).then(|| {
        Block::Chart(Chart::Bars {
            title: s.protocols_chart.to_owned(),
            rows: t
                .protocols
                .iter()
                .map(|c| BarRow {
                    label: protocol_label(&c.label, s),
                    value: c.value,
                    shown: format!(
                        "{} ({})",
                        text::bytes(lang, c.value),
                        text::percent(lang, c.value, total)
                    ),
                    tone: protocol_tone(t, &c.label),
                })
                .collect(),
            legend: Vec::new(),
        })
    })
}

fn severity_tone(severity: Severity) -> Tone {
    match severity {
        Severity::High => Tone::High,
        Severity::Medium => Tone::Medium,
        Severity::Low => Tone::Low,
    }
}

/// `Title (unit)`: the unit of the values of a chart, in lower case.
fn titled(title: &str, unit: &str) -> String {
    format!("{title} ({})", unit.to_lowercase())
}

/// Bars of counts, one per row, in one colour; `None` under two counts above zero (a single bar
/// says nothing a table does not).
fn count_chart(
    lang: Lang,
    s: &Strings,
    title: String,
    rows: &[Count],
    label_of: impl Fn(&str) -> String,
) -> Option<Block> {
    (rows.iter().filter(|c| c.value > 0).count() >= 2).then(|| {
        Block::Chart(Chart::Bars {
            title,
            rows: rows
                .iter()
                .map(|c| BarRow {
                    label: if c.label.is_empty() {
                        s.unknown.to_owned()
                    } else {
                        label_of(&c.label)
                    },
                    value: c.value,
                    shown: text::count(lang, c.value),
                    tone: Tone::Series(0),
                })
                .collect(),
            legend: Vec::new(),
        })
    })
}

/// Share of the risks per severity, every severity in the legend with its count (summary).
fn severity_chart(r: &Report, s: &Strings) -> Block {
    let l = r.lang;
    Block::Chart(Chart::Share {
        title: s.findings_by_severity.to_owned(),
        parts: [Severity::High, Severity::Medium, Severity::Low]
            .into_iter()
            .map(|sev| {
                let n = r.findings.iter().filter(|f| f.severity == sev).count() as u64;
                BarRow {
                    label: i18n::severity(l, sev).to_owned(),
                    value: n,
                    shown: text::count(l, n),
                    tone: severity_tone(sev),
                }
            })
            .collect(),
    })
}

fn severity_legend(lang: Lang, findings: &[Finding]) -> Vec<Part> {
    [Severity::High, Severity::Medium, Severity::Low]
        .into_iter()
        .filter(|sev| findings.iter().any(|f| f.severity == *sev))
        .map(|sev| Part {
            label: i18n::severity(lang, sev).to_owned(),
            tone: severity_tone(sev),
        })
        .collect()
}

/// Items of each finding, coloured by severity (technical report).
fn findings_chart(r: &Report, s: &Strings) -> Block {
    let l = r.lang;
    Block::Chart(Chart::Bars {
        title: s.items_per_finding.to_owned(),
        rows: r
            .findings
            .iter()
            .map(|f| BarRow {
                label: i18n::rule(l, f.rule).0.to_owned(),
                value: f.total,
                shown: i18n::finding_total(l, f.rule, f.total),
                tone: severity_tone(f.severity),
            })
            .collect(),
        legend: severity_legend(l, &r.findings),
    })
}

/// The instants of the proofs of each finding over the period of the report; `None` without a
/// dated proof.
fn evidence_chart(r: &Report, s: &Strings) -> Option<Block> {
    let (from, to) = r.period.bounds()?;
    let rows: Vec<EventRow> = r
        .findings
        .iter()
        .map(|f| EventRow {
            label: i18n::rule(r.lang, f.rule).0.to_owned(),
            tone: severity_tone(f.severity),
            times_ns: f.evidence.iter().filter_map(|e| e.ts_ns).collect(),
        })
        .collect();
    rows.iter().any(|x| !x.times_ns.is_empty()).then(|| {
        Block::Chart(Chart::Events {
            title: s.evidence_timeline.to_owned(),
            from_ns: from,
            to_ns: to,
            legend: severity_legend(r.lang, &r.findings),
            rows,
        })
    })
}

fn finding_block(r: &Report, f: &Finding, with_evidence: bool) -> FindingBlock {
    let l = r.lang;
    let s = strings(l);
    let (title, explanation, recommendation) = i18n::rule(l, f.rule);
    FindingBlock {
        severity: f.severity,
        severity_label: i18n::severity(l, f.severity).to_owned(),
        title: title.to_owned(),
        explanation: explanation.to_owned(),
        recommendation: with_evidence
            .then(|| (s.recommendation.to_owned(), recommendation.to_owned())),
        total: i18n::finding_total(l, f.rule, f.total),
        evidence: with_evidence.then(|| evidence_table(l, s, f)),
    }
}

fn evidence_details(lang: Lang, e: &Evidence) -> String {
    e.facts
        .iter()
        .map(|f| {
            let value = match f.key {
                FactKey::Kind => i18n::credential_kind(lang, &f.value),
                FactKey::Issues => f
                    .value
                    .split(", ")
                    .map(|issue| i18n::cert_issue(lang, issue))
                    .collect::<Vec<_>>()
                    .join(", "),
                _ => f.value.clone(),
            };
            format!("{}{}{value}", i18n::fact(lang, f.key), colon(lang))
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn opt_num(v: Option<u64>) -> String {
    v.map_or_else(String::new, |n| n.to_string())
}

fn evidence_table(lang: Lang, s: &Strings, f: &Finding) -> Table {
    Table {
        caption: None,
        columns: vec![
            Column::id(s.c_frame),
            Column::id(s.c_flow),
            Column::time(s.c_time),
            Column::address(s.c_source),
            Column::address(s.c_target),
            Column::text(s.c_details),
        ],
        rows: f
            .evidence
            .iter()
            .map(|e| {
                vec![
                    opt_num(e.frame),
                    opt_num(e.flow),
                    e.ts_ns.map(text::timestamp_us).unwrap_or_default(),
                    e.source.clone().unwrap_or_default(),
                    e.target.clone().unwrap_or_default(),
                    evidence_details(lang, e),
                ]
            })
            .collect(),
        empty: s.empty_table.to_owned(),
        more: (f.total > f.evidence.len() as u64)
            .then(|| i18n::shown_of(lang, f.evidence.len() as u64, f.total)),
    }
}

// ---------------------------------------------------------------------------------------------
// Summary

fn summary(r: &Report, s: &Strings, out: &mut Vec<Block>) {
    let l = r.lang;
    out.push(h(1, s.at_a_glance, Some("glance")));
    out.push(stats(r, s));
    if let Some(t) = &r.traffic {
        out.push(traffic_chart(t, s));
    }

    out.push(h(1, s.observed, Some("observed")));
    let v = &r.volume;
    let o = &r.observed;
    let mut items = vec![
        observed::volume(l, v.packets, v.bytes, &text::duration(l, duration_ns(r))),
        observed::hosts(l, v.hosts, v.public_hosts, v.flows),
    ];
    if let Some(t) = &r.traffic {
        let top: Vec<String> = t
            .protocols
            .iter()
            .filter(|c| c.label != "other" && !c.label.is_empty() && c.value > 0)
            .take(3)
            .map(|c| protocol_label(&c.label, s))
            .collect();
        if !top.is_empty() {
            items.push(observed::protocols(l, &top.join(", ")));
        }
    }
    if o.dns_names > 0 || o.server_names > 0 {
        items.push(observed::web(l, o.dns_names, o.server_names));
    }
    if o.documents > 0 {
        items.push(observed::files(l, o.documents, o.document_bytes));
    }
    if o.credentials > 0 {
        items.push(observed::credentials(
            l,
            o.credentials,
            o.plaintext_credentials,
        ));
    }
    if !o.modules.is_empty() {
        let names: Vec<&str> = o.modules.iter().map(|(m, _)| i18n::module(l, *m)).collect();
        items.push(observed::modules(l, &names.join(", ")));
    }
    if v.anomalies > 0 {
        items.push(observed::anomalies(l, v.anomalies));
    }
    out.push(Block::List(items));

    out.push(h(1, s.risks, Some("risks")));
    if r.findings.is_empty() {
        out.push(Block::Paragraph(s.no_risk.to_owned()));
    } else {
        out.push(Block::Paragraph(s.risks_intro.to_owned()));
        out.push(severity_chart(r, s));
        for f in &r.findings {
            out.push(Block::Finding(finding_block(r, f, false)));
        }
        out.push(Block::Note(s.details_in_technical.to_owned()));
    }

    out.push(h(1, s.recommendations, Some("recommendations")));
    let mut recs: Vec<String> = Vec::new();
    for f in &r.findings {
        let rec = i18n::rule(l, f.rule).2.to_owned();
        if !recs.contains(&rec) {
            recs.push(rec);
        }
    }
    recs.push(s.general_recommendation.to_owned());
    out.push(Block::List(recs));
}

// ---------------------------------------------------------------------------------------------
// Technical report

fn technical(r: &Report, s: &Strings, out: &mut Vec<Block>) {
    let l = r.lang;
    let mut contents = vec![("glance".to_owned(), s.at_a_glance.to_owned())];
    contents.extend(
        r.sections
            .iter()
            .map(|x| (x.as_str().to_owned(), i18n::section(l, *x).to_owned())),
    );
    out.push(h(2, s.contents, None));
    out.push(Block::Contents(contents));

    out.push(h(1, s.at_a_glance, Some("glance")));
    out.push(stats(r, s));
    if let Some(t) = &r.traffic {
        out.push(traffic_chart(t, s));
        if let Some(chart) = protocols_chart(t, l, s) {
            out.push(chart);
        }
    }

    for section in &r.sections {
        out.push(h(1, i18n::section(l, *section), Some(section.as_str())));
        match section {
            Section::Findings => findings(r, s, out),
            Section::Sources => {
                if let Some(src) = &r.sources {
                    sources(l, s, src, out);
                }
            }
            Section::Traffic => {
                if let Some(hosts) = &r.hosts {
                    traffic(l, s, hosts, r.traffic.as_ref(), out);
                }
            }
            Section::Web | Section::Files | Section::Messaging | Section::Local => {
                for m in r.modules.iter().filter(|m| m.module.section() == *section) {
                    module(l, s, m, out);
                }
            }
            Section::Indicators => {
                if let Some(i) = &r.indicators {
                    indicators(l, s, i, out);
                }
            }
            Section::Credentials => {
                if let Some(c) = &r.credentials {
                    credentials(l, s, c, r.show_credentials, out);
                }
            }
            Section::Appendix => appendix(l, s, out),
        }
    }
}

fn findings(r: &Report, s: &Strings, out: &mut Vec<Block>) {
    out.push(Block::Paragraph(s.findings_intro.to_owned()));
    out.push(Block::Note(s.evidence_note.to_owned()));
    if r.findings.is_empty() {
        out.push(Block::Paragraph(s.no_risk.to_owned()));
    } else {
        out.push(findings_chart(r, s));
        if let Some(chart) = evidence_chart(r, s) {
            out.push(chart);
            out.push(Block::Note(s.evidence_timeline_note.to_owned()));
        }
    }
    for f in &r.findings {
        out.push(Block::Finding(finding_block(r, f, true)));
    }
}

/// `label, count` table with explicit headers; `label_of` translates labels when needed.
fn count_table(
    lang: Lang,
    s: &Strings,
    caption: &str,
    (value, count): (Column, &str),
    rows: &[Count],
    label_of: impl Fn(&str) -> String,
) -> Block {
    Block::Table(Table {
        caption: Some(caption.to_owned()),
        columns: vec![value, Column::number(count)],
        rows: rows
            .iter()
            .map(|c| {
                vec![
                    if c.label.is_empty() {
                        s.unknown.to_owned()
                    } else {
                        label_of(&c.label)
                    },
                    text::count(lang, c.value),
                ]
            })
            .collect(),
        empty: s.empty_table.to_owned(),
        more: None,
    })
}

/// Kind of the value column of a top list: addresses keep their port on the same line.
fn list_value_column(key: ListKey, label: &str) -> Column {
    match key {
        ListKey::DnsServers
        | ListKey::SmbServers
        | ListKey::FtpServers
        | ListKey::MqttBrokers
        | ListKey::MqttSnGateways
        | ListKey::TelnetServers
        | ListKey::ArpSenders => Column::address(label),
        ListKey::HttpUserAgents
        | ListKey::SipUserAgents
        | ListKey::SsdpServers
        | ListKey::DocumentSources => Column::text(label),
        _ => Column::mono(label),
    }
}

/// How a top list of a protocol section is drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Charted {
    /// A table only (addresses, names, user agents: texts to copy).
    No,
    /// A chart instead of the table (short codes: the chart writes every value).
    Instead,
    /// A chart, then the table with the full texts.
    Also,
}

fn charted_list(key: ListKey) -> Charted {
    match key {
        ListKey::DnsCodes
        | ListKey::HttpStatus
        | ListKey::TlsVersions
        | ListKey::SmbDialects
        | ListKey::SipMethods
        | ListKey::DocumentFormats
        | ListKey::DocumentSources => Charted::Instead,
        ListKey::DnsNames => Charted::Also,
        _ => Charted::No,
    }
}

/// Value of a top list, translated where it is a code.
fn list_label(lang: Lang, key: ListKey, value: &str) -> String {
    match (key, value) {
        (ListKey::DnsCodes, "timeout") => {
            i18n::metric(lang, crate::model::MetricKey::DnsUnanswered).to_owned()
        }
        // Protocol codes of the objects table (`http`, `ftp`, `smb`).
        (ListKey::DocumentSources, v) => v.to_ascii_uppercase(),
        _ => value.to_owned(),
    }
}

fn plain(label: &str) -> String {
    label.to_owned()
}

/// `2026-11-08 14:03:12 - 14:05:00`: start and end of a file (the end without its date on the
/// same day).
fn span(first: Option<i64>, last: Option<i64>) -> String {
    match (first.map(text::timestamp), last.map(text::timestamp)) {
        (Some(a), Some(b)) => {
            let end = if a.get(..10) == b.get(..10) {
                b.get(11..).unwrap_or(&b).to_owned()
            } else {
                b
            };
            format!("{a} \u{2013} {end}")
        }
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => String::new(),
    }
}

/// Name of a pcap link type (`LINKTYPE_*`), with its number.
fn link_type(t: u32) -> String {
    let name = match t {
        0 => "Null/Loopback",
        1 => "Ethernet",
        101 => "Raw IP",
        105 => "IEEE 802.11",
        113 => "Linux SLL",
        127 => "Radiotap",
        228 => "IPv4",
        229 => "IPv6",
        276 => "Linux SLL2",
        _ => return t.to_string(),
    };
    format!("{name} ({t})")
}

fn sources(l: Lang, s: &Strings, src: &Sources, out: &mut Vec<Block>) {
    out.push(Block::Pairs(vec![
        (s.files.to_owned(), text::count(l, src.chunks)),
        (s.c_size.to_owned(), text::bytes(l, src.file_bytes)),
        (
            s.link_types.to_owned(),
            src.link_types
                .iter()
                .map(|t| link_type(*t))
                .collect::<Vec<_>>()
                .join(", "),
        ),
    ]));
    out.push(Block::Paragraph(
        if src.read_in_time_order {
            s.read_order_ok
        } else {
            s.read_order_ko
        }
        .to_owned(),
    ));
    out.push(count_table(
        l,
        s,
        s.chunk_statuses,
        (Column::text(s.c_status), s.c_files),
        &src.statuses,
        |x| i18n::chunk_status(l, x),
    ));
    out.push(Block::Table(Table {
        caption: Some(s.source_files.to_owned()),
        columns: vec![
            Column::number(s.c_seq),
            Column::mono(s.c_file),
            Column::text(s.c_status),
            Column::number(s.c_packets),
            Column::number(s.c_size),
            Column::mono(s.period),
            Column::mono(s.c_head_hash),
        ],
        rows: src
            .files
            .iter()
            .map(|f| {
                let mut format = f.format.clone().unwrap_or_default();
                if let Some(codec) = f.codec.as_deref().filter(|c| *c != "none") {
                    format.push_str(", ");
                    format.push_str(&i18n::codec(l, codec));
                }
                vec![
                    f.seq.map_or_else(String::new, |n| n.to_string()),
                    f.name.clone(),
                    format!("{} ({format})", i18n::chunk_status(l, &f.status)),
                    text::count(l, f.packets),
                    text::bytes(l, f.file_size),
                    span(f.first_ns, f.last_ns),
                    f.head_hash.clone().unwrap_or_default(),
                ]
            })
            .collect(),
        empty: s.empty_table.to_owned(),
        more: (src.chunks > src.files.len() as u64)
            .then(|| i18n::shown_of(l, src.files.len() as u64, src.chunks)),
    }));
    if src.anomalies.is_empty() {
        out.push(Block::Paragraph(s.no_anomaly.to_owned()));
        return;
    }
    out.push(count_table(
        l,
        s,
        s.anomalies_by_kind,
        (Column::text(s.c_kind), s.c_anomalies),
        &src.anomalies,
        |x| i18n::anomaly(l, x),
    ));
    let total: u64 = src.anomalies.iter().map(|c| c.value).sum();
    out.push(Block::Table(Table {
        caption: Some(s.first_anomalies.to_owned()),
        columns: vec![
            Column::time(s.c_time),
            Column::text(s.c_kind),
            Column::mono(s.c_file),
        ],
        rows: src
            .anomaly_examples
            .iter()
            .map(|a| {
                vec![
                    a.ts_ns.map(text::timestamp_us).unwrap_or_default(),
                    i18n::anomaly(l, &a.kind),
                    a.file.clone().unwrap_or_default(),
                ]
            })
            .collect(),
        empty: s.empty_table.to_owned(),
        more: (total > src.anomaly_examples.len() as u64)
            .then(|| i18n::shown_of(l, src.anomaly_examples.len() as u64, total)),
    }));
}

fn traffic(l: Lang, s: &Strings, d: &HostsData, t: Option<&TrafficData>, out: &mut Vec<Block>) {
    out.push(h(2, s.main_hosts, None));
    if d.top_hosts
        .iter()
        .any(|x| x.bytes_sent > 0 || x.bytes_received > 0)
    {
        out.push(Block::Chart(Chart::StackedBars {
            title: s.hosts_chart.to_owned(),
            parts: vec![
                Part {
                    label: s.c_sent.to_owned(),
                    tone: Tone::Series(0),
                },
                Part {
                    label: s.c_received.to_owned(),
                    tone: Tone::Series(1),
                },
            ],
            rows: d
                .top_hosts
                .iter()
                .map(|x| StackedRow {
                    label: match &x.name {
                        Some(name) => format!("{} ({name})", x.ip),
                        None => x.ip.clone(),
                    },
                    values: vec![x.bytes_sent, x.bytes_received],
                    shown: text::bytes(l, x.bytes_sent.saturating_add(x.bytes_received)),
                })
                .collect(),
        }));
    }
    out.push(Block::Table(Table {
        caption: None,
        columns: vec![
            Column::address(s.c_address),
            Column::text(s.c_name),
            Column::text(s.c_country),
            Column::text(s.c_category),
            Column::number(s.c_sent),
            Column::number(s.c_received),
        ],
        rows: d
            .top_hosts
            .iter()
            .map(|x| {
                vec![
                    x.ip.clone(),
                    x.name.clone().unwrap_or_default(),
                    x.country.clone().unwrap_or_default(),
                    i18n::category(l, x.category.as_deref().unwrap_or("")),
                    text::bytes(l, x.bytes_sent),
                    text::bytes(l, x.bytes_received),
                ]
            })
            .collect(),
        empty: s.empty_table.to_owned(),
        more: None,
    }));
    let hosts_total = sum(d.categories.iter().map(|c| c.value));
    if hosts_total > 0 {
        out.push(Block::Chart(Chart::Share {
            title: titled(s.categories, s.c_hosts),
            parts: d
                .categories
                .iter()
                .enumerate()
                .map(|(i, c)| BarRow {
                    label: i18n::category(l, &c.label),
                    value: c.value,
                    shown: format!(
                        "{} ({})",
                        text::count(l, c.value),
                        text::percent(l, c.value, hosts_total)
                    ),
                    tone: u8::try_from(i)
                        .ok()
                        .filter(|i| *i < 5)
                        .map_or(Tone::Other, Tone::Series),
                })
                .collect(),
        }));
    }
    match count_chart(l, s, titled(s.countries, s.c_hosts), &d.countries, plain) {
        Some(chart) => out.push(chart),
        None => out.push(count_table(
            l,
            s,
            s.countries,
            (Column::text(s.c_country), s.c_hosts),
            &d.countries,
            plain,
        )),
    }

    out.push(h(2, s.main_conversations, None));
    if d.conversations.iter().any(|c| c.bytes > 0) {
        out.push(Block::Chart(Chart::Bars {
            title: s.conversations_chart.to_owned(),
            rows: d
                .conversations
                .iter()
                .map(|c| BarRow {
                    label: format!("{} \u{2192} {}", c.client, c.server),
                    value: c.bytes,
                    shown: text::bytes(l, c.bytes),
                    tone: Tone::Series(0),
                })
                .collect(),
            legend: Vec::new(),
        }));
    }
    out.push(Block::Table(Table {
        caption: None,
        columns: vec![
            Column::address(s.c_client),
            Column::address(s.c_server),
            Column::number(s.c_bytes),
            Column::number(s.c_packets),
            Column::number(s.c_flows),
        ],
        rows: d
            .conversations
            .iter()
            .map(|c| {
                vec![
                    c.client.clone(),
                    c.server.clone(),
                    text::bytes(l, c.bytes),
                    text::count(l, c.packets),
                    text::count(l, c.flows),
                ]
            })
            .collect(),
        empty: s.empty_table.to_owned(),
        more: None,
    }));

    out.push(h(2, s.largest_flows, None));
    out.push(Block::Table(Table {
        caption: None,
        columns: vec![
            Column::id(s.c_flow),
            Column::text(s.c_transport),
            Column::address(s.c_client),
            Column::address(s.c_server),
            Column::text(s.c_protocol),
            Column::number(s.c_bytes),
            Column::number(s.c_packets),
            Column::time(s.c_start),
        ],
        rows: d
            .flows
            .iter()
            .map(|f| {
                vec![
                    f.id.to_string(),
                    f.transport.clone(),
                    f.client.clone(),
                    f.server.clone(),
                    f.app_proto
                        .as_deref()
                        .map_or_else(String::new, |p| protocol_label(p, s)),
                    text::bytes(l, f.bytes),
                    text::count(l, f.packets),
                    text::timestamp(f.first_ns),
                ]
            })
            .collect(),
        empty: s.empty_table.to_owned(),
        more: None,
    }));
    if d.app_protocols.iter().any(|c| c.value > 0) {
        out.push(Block::Chart(Chart::Bars {
            title: titled(s.app_protocols, s.c_flows),
            rows: d
                .app_protocols
                .iter()
                .map(|c| BarRow {
                    label: protocol_label(&c.label, s),
                    value: c.value,
                    shown: text::count(l, c.value),
                    tone: t.map_or(Tone::Series(0), |t| protocol_tone(t, &c.label)),
                })
                .collect(),
            legend: Vec::new(),
        }));
    } else {
        out.push(count_table(
            l,
            s,
            s.app_protocols,
            (Column::text(s.c_protocol), s.c_flows),
            &d.app_protocols,
            |p| protocol_label(p, s),
        ));
    }
    if let Some(chart) = count_chart(
        l,
        s,
        titled(s.server_ports, s.c_flows),
        &d.server_ports,
        plain,
    ) {
        out.push(chart);
    }

    out.push(h(2, s.servers, None));
    out.push(Block::Table(Table {
        caption: None,
        columns: vec![
            Column::text(s.c_role),
            Column::address(s.c_address),
            Column::text(s.c_name),
        ],
        rows: d
            .servers
            .iter()
            .map(|x| {
                vec![
                    // `ibm_mq` -> `IBM MQ`.
                    x.role.replace('_', " ").to_uppercase(),
                    x.ip.clone(),
                    x.name.clone().unwrap_or_default(),
                ]
            })
            .collect(),
        empty: s.empty_table.to_owned(),
        more: None,
    }));

    out.push(h(2, s.open_ports, None));
    out.push(Block::Table(Table {
        caption: None,
        columns: vec![
            Column::address(s.c_address),
            Column::text(s.c_transport),
            Column::number(s.c_port),
            Column::text(s.c_service),
            Column::text(s.c_detected),
            Column::mono(s.c_banner),
        ],
        rows: d
            .open_ports
            .iter()
            .map(|p| {
                vec![
                    p.ip.clone(),
                    p.transport.clone(),
                    p.port.to_string(),
                    p.service.clone().unwrap_or_default(),
                    p.detected.clone().unwrap_or_default(),
                    p.banner.clone().unwrap_or_default(),
                ]
            })
            .collect(),
        empty: s.empty_table.to_owned(),
        more: (d.open_port_count > d.open_ports.len() as u64)
            .then(|| i18n::shown_of(l, d.open_ports.len() as u64, d.open_port_count)),
    }));
}

fn module(l: Lang, s: &Strings, m: &ModuleData, out: &mut Vec<Block>) {
    out.push(h(2, i18n::module(l, m.module), None));
    if !m.analyzed {
        out.push(Block::Note(s.not_analyzed.to_owned()));
        return;
    }
    if !m.seen() {
        out.push(Block::Note(s.nothing_seen.to_owned()));
        return;
    }
    out.push(Block::Pairs(
        m.metrics
            .iter()
            .map(|x| {
                let value = if x.key.is_bytes() {
                    text::bytes(l, x.value)
                } else {
                    text::count(l, x.value)
                };
                (i18n::metric(l, x.key).to_owned(), value)
            })
            .collect(),
    ));
    for list in &m.lists {
        if !list.rows.is_empty() {
            let (value, count) = i18n::list_columns(l, list.key);
            let charted = charted_list(list.key);
            if charted != Charted::No
                && let Some(chart) = count_chart(
                    l,
                    s,
                    titled(i18n::list(l, list.key), count),
                    &list.rows,
                    |x| list_label(l, list.key, x),
                )
            {
                out.push(chart);
                if charted == Charted::Instead {
                    continue;
                }
            }
            out.push(count_table(
                l,
                s,
                i18n::list(l, list.key),
                (list_value_column(list.key, value), count),
                &list.rows,
                |x| list_label(l, list.key, x),
            ));
        }
    }
}

fn indicators(l: Lang, s: &Strings, i: &Indicators, out: &mut Vec<Block>) {
    out.push(Block::Table(Table {
        caption: Some(s.public_ips.to_owned()),
        columns: vec![
            Column::address(s.c_address),
            Column::text(s.c_country),
            Column::text(s.c_name),
            Column::number(s.c_bytes),
        ],
        rows: i
            .public_ips
            .iter()
            .map(|x| {
                vec![
                    x.ip.clone(),
                    x.country.clone().unwrap_or_default(),
                    x.name.clone().unwrap_or_default(),
                    text::bytes(l, x.bytes),
                ]
            })
            .collect(),
        empty: s.empty_table.to_owned(),
        more: None,
    }));
    for (caption, columns, rows) in [
        (
            s.dns_names,
            (Column::mono(s.c_name), s.c_queries),
            &i.dns_names,
        ),
        (
            s.server_names,
            (Column::mono(s.c_name), s.c_sessions),
            &i.server_names,
        ),
        (
            s.http_hosts,
            (Column::mono(s.c_host), s.c_transactions),
            &i.http_hosts,
        ),
        (s.ja3, (Column::mono(s.c_fingerprint), s.c_sessions), &i.ja3),
        (s.ja4, (Column::mono(s.c_fingerprint), s.c_sessions), &i.ja4),
    ] {
        out.push(count_table(l, s, caption, columns, rows, plain));
    }
    out.push(Block::Table(Table {
        caption: Some(s.certificates.to_owned()),
        columns: vec![
            Column::mono(s.c_sha256),
            Column::text(s.c_subject),
            Column::text(s.c_issuer),
            Column::id(s.c_expires),
            Column::number(s.c_sessions),
        ],
        rows: i
            .certificates
            .iter()
            .map(|c| {
                vec![
                    c.sha256.clone(),
                    c.subject.clone().unwrap_or_default(),
                    c.issuer.clone().unwrap_or_default(),
                    c.not_after_ns.map(text::date).unwrap_or_default(),
                    text::count(l, c.sessions),
                ]
            })
            .collect(),
        empty: s.empty_table.to_owned(),
        more: None,
    }));
    out.push(Block::Table(Table {
        caption: Some(s.extracted_files.to_owned()),
        columns: vec![
            Column::mono(s.c_sha256),
            Column::mono(s.c_file),
            Column::text(s.c_format),
            Column::number(s.c_size),
        ],
        rows: i
            .files
            .iter()
            .map(|f| {
                vec![
                    f.sha256.clone(),
                    f.name.clone().unwrap_or_default(),
                    f.format.clone().unwrap_or_default(),
                    text::bytes(l, f.size),
                ]
            })
            .collect(),
        empty: s.empty_table.to_owned(),
        more: None,
    }));
}

fn credentials(l: Lang, s: &Strings, c: &CredentialsData, shown: bool, out: &mut Vec<Block>) {
    if shown {
        out.push(Block::Warning(s.credentials_shown.to_owned()));
    } else {
        out.push(Block::Note(s.credentials_hidden.to_owned()));
    }
    out.push(Block::Pairs(vec![
        (
            i18n::section(l, Section::Credentials).to_owned(),
            text::count(l, c.total),
        ),
        (
            i18n::secret_state(l, "plaintext"),
            text::count(l, c.plaintext),
        ),
        (
            i18n::secret_state(l, "recoverable"),
            text::count(l, c.recoverable),
        ),
    ]));
    match count_chart(
        l,
        s,
        s.credentials_by_protocol.to_owned(),
        &c.by_protocol,
        str::to_uppercase,
    ) {
        Some(chart) => out.push(chart),
        None => out.push(count_table(
            l,
            s,
            s.c_protocol,
            (Column::text(s.c_protocol), s.c_credentials),
            &c.by_protocol,
            str::to_uppercase,
        )),
    }
    out.push(Block::Table(Table {
        caption: None,
        columns: vec![
            Column::text(s.c_protocol),
            Column::text(s.c_kind),
            Column::text(s.c_state),
            Column::address(s.c_client),
            Column::address(s.c_server),
            Column::text(s.c_user),
            Column::text(s.c_domain),
            Column::mono(s.c_secret),
            Column::id(s.c_flow),
            Column::time(s.c_time),
            Column::number(s.c_seen),
        ],
        rows: c
            .items
            .iter()
            .map(|x| {
                let secret = match (&x.secret, x.has_secret) {
                    (Some(v), _) => v.clone(),
                    (None, true) => s.secret_hidden.to_owned(),
                    (None, false) => s.secret_none.to_owned(),
                };
                vec![
                    x.protocol.to_uppercase(),
                    i18n::credential_kind(l, &x.kind),
                    i18n::secret_state(l, &x.state),
                    x.client.clone().unwrap_or_default(),
                    x.server.clone().unwrap_or_default(),
                    x.username.clone().unwrap_or_default(),
                    x.domain.clone().unwrap_or_default(),
                    secret,
                    opt_num(x.flow),
                    text::timestamp(x.first_ns),
                    text::count(l, x.seen),
                ]
            })
            .collect(),
        empty: s.empty_table.to_owned(),
        more: (c.total > c.items.len() as u64)
            .then(|| i18n::shown_of(l, c.items.len() as u64, c.total)),
    }));
}

fn appendix(l: Lang, s: &Strings, out: &mut Vec<Block>) {
    out.push(h(2, s.rules_applied, None));
    out.push(Block::Table(Table {
        caption: None,
        columns: vec![
            Column::mono(s.c_rule),
            Column::text(s.c_name),
            Column::text(s.c_severity),
            Column::text(s.c_condition),
        ],
        rows: crate::rules::RULES
            .iter()
            .map(|rule| {
                vec![
                    rule.id.as_str().to_owned(),
                    i18n::rule(l, rule.id).0.to_owned(),
                    i18n::severity(l, rule.severity).to_owned(),
                    i18n::rule_logic(l, rule.id),
                ]
            })
            .collect(),
        empty: s.empty_table.to_owned(),
        more: None,
    }));
    out.push(h(2, s.method, None));
    out.push(Block::Paragraph(s.method_text.to_owned()));
    out.push(Block::Note(s.evidence_note.to_owned()));
    out.push(h(2, s.limits, None));
    out.push(Block::List(
        s.limits_items.iter().map(|x| (*x).to_owned()).collect(),
    ));
}

// ---------------------------------------------------------------------------------------------
// Invisible characters

fn sanitize(doc: &mut Document) {
    // As long as the text was (at least the bound of the model): the expansion of invisible
    // characters never makes a text longer than its bound.
    let v = |x: &mut String| {
        let max = x.chars().count().max(crate::model::MAX_TEXT + 1);
        *x = text::visible_within(x, max);
    };
    v(&mut doc.title);
    v(&mut doc.subtitle);
    for (a, b) in &mut doc.header {
        v(a);
        v(b);
    }
    for block in &mut doc.blocks {
        match block {
            Block::Heading { text, .. } => v(text),
            Block::Paragraph(t) | Block::Note(t) | Block::Warning(t) => v(t),
            Block::List(items) => items.iter_mut().for_each(v),
            Block::Stats(pairs) | Block::Pairs(pairs) | Block::Contents(pairs) => {
                for (a, b) in pairs {
                    v(a);
                    v(b);
                }
            }
            Block::Table(t) => sanitize_table(t),
            Block::Chart(c) => sanitize_chart(c),
            Block::Finding(f) => {
                if let Some(t) = &mut f.evidence {
                    sanitize_table(t);
                }
            }
        }
    }
}

fn sanitize_chart(c: &mut Chart) {
    let v = |x: &mut String| {
        let max = x.chars().count().max(crate::model::MAX_TEXT + 1);
        *x = text::visible_within(x, max);
    };
    match c {
        Chart::Bars {
            title,
            rows,
            legend,
        } => {
            v(title);
            for r in rows {
                v(&mut r.label);
                v(&mut r.shown);
            }
            for p in legend.iter_mut() {
                v(&mut p.label);
            }
        }
        Chart::StackedBars { title, parts, rows } => {
            v(title);
            for p in parts.iter_mut() {
                v(&mut p.label);
            }
            for r in rows {
                v(&mut r.label);
                v(&mut r.shown);
            }
        }
        Chart::Share { title, parts } => {
            v(title);
            for r in parts {
                v(&mut r.label);
                v(&mut r.shown);
            }
        }
        Chart::TimeSeries { title, series, .. } => {
            v(title);
            for x in series.iter_mut() {
                v(&mut x.label);
            }
        }
        Chart::Events {
            title,
            legend,
            rows,
            ..
        } => {
            v(title);
            for p in legend.iter_mut() {
                v(&mut p.label);
            }
            for x in rows.iter_mut() {
                v(&mut x.label);
            }
        }
    }
}

fn sanitize_table(t: &mut Table) {
    let v = |x: &mut String| {
        let max = x.chars().count().max(crate::model::MAX_TEXT + 1);
        *x = text::visible_within(x, max);
    };
    for row in &mut t.rows {
        row.iter_mut().for_each(v);
    }
    if let Some(c) = &mut t.caption {
        v(c);
    }
}
