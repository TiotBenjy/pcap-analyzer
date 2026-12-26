//! Format-neutral document: what [`crate::compose`] writes from the model (texts translated and
//! figures formatted) and what a renderer draws (HTML now, PDF in P5.19). A renderer makes no
//! decision about content: it lays out blocks, escapes text and draws the charts from their data.
//!
//! Every string may come from the capture: renderers escape all of them.

use crate::model::Severity;
use crate::options::Lang;

#[derive(Debug, Clone, PartialEq)]
pub struct Document {
    pub lang: Lang,
    pub title: String,
    /// Session name, under the title.
    pub subtitle: String,
    /// Header lines: session, period, generated, generator...
    pub header: Vec<(String, String)>,
    pub blocks: Vec<Block>,
    /// Footer line (application, version, confidentiality).
    pub footer: String,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Block {
    /// `level` 1 (section), 2 or 3; `anchor` links the table of contents.
    Heading {
        level: u8,
        text: String,
        anchor: Option<String>,
    },
    Paragraph(String),
    /// Secondary remark (muted).
    Note(String),
    /// Warning (an incomplete session, secrets printed in clear).
    Warning(String),
    /// Bulleted list.
    List(Vec<String>),
    /// Figures shown large: label, value.
    Stats(Vec<(String, String)>),
    /// Label and value pairs.
    Pairs(Vec<(String, String)>),
    Table(Table),
    Chart(Chart),
    Finding(FindingBlock),
    /// Links to the level-1 headings: anchor, label.
    Contents(Vec<(String, String)>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Table {
    pub caption: Option<String>,
    pub columns: Vec<Column>,
    pub rows: Vec<Vec<String>>,
    /// Shown instead of an empty table.
    pub empty: String,
    /// Shown under the table when it lists only part of the items (`10 of 245 shown`).
    pub more: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Column {
    pub label: String,
    pub kind: CellKind,
}

/// How the cells of a column read and wrap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CellKind {
    /// Prose: wraps between words (the only column of a table of proofs that wraps).
    Text,
    /// Fixed width, wraps anywhere (hashes, file names, banners, secrets).
    Mono,
    /// Fixed width, never wrapped (frame and flow numbers, identifiers).
    Id,
    /// Address, `ip` or `ip:port`: never wrapped, except just before `:port`.
    Address,
    /// Timestamp: one line on screen, date and time on two lines when printed.
    Time,
    /// Figure: right-aligned, never wrapped.
    Number,
}

impl Column {
    fn new(label: impl Into<String>, kind: CellKind) -> Self {
        Self {
            label: label.into(),
            kind,
        }
    }

    pub fn text(label: impl Into<String>) -> Self {
        Self::new(label, CellKind::Text)
    }

    pub fn mono(label: impl Into<String>) -> Self {
        Self::new(label, CellKind::Mono)
    }

    pub fn id(label: impl Into<String>) -> Self {
        Self::new(label, CellKind::Id)
    }

    pub fn address(label: impl Into<String>) -> Self {
        Self::new(label, CellKind::Address)
    }

    pub fn time(label: impl Into<String>) -> Self {
        Self::new(label, CellKind::Time)
    }

    pub fn number(label: impl Into<String>) -> Self {
        Self::new(label, CellKind::Number)
    }
}

/// Charts, drawn by each renderer from their data: one geometry ([`crate::chart`]), drawn as SVG in
/// the HTML report and as vector paths in the PDF report. Texts are translated, values raw: the
/// geometry rounds the axes and formats their graduations in the language of the document.
#[derive(Debug, Clone, PartialEq)]
pub enum Chart {
    /// Horizontal bars, one per row, the formatted value written after each bar; a legend when the
    /// rows have tones of their own (findings by severity).
    Bars {
        title: String,
        rows: Vec<BarRow>,
        legend: Vec<Part>,
    },
    /// Horizontal bars split into parts (sent and received), with a legend.
    StackedBars {
        title: String,
        parts: Vec<Part>,
        rows: Vec<StackedRow>,
    },
    /// Shares of a whole: one bar 100 % wide, each part with its share in the legend.
    Share { title: String, parts: Vec<BarRow> },
    /// Values over time, stacked per series (largest first, at the bottom), with a value axis and
    /// a time axis (UTC).
    TimeSeries {
        title: String,
        /// Start of the first bucket and width of every bucket, seconds.
        start_s: i64,
        step_s: i64,
        unit: Unit,
        series: Vec<Series>,
    },
    /// Instants on a time axis, one row per item (a finding and its proofs).
    Events {
        title: String,
        from_ns: i64,
        to_ns: i64,
        legend: Vec<Part>,
        rows: Vec<EventRow>,
    },
}

impl Chart {
    pub fn title(&self) -> &str {
        match self {
            Self::Bars { title, .. }
            | Self::StackedBars { title, .. }
            | Self::Share { title, .. }
            | Self::TimeSeries { title, .. }
            | Self::Events { title, .. } => title,
        }
    }
}

/// Colour role of a mark: a series (fixed order, never cycled), the folded rest, or a severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    /// Hue of the palette, 0 to 6 (taken modulo 7), in the order of the application's palette:
    /// blue, teal, amber, violet, pink, lime, cyan (`chart::Color::Series`).
    Series(u8),
    /// One-colour rankings that are no category (names, ports, countries): a neutral grey.
    Neutral,
    Other,
    High,
    Medium,
    Low,
}

/// Unit of a value axis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unit {
    Bytes,
    Count,
}

/// A bar: label, value, formatted value, tone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BarRow {
    pub label: String,
    pub value: u64,
    pub shown: String,
    pub tone: Tone,
}

/// An entry of a legend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    pub label: String,
    pub tone: Tone,
}

/// A bar split into parts (one value per part of the chart), and its formatted total.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackedRow {
    pub label: String,
    pub values: Vec<u64>,
    pub shown: String,
}

/// A series over time: one value per bucket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Series {
    pub label: String,
    pub tone: Tone,
    pub values: Vec<u64>,
}

/// A row of instants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventRow {
    pub label: String,
    pub tone: Tone,
    pub times_ns: Vec<i64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct FindingBlock {
    pub severity: Severity,
    pub severity_label: String,
    pub title: String,
    /// What it means, in plain language.
    pub explanation: String,
    /// The recommendation, with the label of its line (technical report; the summary gathers the
    /// recommendations in a list of their own).
    pub recommendation: Option<(String, String)>,
    /// `3 flows` / `3 occurrences`...
    pub total: String,
    /// The proofs (technical report only).
    pub evidence: Option<Table>,
}
