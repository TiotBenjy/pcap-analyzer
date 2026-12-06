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

/// Charts, drawn by each renderer from their data (SVG for HTML).
#[derive(Debug, Clone, PartialEq)]
pub enum Chart {
    /// Horizontal bars: label, value, formatted value.
    Bars {
        title: String,
        rows: Vec<(String, u64, String)>,
    },
    /// Values over time (one bar per bucket), with axis labels already formatted.
    Series {
        title: String,
        values: Vec<u64>,
        /// Label of the highest value of the vertical axis.
        max_label: String,
        /// First and last instants of the horizontal axis.
        start_label: String,
        end_label: String,
    },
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
