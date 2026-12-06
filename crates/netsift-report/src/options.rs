//! What the caller asks for: which report, in which language, with which sections, over which
//! period, and whether the secrets of the credentials may appear.

use netsift_store::TimeRange;
use serde::Serialize;

/// The two reports of P5.18.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportKind {
    /// One or two pages for a non-technical reader: period, volume, what was seen, risks in plain
    /// language, recommendations.
    Summary,
    /// Every section, with the evidence of each finding.
    Technical,
}

impl ReportKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Summary => "summary",
            Self::Technical => "technical",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "summary" => Some(Self::Summary),
            "technical" => Some(Self::Technical),
            _ => None,
        }
    }
}

/// Language of the report (independent from the language of the interface).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Lang {
    En,
    Fr,
}

impl Lang {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Fr => "fr",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "en" => Some(Self::En),
            "fr" => Some(Self::Fr),
            _ => None,
        }
    }
}

/// File format of a report (P5.19): both are drawn from the same document ([`crate::doc`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    /// Self-contained HTML file ([`crate::html`]).
    Html,
    /// Native PDF file, A4 ([`crate::pdf`]).
    Pdf,
}

impl Format {
    pub const ALL: [Self; 2] = [Self::Html, Self::Pdf];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Html => "html",
            Self::Pdf => "pdf",
        }
    }

    /// Extension of the file, without the dot.
    pub fn extension(self) -> &'static str {
        self.as_str()
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.as_str() == s)
    }
}

/// Sections of the technical report, in the order of the document. The summary has a fixed
/// layout and ignores them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Section {
    /// Risk findings and their evidence.
    Findings,
    /// Source files, integrity of the chunks, anomalies.
    Sources,
    /// Hosts, conversations, flows, servers, open ports.
    Traffic,
    /// DNS, HTTP, TLS.
    Web,
    /// SMB, FTP, documents.
    Files,
    /// MQTT, MQTT-SN, IBM MQ, SIP, Telnet.
    Messaging,
    /// ARP, Ethernet, SSDP.
    Local,
    /// IP addresses, domains, fingerprints.
    Indicators,
    /// Credentials (secrets masked unless asked otherwise).
    Credentials,
    /// Rules applied, method and limits.
    Appendix,
}

impl Section {
    pub const ALL: [Self; 10] = [
        Self::Findings,
        Self::Sources,
        Self::Traffic,
        Self::Web,
        Self::Files,
        Self::Messaging,
        Self::Local,
        Self::Indicators,
        Self::Credentials,
        Self::Appendix,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Findings => "findings",
            Self::Sources => "sources",
            Self::Traffic => "traffic",
            Self::Web => "web",
            Self::Files => "files",
            Self::Messaging => "messaging",
            Self::Local => "local",
            Self::Indicators => "indicators",
            Self::Credentials => "credentials",
            Self::Appendix => "appendix",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|x| x.as_str() == s)
    }
}

/// Options of one report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportOptions {
    pub kind: ReportKind,
    pub lang: Lang,
    /// Sections of the technical report, sorted and deduplicated by [`ReportOptions::new`]; empty
    /// means every section.
    pub sections: Vec<Section>,
    /// Period of the report (ADR-030 semantics); `None`: the whole session.
    pub range: Option<TimeRange>,
    /// Print the secrets of the credentials (plain-text passwords, hashcat lines). Off by default:
    /// the report shows that a secret exists, never its value.
    pub show_credentials: bool,
    /// Wall-clock time written in the report, nanoseconds since the epoch (given by the caller so
    /// that a report is reproducible).
    pub generated_at_ns: i64,
}

impl ReportOptions {
    pub fn new(kind: ReportKind, lang: Lang) -> Self {
        Self {
            kind,
            lang,
            sections: Vec::new(),
            range: None,
            show_credentials: false,
            generated_at_ns: 0,
        }
    }

    /// Sets the sections (sorted, deduplicated; empty: all).
    #[must_use]
    pub fn with_sections(mut self, sections: impl IntoIterator<Item = Section>) -> Self {
        let mut s: Vec<Section> = sections.into_iter().collect();
        s.sort_unstable();
        s.dedup();
        self.sections = s;
        self
    }

    /// True when the section is part of the report. The summary reads the findings and the traffic
    /// figures whatever the selection.
    pub fn has(&self, section: Section) -> bool {
        match self.kind {
            ReportKind::Summary => matches!(section, Section::Findings | Section::Traffic),
            ReportKind::Technical => self.sections.is_empty() || self.sections.contains(&section),
        }
    }

    /// The sections of the report, in document order.
    pub fn effective_sections(&self) -> Vec<Section> {
        Section::ALL.into_iter().filter(|s| self.has(*s)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sections_are_sorted_and_deduplicated() {
        let o = ReportOptions::new(ReportKind::Technical, Lang::En).with_sections([
            Section::Web,
            Section::Findings,
            Section::Web,
        ]);
        assert_eq!(o.sections, [Section::Findings, Section::Web]);
        assert!(o.has(Section::Web));
        assert!(!o.has(Section::Sources));
        let all = ReportOptions::new(ReportKind::Technical, Lang::En);
        assert_eq!(all.effective_sections(), Section::ALL);
        let summary =
            ReportOptions::new(ReportKind::Summary, Lang::Fr).with_sections([Section::Web]);
        assert_eq!(
            summary.effective_sections(),
            [Section::Findings, Section::Traffic]
        );
    }

    #[test]
    fn names_round_trip() {
        for s in Section::ALL {
            assert_eq!(Section::parse(s.as_str()), Some(s));
        }
        assert_eq!(ReportKind::parse("summary"), Some(ReportKind::Summary));
        assert_eq!(Lang::parse("fr"), Some(Lang::Fr));
        assert_eq!(Lang::parse("de"), None);
        for f in Format::ALL {
            assert_eq!(Format::parse(f.extension()), Some(f));
        }
        assert_eq!(Format::parse("docx"), None);
    }
}
