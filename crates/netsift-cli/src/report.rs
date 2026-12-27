//! `netsift report`: write the summary or the technical report of a session (or of a time range)
//! to an HTML or PDF file, with the same code as the "Reports" view of the application (ADR-045,
//! ADR-046).

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use clap::{Args, ValueEnum};
use netsift_report::{
    CancelFlag, Format, Lang, ReportError, ReportKind, ReportOptions, Section, SessionInput,
};
use netsift_store::{Catalog, OpenMode, SessionId, SessionState, TimeRange};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum KindArg {
    Summary,
    Technical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum LangArg {
    En,
    Fr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum FormatArg {
    Html,
    Pdf,
}

impl FormatArg {
    fn format(self) -> Format {
        match self {
            Self::Html => Format::Html,
            Self::Pdf => Format::Pdf,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SectionArg {
    Findings,
    Sources,
    Traffic,
    Web,
    Files,
    Messaging,
    Local,
    Indicators,
    Credentials,
    Appendix,
}

impl SectionArg {
    fn section(self) -> Section {
        match self {
            Self::Findings => Section::Findings,
            Self::Sources => Section::Sources,
            Self::Traffic => Section::Traffic,
            Self::Web => Section::Web,
            Self::Files => Section::Files,
            Self::Messaging => Section::Messaging,
            Self::Local => Section::Local,
            Self::Indicators => Section::Indicators,
            Self::Credentials => Section::Credentials,
            Self::Appendix => Section::Appendix,
        }
    }
}

#[derive(Debug, Clone, Args)]
pub struct ReportArgs {
    /// Data directory (catalog and sessions).
    #[arg(long, default_value = ".data")]
    pub data_dir: PathBuf,
    /// Session id (see the catalog or the application).
    #[arg(long)]
    pub session: String,
    /// Which report.
    #[arg(long, value_enum, default_value = "technical")]
    pub kind: KindArg,
    /// Language of the report.
    #[arg(long, value_enum, default_value = "en")]
    pub lang: LangArg,
    /// File format.
    #[arg(long, value_enum, default_value = "html")]
    pub format: FormatArg,
    /// Sections of the technical report, comma separated (default: all).
    #[arg(long, value_enum, value_delimiter = ',')]
    pub sections: Vec<SectionArg>,
    /// Start of a time range, nanoseconds since the Unix epoch (inclusive).
    #[arg(long, requires = "to_ns")]
    pub from_ns: Option<i64>,
    /// End of a time range, nanoseconds since the Unix epoch (inclusive).
    #[arg(long, requires = "from_ns")]
    pub to_ns: Option<i64>,
    /// Print the secrets of the credentials (hidden by default).
    #[arg(long)]
    pub show_credentials: bool,
    /// File to write; never overwritten.
    #[arg(long, short)]
    pub output: PathBuf,
    /// Print the duration of each step on stderr (measurements, docs/perf/reports.md).
    #[arg(long)]
    pub timings: bool,
}

impl ReportArgs {
    fn options(&self) -> Result<ReportOptions> {
        let kind = match self.kind {
            KindArg::Summary => ReportKind::Summary,
            KindArg::Technical => ReportKind::Technical,
        };
        let lang = match self.lang {
            LangArg::En => Lang::En,
            LangArg::Fr => Lang::Fr,
        };
        let range = match (self.from_ns, self.to_ns) {
            (Some(from), Some(to)) => Some(
                TimeRange::new(from, to.saturating_add(1))
                    .context("the end of the range is before its start")?,
            ),
            _ => None,
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX));
        Ok(ReportOptions {
            range,
            show_credentials: self.show_credentials,
            generated_at_ns: now,
            ..ReportOptions::new(kind, lang)
                .with_sections(self.sections.iter().map(|s| s.section()))
        })
    }
}

/// Generator written in the reports.
fn generator() -> String {
    format!("NetSift {}", env!("CARGO_PKG_VERSION"))
}

/// Writes the report; the summary line goes to `out`.
pub fn run(args: &ReportArgs, cancel: &CancelFlag, out: &mut dyn Write) -> Result<ExitCode> {
    let id: SessionId = args.session.parse().context("invalid session id")?;
    let mut options = args.options()?;
    if args.output.exists() {
        bail!("{} already exists", args.output.display());
    }
    let catalog = Catalog::open(&args.data_dir)
        .with_context(|| format!("cannot open the catalog in {}", args.data_dir.display()))?;
    let info = catalog
        .get(&id)?
        .with_context(|| format!("session {id} does not exist"))?;
    match info.state {
        SessionState::Ready | SessionState::Incomplete => {}
        SessionState::Importing => bail!("session {id} is still being imported"),
        SessionState::Failed => bail!("the import of session {id} failed"),
    }
    let session = catalog
        .open_session(&id, OpenMode::ReadOnly)
        .with_context(|| format!("cannot open session {id}"))?;
    // A range that covers the session is dropped, as by the API (ADR-030): same report.
    let meta = |key: &str| -> Result<Option<i64>> {
        Ok(netsift_store::query::get_meta(session.conn(), key)?.and_then(|v| v.parse().ok()))
    };
    if let (Some(range), Some(first), Some(last)) = (
        options.range,
        meta("stats.first_ts")?,
        meta("stats.last_ts")?,
    ) && range.covers(first, last)
    {
        options.range = None;
    }
    let input = SessionInput {
        id: info.id.to_string(),
        name: info.name.clone(),
        state: info.state.as_str().to_owned(),
        sources: info.sources.clone(),
    };
    let mut last = std::time::Instant::now();
    let mut on_progress = |p: netsift_report::Progress| {
        if args.timings {
            let now = std::time::Instant::now();
            #[expect(
                clippy::print_stderr,
                reason = "measurements asked on the command line"
            )]
            {
                eprintln!(
                    "step {}/{}: {} ms",
                    p.done,
                    p.total,
                    now.duration_since(last).as_millis()
                );
            }
            last = now;
        }
    };
    let report = match netsift_report::build(
        session.conn(),
        &input,
        &options,
        &generator(),
        cancel,
        &mut on_progress,
    ) {
        Ok(r) => r,
        Err(ReportError::Cancelled) => return Ok(ExitCode::from(crate::ingest::EXIT_INCOMPLETE)),
        Err(e) => return Err(e.into()),
    };
    let started = std::time::Instant::now();
    let file = netsift_report::render(&report, args.format.format())?;
    if args.timings {
        #[expect(
            clippy::print_stderr,
            reason = "measurements asked on the command line"
        )]
        {
            eprintln!(
                "render {}: {} ms",
                args.format.format().as_str(),
                started.elapsed().as_millis()
            );
        }
    }
    let size = netsift_report::write_file(&file, &args.output)?;
    writeln!(
        out,
        "{}: {} report ({}), {} finding(s), {size} bytes",
        args.output.display(),
        options.kind.as_str(),
        args.format.format().as_str(),
        report.findings.len()
    )?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The demo session: the report model is fixed (`insta`), the HTML is written and safe.
    #[test]
    fn report_of_the_demo_session() {
        let tmp = tempfile::TempDir::new().unwrap();
        let data_dir = tmp.path().join("data");
        crate::demo::run(
            &crate::demo::DemoArgs {
                data_dir: data_dir.clone(),
                force: false,
            },
            &mut Vec::new(),
        )
        .unwrap();
        let catalog = Catalog::open(&data_dir).unwrap();
        let demo = catalog
            .list()
            .unwrap()
            .into_iter()
            .find(|s| s.name == "Demo chunked capture")
            .unwrap();
        let session = catalog.open_session(&demo.id, OpenMode::ReadOnly).unwrap();
        let input = SessionInput {
            id: "demo".to_owned(),
            name: demo.name.clone(),
            state: demo.state.as_str().to_owned(),
            sources: demo.sources.clone(),
        };
        let options = ReportOptions::new(ReportKind::Technical, Lang::En);
        let report = netsift_report::build(
            session.conn(),
            &input,
            &options,
            "NetSift test",
            &CancelFlag::new(),
            &mut |_| {},
        )
        .unwrap();
        insta::assert_json_snapshot!("demo_technical_model", report);
        html_snapshots(&session, &input, &report);
        no_word_cut_in_pdf_tables(&session, &input);
        let ids: Vec<&str> = report.findings.iter().map(|f| f.rule.as_str()).collect();
        for rule in ["cleartext-credentials", "crackable-hashes", "sip-scanner"] {
            assert!(ids.contains(&rule), "{rule} missing: {ids:?}");
        }
        drop(session);

        // The command writes the file once.
        let output = tmp.path().join("report.html");
        let args = ReportArgs {
            data_dir: data_dir.clone(),
            session: demo.id.to_string(),
            kind: KindArg::Summary,
            lang: LangArg::Fr,
            format: FormatArg::Html,
            sections: Vec::new(),
            from_ns: None,
            to_ns: None,
            show_credentials: false,
            output: output.clone(),
            timings: false,
        };
        let mut out = Vec::new();
        assert_eq!(
            run(&args, &CancelFlag::new(), &mut out).unwrap(),
            ExitCode::SUCCESS
        );
        let html = std::fs::read_to_string(&output).unwrap();
        assert!(html.contains("<html lang=\"fr\">"));
        assert!(html.contains("Synthèse de la capture réseau"));
        assert!(
            String::from_utf8(out)
                .unwrap()
                .contains("summary report (html)")
        );
        assert!(run(&args, &CancelFlag::new(), &mut Vec::new()).is_err());

        // A range that covers the session is the whole session.
        let covering = ReportArgs {
            output: tmp.path().join("covering.html"),
            from_ns: Some(0),
            to_ns: Some(i64::MAX - 1),
            lang: LangArg::En,
            ..args.clone()
        };
        run(&covering, &CancelFlag::new(), &mut Vec::new()).unwrap();
        let html = std::fs::read_to_string(&covering.output).unwrap();
        assert!(html.contains("(whole session)"));
        assert!(!html.contains("covers a time range"));

        pdf_reports(tmp.path(), &args);

        // A cancelled run writes nothing.
        let cancelled = CancelFlag::new();
        cancelled.cancel();
        let other = ReportArgs {
            output: tmp.path().join("cancelled.html"),
            ..args
        };
        assert_eq!(
            run(&other, &cancelled, &mut Vec::new()).unwrap(),
            ExitCode::from(crate::ingest::EXIT_INCOMPLETE)
        );
        assert!(!other.output.exists());
    }

    /// The HTML of the demo reports, fixed: a change of the renderers shows here.
    fn html_snapshots(
        session: &netsift_store::Session,
        input: &SessionInput,
        technical: &netsift_report::Report,
    ) {
        insta::assert_snapshot!(
            "demo_technical_html",
            netsift_report::render_html(technical)
        );
        let summary = netsift_report::build(
            session.conn(),
            input,
            &ReportOptions::new(ReportKind::Summary, Lang::Fr),
            "NetSift test",
            &CancelFlag::new(),
            &mut |_| {},
        )
        .unwrap();
        insta::assert_snapshot!(
            "demo_summary_fr_html",
            netsift_report::render_html(&summary)
        );
        // The summary fits on two pages (docs/specs/reports.md), with every finding of the demo,
        // in both languages.
        let en = netsift_report::build(
            session.conn(),
            input,
            &ReportOptions::new(ReportKind::Summary, Lang::En),
            "NetSift test",
            &CancelFlag::new(),
            &mut |_| {},
        )
        .unwrap();
        for report in [&summary, &en] {
            let pdf = netsift_report::render_pdf(report).unwrap();
            let xmp = String::from_utf8_lossy(&pdf);
            let pages = xmp
                .split_once("<xmpTPg:NPages>")
                .and_then(|(_, rest)| rest.split_once('<'))
                .map(|(n, _)| n.to_owned());
            assert_eq!(
                pages.as_deref(),
                Some("2"),
                "pages of the summary ({:?})",
                report.lang
            );
        }
    }

    /// No word of a table cell is cut across lines in the PDF of the demo reports (hashes,
    /// secrets and file names aside): the columns widen to their longest word.
    fn no_word_cut_in_pdf_tables(session: &netsift_store::Session, input: &SessionInput) {
        for kind in [ReportKind::Summary, ReportKind::Technical] {
            for lang in [Lang::En, Lang::Fr] {
                let report = netsift_report::build(
                    session.conn(),
                    input,
                    &ReportOptions::new(kind, lang),
                    "NetSift test",
                    &CancelFlag::new(),
                    &mut |_| {},
                )
                .unwrap();
                let cut = netsift_report::pdf_cut_words(&report).unwrap();
                assert!(cut.is_empty(), "{kind:?} {lang:?}: words cut {cut:?}");
            }
        }
    }

    /// The same report in PDF, for both kinds.
    fn pdf_reports(dir: &std::path::Path, args: &ReportArgs) {
        for kind in [KindArg::Summary, KindArg::Technical] {
            let pdf = ReportArgs {
                output: dir.join(format!("{kind:?}.pdf")),
                format: FormatArg::Pdf,
                kind,
                ..args.clone()
            };
            let mut out = Vec::new();
            run(&pdf, &CancelFlag::new(), &mut out).unwrap();
            let bytes = std::fs::read(&pdf.output).unwrap();
            assert!(bytes.starts_with(b"%PDF-1."));
            assert!(String::from_utf8(out).unwrap().contains("report (pdf)"));
        }
    }

    #[test]
    fn inverted_range_is_refused() {
        let args = ReportArgs {
            data_dir: ".data".into(),
            session: "x".to_owned(),
            kind: KindArg::Technical,
            lang: LangArg::En,
            format: FormatArg::Html,
            sections: vec![SectionArg::Web, SectionArg::Findings],
            from_ns: Some(10),
            to_ns: Some(5),
            show_credentials: false,
            output: "x.html".into(),
            timings: false,
        };
        assert!(args.options().is_err());
        let ok = ReportArgs {
            from_ns: Some(5),
            to_ns: Some(10),
            ..args
        };
        let o = ok.options().unwrap();
        assert_eq!(o.sections, [Section::Findings, Section::Web]);
        assert_eq!(o.range, TimeRange::new(5, 11));
    }
}
