//! Session reports (P5.18, ADR-045): a non-technical summary and a technical report, in English
//! or French, over a session or a time range.
//!
//! Three stages, so that every format reuses the first two:
//!
//! 1. [`build`] reads the [`model::Report`] from the session database: bounded figures and top
//!    lists, and the findings of the risk [`rules`], each tied to its evidence (frames, flows);
//! 2. [`compose::compose`] turns it into a format-neutral [`doc::Document`] in the language asked
//!    for ([`i18n`]): texts translated, figures formatted, invisible characters made visible;
//! 3. a renderer draws the document: [`html::render`] writes a self-contained HTML file (no script,
//!    no external resource, a restrictive CSP, every text escaped, SVG charts generated here,
//!    [`svg`], a print layout); [`pdf::render`] writes a native A4 PDF file (P5.19, ADR-046: fonts
//!    embedded as subsets, copyable text, vector charts from the same geometry, [`chart`]).
//!
//! The crate reads the store only (`netsift-store`): the API and the CLI call it.

// The PDF layout indexes columns and lines: never by `[]` (a hostile table cannot panic).
#![deny(clippy::indexing_slicing)]

pub mod chart;
pub mod collect;
pub mod compose;
pub mod doc;
pub mod html;
pub mod i18n;
pub mod model;
pub mod options;
pub mod pdf;
pub mod rules;
pub mod svg;
pub mod text;

use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use netsift_store::{Connection, StoreError};

pub use collect::SessionInput;
pub use model::Report;
pub use options::{Format, Lang, ReportKind, ReportOptions, Section};

/// Suffix of a report being written; renamed when complete.
pub const PART_SUFFIX: &str = ".part";

#[derive(Debug, thiserror::Error)]
pub enum ReportError {
    #[error("report cancelled")]
    Cancelled,
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Pdf(#[from] pdf::PdfError),
    #[error("database error: {0}")]
    Sql(#[from] rusqlite::Error),
    #[error("cannot write the report: {0}")]
    Io(#[from] io::Error),
    #[error("the report file already exists: {}", .0.display())]
    DestinationExists(PathBuf),
}

pub type Result<T> = std::result::Result<T, ReportError>;

/// Cancellation shared with the thread that builds the report.
#[derive(Debug, Clone, Default)]
pub struct CancelFlag(Arc<AtomicBool>);

impl CancelFlag {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.0.store(true, Ordering::Relaxed);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

/// Steps of the report done, out of `total` (one per part read).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Progress {
    pub done: u32,
    pub total: u32,
}

/// How often the watcher of [`build`] looks at the cancellation flag.
const CANCEL_POLL: Duration = Duration::from_millis(20);

/// Reads the report model. Cancellation is checked between steps and interrupts a running query
/// (a watcher thread calls `sqlite3_interrupt` on the connection), so a long scan of a large
/// session stops at once. `generator` names the application and its version.
pub fn build(
    conn: &Connection,
    session: &SessionInput,
    options: &ReportOptions,
    generator: &str,
    cancel: &CancelFlag,
    progress: &mut dyn FnMut(Progress),
) -> Result<Report> {
    let done = AtomicBool::new(false);
    let interrupt = conn.get_interrupt_handle();
    let result = std::thread::scope(|scope| {
        scope.spawn(|| {
            while !done.load(Ordering::Relaxed) {
                if cancel.is_cancelled() {
                    interrupt.interrupt();
                    break;
                }
                std::thread::sleep(CANCEL_POLL);
            }
        });
        let r = collect::build(conn, session, options, generator, cancel, progress);
        done.store(true, Ordering::Relaxed);
        r
    });
    match result {
        Err(_) if cancel.is_cancelled() => Err(ReportError::Cancelled),
        other => other,
    }
}

/// The HTML file of a report.
pub fn render_html(report: &Report) -> String {
    html::render(&compose::compose(report))
}

/// The PDF file of a report.
pub fn render_pdf(report: &Report) -> Result<Vec<u8>> {
    Ok(pdf::render(&compose::compose(report))?)
}

/// Words of table cells cut across lines in the PDF of a report (prose, figures, identifiers):
/// empty unless a word is wider than the page allows. For the tests of the reports.
#[doc(hidden)]
pub fn pdf_cut_words(report: &Report) -> Result<Vec<String>> {
    Ok(pdf::cut_words(&compose::compose(report))?)
}

/// The file of a report in a format.
pub fn render(report: &Report, format: Format) -> Result<Vec<u8>> {
    match format {
        Format::Html => Ok(render_html(report).into_bytes()),
        Format::Pdf => render_pdf(report),
    }
}

/// `<dest>.part`.
pub fn part_path(dest: &Path) -> PathBuf {
    let mut s = dest.as_os_str().to_owned();
    s.push(PART_SUFFIX);
    PathBuf::from(s)
}

/// Writes `contents` to `dest` through `<dest>.part` (created new, synced, renamed); never
/// overwrites a file. Returns the size written.
pub fn write_file(contents: &[u8], dest: &Path) -> Result<u64> {
    if dest.exists() {
        return Err(ReportError::DestinationExists(dest.to_owned()));
    }
    let part = part_path(dest);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&part)
        .map_err(|e| match e.kind() {
            io::ErrorKind::AlreadyExists => ReportError::DestinationExists(part.clone()),
            _ => ReportError::Io(e),
        })?;
    let written = (|| -> io::Result<()> {
        file.write_all(contents)?;
        file.sync_all()
    })();
    drop(file);
    if let Err(e) = written.and_then(|()| {
        if dest.exists() {
            return Err(io::Error::from(io::ErrorKind::AlreadyExists));
        }
        fs::rename(&part, dest)
    }) {
        let _ = fs::remove_file(&part);
        return Err(match e.kind() {
            io::ErrorKind::AlreadyExists => ReportError::DestinationExists(dest.to_owned()),
            _ => ReportError::Io(e),
        });
    }
    Ok(contents.len() as u64)
}

/// Removes the `*.html.part` and `*.pdf.part` files of `dir` left by an interrupted report (crash,
/// kill).
pub fn remove_orphan_parts(dir: &Path) -> usize {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let suffixes: Vec<String> = Format::ALL
        .iter()
        .map(|f| format!(".{}{PART_SUFFIX}", f.extension()))
        .collect();
    entries
        .flatten()
        .filter(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            suffixes.iter().any(|s| name.ends_with(s.as_str()))
        })
        .filter(|e| fs::remove_file(e.path()).is_ok())
        .count()
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod timings;
