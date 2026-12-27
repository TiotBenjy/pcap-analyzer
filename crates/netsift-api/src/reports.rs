//! Report routes (`docs/specs/reports.md`, ADR-045), on the model of Save PCAP (ADR-021).
//!
//! | Method | Path | Response |
//! |---|---|---|
//! | POST | `/sessions/{id}/reports` | 202 [`ReportJob`] |
//! | GET | `/sessions/{id}/reports` | [`ReportJob`] list, newest first |
//! | GET | `/reports/{job}` | [`ReportJob`] |
//! | POST | `/reports/{job}/cancel` | [`ReportJob`] |
//! | GET | `/reports/{job}/file` | the HTML or PDF file, attachment (never rendered by the webview) |
//!
//! The request is checked synchronously (session state, range), then a dedicated thread builds
//! the report with [`netsift_report::build`] and writes it into `<data_dir>/exports/` under a name
//! chosen by the server. Like every mutation, the `POST` is refused by a read-only server.

use std::panic::AssertUnwindSafe;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use axum::extract::{Path as UrlPath, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::get;
use axum::{Json, Router};
use netsift_api_core::extract::ApiJson;
use netsift_api_core::range::RangeParams;
use netsift_api_core::session::{open_ready, parse_id};
use netsift_api_core::{ApiError, blocking};
use netsift_report::{
    CancelFlag, Format, Lang, ReportError, ReportKind, ReportOptions, Section, SessionInput,
};
use netsift_store::{Session, SessionId, SessionInfo};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use ts_rs::TS;

use crate::ServerState;
use crate::exports::{
    ExportFailure, ExportState, MAX_FINISHED, attachment, exports_dir, failure, lock, now_us,
    part_path, remove_own_file, stream,
};

/// Reports allowed to run at the same time.
pub(crate) const MAX_RUNNING: usize = 2;

pub(crate) fn routes() -> Router<Arc<ServerState>> {
    Router::new()
        .route("/sessions/{id}/reports", get(list).post(start))
        .route("/reports/{job}", get(status))
        .route("/reports/{job}/cancel", axum::routing::post(cancel))
        .route("/reports/{job}/file", get(file))
}

/// Which report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, rename = "ReportKind")]
#[serde(rename_all = "snake_case")]
pub enum ReportKindDto {
    Summary,
    Technical,
}

/// Language of the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "snake_case")]
pub enum ReportLang {
    En,
    Fr,
}

/// File format of the report (P5.19, ADR-046).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "snake_case")]
pub enum ReportFormat {
    /// Self-contained HTML file.
    #[default]
    Html,
    /// Native PDF file (A4).
    Pdf,
}

impl ReportFormat {
    fn engine(self) -> Format {
        match self {
            Self::Html => Format::Html,
            Self::Pdf => Format::Pdf,
        }
    }
}

/// Sections of the technical report, in document order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "snake_case")]
pub enum ReportSection {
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

impl ReportSection {
    fn engine(self) -> Section {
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

/// `POST /sessions/{id}/reports` body. Any other field (a file name, a path) is ignored.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, TS)]
#[ts(export)]
pub struct ReportRequest {
    pub kind: ReportKindDto,
    pub lang: ReportLang,
    /// File format; absent: HTML.
    #[serde(default)]
    #[ts(optional)]
    pub format: Option<ReportFormat>,
    /// Sections of the technical report; absent or empty: all of them. Ignored by the summary.
    #[serde(default)]
    #[ts(optional)]
    pub sections: Option<Vec<ReportSection>>,
    /// Time range, microseconds, inclusive bounds (ADR-030); absent: the whole session.
    #[serde(default)]
    #[ts(optional)]
    pub from_us: Option<i64>,
    #[serde(default)]
    #[ts(optional)]
    pub to_us: Option<i64>,
    /// Print the secrets of the credentials. Off unless sent `true`.
    #[serde(default)]
    #[ts(optional)]
    pub show_credentials: Option<bool>,
}

/// State of a report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct ReportJob {
    pub id: String,
    pub session_id: String,
    pub kind: ReportKindDto,
    pub lang: ReportLang,
    pub format: ReportFormat,
    /// Sections asked for (empty: all).
    pub sections: Vec<ReportSection>,
    pub from_us: Option<i64>,
    pub to_us: Option<i64>,
    pub show_credentials: bool,
    pub state: ExportState,
    /// Name of the file, chosen by the server.
    pub file_name: String,
    /// Absolute path of the exports folder (desktop: opened with the opener plugin).
    pub folder: String,
    /// Absolute path of the file once written (desktop: opened with the opener plugin, in the
    /// default browser, never in the webview).
    pub path: Option<String>,
    /// Steps of the report done, out of `steps_total`.
    pub steps_done: u32,
    pub steps_total: u32,
    /// Risk findings of the report, once written.
    pub findings: Option<u32>,
    pub bytes_written: u64,
    pub error: Option<ExportFailure>,
    /// Wall-clock creation time, microseconds since the epoch.
    pub created_at_us: i64,
}

// ---------------------------------------------------------------------------------------------
// Registry

struct Job {
    session: String,
    cancel: CancelFlag,
    format: Format,
    dest: PathBuf,
    status: Mutex<ReportJob>,
}

impl Job {
    fn snapshot(&self) -> ReportJob {
        lock(&self.status).clone()
    }

    fn update(&self, f: impl FnOnce(&mut ReportJob)) {
        f(&mut lock(&self.status));
    }

    fn is_finished(&self) -> bool {
        lock(&self.status).state != ExportState::Running
    }
}

pub(crate) struct Registry {
    /// Oldest first.
    jobs: Mutex<Vec<(String, Arc<Job>)>>,
    next: AtomicU64,
    running: Mutex<Vec<(u64, CancelFlag)>>,
    active: watch::Sender<usize>,
}

impl Registry {
    pub(crate) fn new() -> Self {
        Self {
            jobs: Mutex::new(Vec::new()),
            next: AtomicU64::new(0),
            running: Mutex::new(Vec::new()),
            active: watch::Sender::new(0),
        }
    }

    fn get(&self, id: &str) -> Option<Arc<Job>> {
        lock(&self.jobs)
            .iter()
            .find(|(k, _)| k == id)
            .map(|(_, j)| Arc::clone(j))
    }

    fn insert(&self, id: String, job: Arc<Job>) {
        let mut jobs = lock(&self.jobs);
        jobs.push((id, job));
        let finished = jobs.iter().filter(|(_, j)| j.is_finished()).count();
        let mut excess = finished.saturating_sub(MAX_FINISHED);
        jobs.retain(|(_, j)| {
            if excess > 0 && j.is_finished() {
                excess -= 1;
                false
            } else {
                true
            }
        });
    }

    /// Reports running now.
    pub(crate) fn running_count(&self) -> usize {
        lock(&self.running).len()
    }

    /// True while a report of the session `id` runs (it reads the session database: a re-analysis
    /// could not replace it, ADR-069).
    pub(crate) fn is_running_for(&self, id: &SessionId) -> bool {
        lock(&self.jobs)
            .iter()
            .any(|(_, j)| j.session == id.as_str() && !j.is_finished())
    }

    /// Names of the files that running reports are writing.
    pub(crate) fn running_files(&self) -> Vec<String> {
        lock(&self.jobs)
            .iter()
            .filter(|(_, j)| !j.is_finished())
            .map(|(_, j)| lock(&j.status).file_name.clone())
            .collect()
    }

    pub(crate) fn cancel_all(&self) {
        for (_, flag) in lock(&self.running).iter() {
            flag.cancel();
        }
    }

    pub(crate) async fn wait_idle(&self) {
        let mut rx = self.active.subscribe();
        let _ = rx.wait_for(|n| *n == 0).await;
    }
}

/// Counts a live report thread; removed when dropped.
pub(crate) struct Running {
    state: Arc<ServerState>,
    key: u64,
}

impl Running {
    pub(crate) fn new(state: &Arc<ServerState>, cancel: &CancelFlag) -> Result<Self, ApiError> {
        let registry = &state.reports;
        let key = registry.next.fetch_add(1, Ordering::Relaxed);
        {
            let mut running = lock(&registry.running);
            if running.len() >= MAX_RUNNING {
                return Err(ApiError::Feature {
                    status: StatusCode::CONFLICT,
                    kind: "too-many-reports",
                    title: "Too many reports running",
                });
            }
            running.push((key, cancel.clone()));
            registry.active.send_replace(running.len());
        }
        if state.is_shutting_down() {
            cancel.cancel();
        }
        Ok(Self {
            state: Arc::clone(state),
            key,
        })
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let registry = &self.state.reports;
        let mut running = lock(&registry.running);
        running.retain(|(k, _)| *k != self.key);
        registry.active.send_replace(running.len());
    }
}

// ---------------------------------------------------------------------------------------------
// Routes

/// Generator written in the reports: application and version.
fn generator() -> String {
    format!("NetSift {}", env!("CARGO_PKG_VERSION"))
}

/// File name chosen by the server: `netsift-<session>-<kind>-<lang>-<job>.<html|pdf>`, only
/// `[a-z0-9-]` before the extension (no client text, no traversal).
fn file_name(
    session: &SessionId,
    kind: ReportKind,
    lang: Lang,
    format: Format,
    job: &str,
) -> String {
    let session = session.as_str().get(..8).unwrap_or_default().to_lowercase();
    let job = job
        .get(job.len().saturating_sub(8)..)
        .unwrap_or_default()
        .to_lowercase();
    format!(
        "netsift-{session}-{}-{}-{job}.{}",
        kind.as_str(),
        lang.as_str(),
        format.extension()
    )
}

/// Problem of a report error (internal details logged, never returned).
fn report_error(e: ReportError) -> ApiError {
    match e {
        ReportError::Store(inner) => inner.into(),
        other => {
            tracing::error!("report failed: {other}");
            ApiError::Internal
        }
    }
}

fn session_input(info: &SessionInfo) -> SessionInput {
    SessionInput {
        id: info.id.to_string(),
        name: info.name.clone(),
        state: info.state.as_str().to_owned(),
        sources: info.sources.clone(),
    }
}

async fn start(
    State(state): State<Arc<ServerState>>,
    UrlPath(id): UrlPath<String>,
    ApiJson(request): ApiJson<ReportRequest>,
) -> Result<(StatusCode, Json<ReportJob>), ApiError> {
    let id = parse_id(&id)?;
    crate::reanalyze::refuse_while_reanalyzed(&state, &id)?;
    let params = RangeParams {
        from_us: request.from_us,
        to_us: request.to_us,
    };
    params.validate()?;
    let kind = match request.kind {
        ReportKindDto::Summary => ReportKind::Summary,
        ReportKindDto::Technical => ReportKind::Technical,
    };
    let lang = match request.lang {
        ReportLang::En => Lang::En,
        ReportLang::Fr => Lang::Fr,
    };
    let format = request.format.unwrap_or_default();
    let sections = request.sections.clone().unwrap_or_default();
    let show_credentials = request.show_credentials == Some(true);
    let cancel = CancelFlag::new();
    let running = Running::new(&state, &cancel)?;
    let session_id = id.clone();
    let (info, session, range): (SessionInfo, Session, _) = blocking(&state, move |s| {
        let (info, session) = open_ready(s, &session_id)?;
        let range = params.resolve(&session)?;
        let dir = exports_dir(s);
        std::fs::create_dir_all(&dir).map_err(|e| {
            tracing::error!("cannot create the exports folder: {e}");
            ApiError::Internal
        })?;
        Ok((info, session, range))
    })
    .await?;

    let options = ReportOptions {
        range,
        show_credentials,
        generated_at_ns: now_us().saturating_mul(1000),
        ..ReportOptions::new(kind, lang).with_sections(sections.iter().map(|s| s.engine()))
    };
    let job_id = SessionId::generate().to_string();
    let name = file_name(&id, kind, lang, format.engine(), &job_id);
    let folder = exports_dir(&state);
    let dest = folder.join(&name);
    let job = Arc::new(Job {
        session: id.to_string(),
        cancel: cancel.clone(),
        format: format.engine(),
        dest: dest.clone(),
        status: Mutex::new(ReportJob {
            id: job_id.clone(),
            session_id: id.to_string(),
            kind: request.kind,
            lang: request.lang,
            format,
            sections,
            from_us: request.from_us,
            to_us: request.to_us,
            show_credentials,
            state: ExportState::Running,
            file_name: name,
            folder: folder.to_string_lossy().into_owned(),
            path: None,
            steps_done: 0,
            steps_total: 0,
            findings: None,
            bytes_written: 0,
            error: None,
            created_at_us: now_us(),
        }),
    });
    state.reports.insert(job_id, Arc::clone(&job));
    let thread_job = Arc::clone(&job);
    let input = session_input(&info);
    let spawned = std::thread::Builder::new()
        .name("netsift-report".to_owned())
        .spawn(move || run(&thread_job, &session, &input, &options, running));
    if let Err(e) = spawned {
        tracing::error!("cannot start the report thread: {e}");
        job.update(|s| {
            s.state = ExportState::Failed;
            s.error = Some(failure(&ApiError::Internal));
        });
    }
    Ok((StatusCode::ACCEPTED, Json(job.snapshot())))
}

/// Body of the report thread.
fn run(
    job: &Job,
    session: &Session,
    input: &SessionInput,
    options: &ReportOptions,
    running: Running,
) {
    let _running = running;
    let build = || {
        netsift_report::build(
            session.conn(),
            input,
            options,
            &generator(),
            &job.cancel,
            &mut |p| {
                job.update(|s| {
                    s.steps_done = p.done;
                    s.steps_total = p.total;
                });
            },
        )
        .and_then(|report| {
            if job.cancel.is_cancelled() {
                return Err(ReportError::Cancelled);
            }
            let findings = u32::try_from(report.findings.len()).unwrap_or(u32::MAX);
            let file = netsift_report::render(&report, job.format)?;
            // Rendering a long PDF takes a moment: a cancellation meanwhile writes nothing.
            if job.cancel.is_cancelled() {
                return Err(ReportError::Cancelled);
            }
            netsift_report::write_file(&file, &job.dest).map(|n| (n, findings))
        })
    };
    // A panic ends the job `failed` instead of leaving it `running` forever.
    let result = std::panic::catch_unwind(AssertUnwindSafe(build)).unwrap_or_else(|_| {
        tracing::error!("the report thread panicked");
        Err(ReportError::Io(std::io::Error::other("report panicked")))
    });
    finish(job, result);
}

/// Records the end of a report, with the same rule as an export (`exports::finish`): a report
/// that ends `cancelled` or `failed` leaves no file of its own, one complete when its cancellation
/// arrived included; a file that already existed is never touched.
fn finish(job: &Job, result: Result<(u64, u32), ReportError>) {
    job.update(|s| match result {
        Ok(_) if job.cancel.is_cancelled() => {
            remove_own_file(&job.dest);
            s.state = ExportState::Cancelled;
        }
        Ok((bytes, findings)) => {
            s.state = ExportState::Done;
            s.bytes_written = bytes;
            s.findings = Some(findings);
            s.steps_done = s.steps_total;
            s.path = Some(job.dest.to_string_lossy().into_owned());
        }
        Err(ReportError::DestinationExists(_)) => {
            s.state = ExportState::Failed;
            s.error = Some(failure(&ApiError::Internal));
            tracing::error!("report failed: its file already exists");
        }
        Err(e) => {
            remove_own_file(&part_path(&job.dest));
            if matches!(e, ReportError::Cancelled) {
                s.state = ExportState::Cancelled;
            } else {
                s.state = ExportState::Failed;
                s.error = Some(failure(&report_error(e)));
            }
        }
    });
}

fn job(state: &ServerState, raw: &str) -> Result<Arc<Job>, ApiError> {
    // Same alphabet and length as session ids: anything else is unknown.
    let id: SessionId = raw.parse().map_err(|_| ApiError::NotFound)?;
    state.reports.get(id.as_str()).ok_or(ApiError::NotFound)
}

async fn list(
    State(state): State<Arc<ServerState>>,
    UrlPath(id): UrlPath<String>,
) -> Result<Json<Vec<ReportJob>>, ApiError> {
    let id = parse_id(&id)?;
    let jobs = lock(&state.reports.jobs)
        .iter()
        .rev()
        .filter(|(_, j)| j.session == id.as_str())
        .map(|(_, j)| j.snapshot())
        .collect();
    Ok(Json(jobs))
}

async fn status(
    State(state): State<Arc<ServerState>>,
    UrlPath(raw): UrlPath<String>,
) -> Result<Json<ReportJob>, ApiError> {
    Ok(Json(job(&state, &raw)?.snapshot()))
}

/// Asks a running report to stop (it ends `cancelled`, nothing written); no effect on a finished
/// one.
async fn cancel(
    State(state): State<Arc<ServerState>>,
    UrlPath(raw): UrlPath<String>,
) -> Result<Json<ReportJob>, ApiError> {
    let job = job(&state, &raw)?;
    job.cancel.cancel();
    Ok(Json(job.snapshot()))
}

/// The report file (web mode download), as an attachment: the browser saves it, the webview never
/// renders it.
async fn file(
    State(state): State<Arc<ServerState>>,
    UrlPath(raw): UrlPath<String>,
) -> Result<Response, ApiError> {
    let job = job(&state, &raw)?;
    let snapshot = job.snapshot();
    if snapshot.state != ExportState::Done {
        return Err(ApiError::Conflict("the report is not finished".to_owned()));
    }
    let file = tokio::fs::File::open(&job.dest)
        .await
        .map_err(|_| ApiError::NotFound)?;
    let len = file.metadata().await.map_err(|_| ApiError::NotFound)?.len();
    Ok(attachment(stream(file), len, &snapshot.file_name))
}

/// Removes the partial reports left in the exports folder by an interrupted run.
pub(crate) fn remove_orphans(data_dir: &std::path::Path) {
    let removed = netsift_report::remove_orphan_parts(&data_dir.join(crate::exports::EXPORTS_DIR));
    if removed > 0 {
        tracing::info!(removed, "interrupted report files removed");
    }
}

#[cfg(test)]
mod tests;
