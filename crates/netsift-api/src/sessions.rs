//! Session routes: list, details, rename, delete, chunks and anomalies.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

use axum::extract::{Path as UrlPath, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use netsift_api_core::contract::{
    AnalysisStatus, AnomalyInfo, ChunkInfo, Page, RenameRequest, SessionSummary,
};
use netsift_api_core::extract::{ApiJson, ApiQuery};
use netsift_api_core::session::{
    DEFAULT_LIMIT, MAX_LIMIT, Stats, count, info, open_db, parse_id, session_dir,
};
use netsift_api_core::{ApiError, blocking, convert};
use netsift_store::query::{anomalies_page, chunks_page};
use netsift_store::session::SESSION_DB;
use netsift_store::{PageRequest, Session, SessionId, SessionInfo, SessionState as StoreState};
use serde::Deserialize;

use crate::ServerState;

/// Longest accepted cursor of the sessions list.
const MAX_CURSOR_LEN: usize = 128;

pub(crate) fn routes() -> Router<Arc<ServerState>> {
    Router::new()
        .route("/sessions", get(list))
        .route("/sessions/{id}", get(details).patch(rename).delete(delete))
        .route("/sessions/{id}/anomalies", get(anomalies))
        .route("/sessions/{id}/chunks", get(chunks))
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct PageQuery {
    limit: Option<u32>,
    cursor: Option<String>,
}

impl PageQuery {
    fn limit(&self) -> u32 {
        match self.limit {
            None | Some(0) => DEFAULT_LIMIT,
            Some(n) => n.min(MAX_LIMIT),
        }
    }

    fn request(self) -> PageRequest {
        PageRequest {
            limit: self.limit(),
            cursor: self.cursor,
        }
    }
}

/// Opens a session read-only (404 if it or its files are gone).
fn open(state: &ServerState, id: &SessionId) -> Result<Session, ApiError> {
    let info = info(state, id)?;
    let dir = session_dir(state, id);
    if !dir.join(netsift_store::session::SESSION_DB).is_file() {
        return Err(ApiError::NotFound);
    }
    Ok(open_db(state, dir, info.state)?)
}

/// Size and modification time of a file, `None` when absent.
type FileStamp = Option<(u64, SystemTime)>;

/// What the figures of a finished session were read from: its database and write-ahead log
/// (every commit changes one of them).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Fingerprint {
    state: StoreState,
    files: [FileStamp; 2],
}

impl Fingerprint {
    fn of(dir: &Path, state: StoreState) -> Self {
        let stamp = |name: &str| {
            let m = std::fs::metadata(dir.join(name)).ok()?;
            Some((m.len(), m.modified().ok()?))
        };
        Self {
            state,
            files: [stamp(SESSION_DB), stamp(&format!("{SESSION_DB}-wal"))],
        }
    }
}

/// What the sessions list reads from the database of a session: its figures and what it lacks
/// when an older version analyzed it (ADR-069).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Figures {
    stats: Stats,
    outdated: Option<AnalysisStatus>,
}

impl Figures {
    fn of(session: &Session, state: StoreState) -> netsift_store::Result<Self> {
        let outdated = match state {
            StoreState::Ready | StoreState::Incomplete => outdated(session)?,
            StoreState::Importing | StoreState::Failed => None,
        };
        Ok(Self {
            stats: Stats::of(session)?,
            outdated,
        })
    }
}

/// What a finished session lacks compared with an import by this build, `None` when nothing
/// (ADR-069): modules never analyzed (tables added after its import, ADR-013), analyses its
/// modules lack (migrations marked `-- reanalyze:`, older generation of the analyzers), or
/// `other` for a table added after its import that no module shows.
pub(crate) fn outdated(session: &Session) -> netsift_store::Result<Option<AnalysisStatus>> {
    let status = netsift_store::reanalysis::status(session.conn())?;
    let (modules, unmapped) =
        netsift_api_traffic::modules_of_tables(status.not_run.iter().map(String::as_str));
    let mut features: Vec<String> = status.features.iter().map(|f| (*f).to_owned()).collect();
    if unmapped && modules.is_empty() && features.is_empty() {
        features.push(OTHER_FEATURE.to_owned());
    }
    if modules.is_empty() && features.is_empty() {
        return Ok(None);
    }
    Ok(Some(AnalysisStatus {
        version: status.version,
        modules: modules.into_iter().map(str::to_owned).collect(),
        features,
    }))
}

/// Feature code of analyses a session lacks that no module nor marked migration names.
pub(crate) const OTHER_FEATURE: &str = "other";

/// Figures of the finished sessions read by the sessions list, kept while their database is
/// unchanged (P7.6): reading them opens the database of every session (about 3.5 ms each,
/// P7.2), and the list is read every few seconds during an import.
#[derive(Debug)]
pub(crate) struct SummaryCache<T = Figures>(Mutex<HashMap<SessionId, (Fingerprint, T)>>);

impl<T> Default for SummaryCache<T> {
    fn default() -> Self {
        Self(Mutex::new(HashMap::new()))
    }
}

/// Bound of [`SummaryCache`]: past it, the cache starts again.
const SUMMARY_CACHE_MAX: usize = 10_000;

impl<T: Clone> SummaryCache<T> {
    /// The figures of `id` read with the same fingerprint, or those `read` returns, kept when it
    /// succeeds.
    fn get_or_read<E>(
        &self,
        id: &SessionId,
        fingerprint: Fingerprint,
        read: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, E> {
        let lock = || self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((seen, stats)) = lock().get(id)
            && *seen == fingerprint
        {
            return Ok(stats.clone());
        }
        let stats = read()?;
        let mut cache = lock();
        if cache.len() >= SUMMARY_CACHE_MAX {
            cache.clear();
        }
        cache.insert(id.clone(), (fingerprint, stats.clone()));
        Ok(stats)
    }

    pub(crate) fn forget(&self, id: &SessionId) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id);
    }
}

/// Figures of a session for its summary, and the problem type of a finished session that cannot
/// be read (`SessionSummary::problem`). A session being imported may not have its database yet,
/// and a failed one may never have had it: zero figures, no problem. Those of a finished session
/// come from [`SummaryCache`] while its files are unchanged (taken before the read, so that a
/// change made meanwhile is read next time).
fn summary_stats(state: &ServerState, info: &SessionInfo) -> (Figures, Option<String>) {
    let dir = session_dir(state, &info.id);
    let read = || open_db(state, dir.clone(), info.state).and_then(|s| Figures::of(&s, info.state));
    let read = match info.state {
        StoreState::Ready | StoreState::Incomplete => {
            let fingerprint = Fingerprint::of(&dir, info.state);
            state.summaries.get_or_read(&info.id, fingerprint, read)
        }
        StoreState::Importing | StoreState::Failed => read(),
    };
    match read {
        Ok(stats) => (stats, None),
        Err(e) => match info.state {
            StoreState::Ready | StoreState::Incomplete => {
                let (error, log) = ApiError::of_store(e);
                if let Some(line) = log {
                    log_once(&info.id, &line);
                }
                (Figures::default(), Some(error.problem().0))
            }
            StoreState::Importing | StoreState::Failed => {
                tracing::debug!("figures of a session not readable in its state: {e}");
                (Figures::default(), None)
            }
        },
    }
}

/// Causes already logged at the error level, by session: the list is read every few seconds
/// during an import, and an unreadable session would log its cause each time.
static LOGGED: Mutex<Option<HashSet<(SessionId, String)>>> = Mutex::new(None);

/// Bound of [`LOGGED`]: past it, the set starts again (a cause may then be logged once more).
const LOGGED_MAX: usize = 1024;

/// Logs why a session cannot be read: at the error level the first time for this session and
/// cause (true), then at the debug level.
fn log_once(id: &SessionId, line: &str) -> bool {
    let first = {
        let mut logged = LOGGED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let set = logged.get_or_insert_with(HashSet::new);
        if set.len() >= LOGGED_MAX {
            set.clear();
        }
        set.insert((id.clone(), line.to_owned()))
    };
    if first {
        tracing::error!("session {id} cannot be read: {line}");
    } else {
        tracing::debug!("session {id} cannot be read: {line}");
    }
    first
}

pub(crate) fn summary(state: &ServerState, info: &SessionInfo) -> SessionSummary {
    let (Figures { stats, outdated }, problem) = summary_stats(state, info);
    let reanalyzing = state.reanalyses.is_running(&info.id);
    // A re-analysis counts the packets of the new database, not of the session shown.
    let live = state
        .imports
        .live_progress(&info.id)
        .filter(|_| !reanalyzing);
    SessionSummary {
        id: info.id.to_string(),
        name: info.name.clone(),
        sources: info
            .sources
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect(),
        created_us: convert::us(info.created_ns),
        state: convert::state(info.state),
        state_detail: public_detail(info.state, info.state_detail.as_deref()),
        first_ts_us: stats.first_ts.map(convert::us),
        last_ts_us: stats.last_ts.map(convert::us),
        source_bytes: info.source_bytes,
        packets: live.map_or(stats.packets, |p| p.packets),
        chunk_count: stats.chunks,
        anomaly_count: stats.anomalies,
        watch: state.watches.info(&info.id),
        problem,
        outdated,
        reanalyzing: reanalyzing.then_some(true),
    }
}

/// Message of a failed import as shown to clients: the engine's reason may carry paths or SQL
/// details, so it only goes to the log.
pub(crate) const FAILED_MESSAGE: &str = "import failed (details in the application log)";

/// State detail safe to expose: known fixed texts pass, a failure becomes [`FAILED_MESSAGE`],
/// anything else is dropped.
pub(crate) fn public_detail(state: StoreState, detail: Option<&str>) -> Option<String> {
    match state {
        StoreState::Failed => Some(FAILED_MESSAGE.to_owned()),
        _ => detail
            .filter(|d| {
                *d == netsift_engine::INTERRUPTED_DETAIL
                    || *d == netsift_engine::APPEND_FAILED_DETAIL
            })
            .map(str::to_owned),
    }
}

/// Cursor of the sessions list: `<created_ns>~<id>` of the last row (newest first).
fn encode_cursor(info: &SessionInfo) -> String {
    format!("{}~{}", info.created_ns, info.id)
}

fn decode_cursor(raw: &str) -> Result<(i64, String), ApiError> {
    let invalid = || ApiError::BadRequest("invalid pagination cursor".to_owned());
    if raw.len() > MAX_CURSOR_LEN {
        return Err(invalid());
    }
    let (ts, id) = raw.split_once('~').ok_or_else(invalid)?;
    Ok((ts.parse().map_err(|_| invalid())?, id.to_owned()))
}

async fn list(
    State(state): State<Arc<ServerState>>,
    ApiQuery(query): ApiQuery<PageQuery>,
) -> Result<Json<Page<SessionSummary>>, ApiError> {
    blocking(&state, move |s| {
        let limit = usize::try_from(query.limit()).unwrap_or(usize::MAX);
        let after = query.cursor.as_deref().map(decode_cursor).transpose()?;
        let all = s.with_catalog(|c| Ok(c.list()?))?;
        let total = u64::try_from(all.len()).unwrap_or(u64::MAX);
        // `Catalog::list` is ordered by (created_ns, id) descending.
        let mut rest = all.into_iter().filter(|i| {
            after
                .as_ref()
                .is_none_or(|(ts, id)| (i.created_ns, i.id.as_str()) < (*ts, id.as_str()))
        });
        let page: Vec<SessionInfo> = rest.by_ref().take(limit).collect();
        let next_cursor = if rest.next().is_some() {
            page.last().map(encode_cursor)
        } else {
            None
        };
        Ok(Page {
            items: page.iter().map(|i| summary(s, i)).collect(),
            next_cursor,
            total_estimate: Some(total),
        })
    })
    .await
    .map(Json)
}

async fn details(
    State(state): State<Arc<ServerState>>,
    UrlPath(id): UrlPath<String>,
) -> Result<Json<SessionSummary>, ApiError> {
    let id = parse_id(&id)?;
    blocking(&state, move |s| Ok(summary(s, &info(s, &id)?)))
        .await
        .map(Json)
}

async fn rename(
    State(state): State<Arc<ServerState>>,
    UrlPath(id): UrlPath<String>,
    ApiJson(req): ApiJson<RenameRequest>,
) -> Result<Json<SessionSummary>, ApiError> {
    let id = parse_id(&id)?;
    blocking(&state, move |s| {
        s.with_catalog(|c| Ok(c.rename(&id, &req.name)?))?;
        Ok(summary(s, &info(s, &id)?))
    })
    .await
    .map(Json)
}

/// Removes the session directory (database, blobs, thumbnails) and its catalog entry. The
/// source captures are only referenced, never touched.
async fn delete(
    State(state): State<Arc<ServerState>>,
    UrlPath(id): UrlPath<String>,
) -> Result<StatusCode, ApiError> {
    let id = parse_id(&id)?;
    blocking(&state, move |s| {
        // Its watch first, so that it cannot start an append on the session being deleted.
        // An append that runs keeps the session `importing`: refused below.
        s.watches.stop_and_wait(&id, crate::watches::STOP_WAIT);
        // `importing` in the catalog means a live import: interrupted ones are recovered as
        // `incomplete` at startup. It may run in another process (CLI), outside the registry.
        let running = s.imports.is_running(&id) || info(s, &id)?.state == StoreState::Importing;
        if running {
            return Err(ApiError::Conflict(
                "the import is running; cancel it first".to_owned(),
            ));
        }
        s.with_catalog(|c| Ok(c.delete(&id)?))?;
        s.summaries.forget(&id);
        s.watches.forget(&id);
        s.imports.forget(&id);
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

fn total(session: &Session, table: &str) -> Result<u64, ApiError> {
    Ok(count(session, table)?)
}

async fn chunks(
    State(state): State<Arc<ServerState>>,
    UrlPath(id): UrlPath<String>,
    ApiQuery(query): ApiQuery<PageQuery>,
) -> Result<Json<Page<ChunkInfo>>, ApiError> {
    let id = parse_id(&id)?;
    blocking(&state, move |s| {
        let session = open(s, &id)?;
        let page = chunks_page(session.conn(), &query.request())?;
        Ok(Page {
            items: page.items.into_iter().map(convert::chunk).collect(),
            next_cursor: page.next_cursor,
            total_estimate: Some(total(&session, "chunks")?),
        })
    })
    .await
    .map(Json)
}

async fn anomalies(
    State(state): State<Arc<ServerState>>,
    UrlPath(id): UrlPath<String>,
    ApiQuery(query): ApiQuery<PageQuery>,
) -> Result<Json<Page<AnomalyInfo>>, ApiError> {
    let id = parse_id(&id)?;
    blocking(&state, move |s| {
        let session = open(s, &id)?;
        let page = anomalies_page(session.conn(), &query.request())?;
        Ok(Page {
            items: page.items.into_iter().map(convert::anomaly).collect(),
            next_cursor: page.next_cursor,
            total_estimate: Some(total(&session, "anomalies")?),
        })
    })
    .await
    .map(Json)
}

#[cfg(test)]
mod log_tests {
    use super::*;

    #[test]
    fn an_unreadable_session_logs_each_cause_once_at_the_error_level() {
        let (a, b) = (SessionId::generate(), SessionId::generate());
        assert!(log_once(&a, "store error: disk I/O error"));
        assert!(!log_once(&a, "store error: disk I/O error"));
        assert!(log_once(
            &a,
            "store error: database disk image is malformed"
        ));
        assert!(log_once(&b, "store error: disk I/O error"));
    }
}

#[cfg(test)]
mod cache_tests {
    use super::*;

    #[test]
    fn the_figures_of_a_session_are_read_again_once_its_files_change() {
        let cache = SummaryCache::<Stats>::default();
        let dir = tempfile::tempdir().unwrap();
        let id = SessionId::generate();
        let db = dir.path().join(SESSION_DB);
        std::fs::write(&db, b"one").unwrap();
        let mut reads = 0;
        let mut read = |packets| {
            reads += 1;
            Ok::<_, ()>(Stats {
                packets,
                ..Stats::default()
            })
        };
        let fingerprint = || Fingerprint::of(dir.path(), StoreState::Ready);
        assert_eq!(
            cache
                .get_or_read(&id, fingerprint(), || read(1))
                .unwrap()
                .packets,
            1
        );
        assert_eq!(
            cache
                .get_or_read(&id, fingerprint(), || read(2))
                .unwrap()
                .packets,
            1
        );
        // A commit grows the WAL (or the database): read again.
        std::fs::write(dir.path().join(format!("{SESSION_DB}-wal")), b"frame").unwrap();
        assert_eq!(
            cache
                .get_or_read(&id, fingerprint(), || read(3))
                .unwrap()
                .packets,
            3
        );
        std::fs::write(&db, b"one more").unwrap();
        assert_eq!(
            cache
                .get_or_read(&id, fingerprint(), || read(4))
                .unwrap()
                .packets,
            4
        );
        // Another state: read again.
        let incomplete = Fingerprint::of(dir.path(), StoreState::Incomplete);
        assert_eq!(
            cache
                .get_or_read(&id, incomplete, || read(5))
                .unwrap()
                .packets,
            5
        );
        // A failed read is not kept; a forgotten session is read again.
        assert!(cache.get_or_read(&id, fingerprint(), || Err(())).is_err());
        assert_eq!(
            cache
                .get_or_read(&id, fingerprint(), || read(6))
                .unwrap()
                .packets,
            6
        );
        cache.forget(&id);
        assert_eq!(
            cache
                .get_or_read(&id, fingerprint(), || read(7))
                .unwrap()
                .packets,
            7
        );
        drop(read);
        assert_eq!(reads, 6);
    }
}
