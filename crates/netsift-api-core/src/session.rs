//! Sessions as seen by the routes: ids, directories, catalog entries, opening (with the upgrade
//! policy of ADR-013) and the figures of a session database.

use std::path::PathBuf;

use netsift_store_core::catalog::SESSIONS_DIR;
use netsift_store_core::query::get_meta;
use netsift_store_core::{
    OpenMode, Session, SessionId, SessionInfo, SessionState as StoreState, Upgrade,
};

use crate::{ApiError, AppState};

/// Default and largest page sizes of the list routes.
pub const DEFAULT_LIMIT: u32 = 100;
pub const MAX_LIMIT: u32 = 1000;

/// Unknown or malformed ids are 404, like missing sessions.
pub fn parse_id(raw: &str) -> Result<SessionId, ApiError> {
    raw.parse().map_err(|_| ApiError::NotFound)
}

pub fn session_dir(state: &AppState, id: &SessionId) -> PathBuf {
    state.config.data_dir.join(SESSIONS_DIR).join(id.as_str())
}

/// Catalog entry, or 404.
pub fn info(state: &AppState, id: &SessionId) -> Result<SessionInfo, ApiError> {
    state
        .with_catalog(|c| Ok(c.get(id)?))?
        .ok_or(ApiError::NotFound)
}

/// Upgrades of older sessions are applied, except on a read-only server: an upgrade cannot be
/// undone, so a mere read would make the session unreadable by the previous version (ADR-013).
pub fn upgrade_policy(state: &AppState) -> Upgrade {
    if state.config.read_only {
        Upgrade::Refuse
    } else {
        Upgrade::Apply
    }
}

/// Opens a session database for reading. Finished sessions (`ready`, `incomplete`) created by an
/// older build are upgraded first (ADR-013); one being imported, or failed, is never written.
pub fn open_db(
    state: &AppState,
    dir: PathBuf,
    session_state: StoreState,
) -> netsift_store_core::Result<Session> {
    match session_state {
        StoreState::Ready | StoreState::Incomplete => {
            Session::open_finished(dir, upgrade_policy(state), state.store.steps)
        }
        StoreState::Importing | StoreState::Failed => Session::open(dir, OpenMode::ReadOnly),
    }
}

/// Opens a session whose data can be shown: 404 when unknown, 409 while importing or failed.
/// A session created by an older build is upgraded first, except on a read-only server (ADR-013).
pub fn open_ready(state: &AppState, id: &SessionId) -> Result<(SessionInfo, Session), ApiError> {
    let info = info(state, id)?;
    match info.state {
        StoreState::Importing => {
            return Err(ApiError::Conflict(
                "the session is still being imported".to_owned(),
            ));
        }
        StoreState::Failed => return Err(ApiError::Conflict("the import failed".to_owned())),
        StoreState::Ready | StoreState::Incomplete => {}
    }
    let dir = session_dir(state, id);
    if !dir.join(netsift_store_core::session::SESSION_DB).is_file() {
        return Err(ApiError::NotFound);
    }
    let session = Session::open_finished(dir, upgrade_policy(state), state.store.steps)?;
    Ok((info, session))
}

/// Figures of a session database (zero when it cannot be opened).
#[derive(Debug, Default)]
pub struct Stats {
    pub packets: u64,
    pub first_ts: Option<i64>,
    pub last_ts: Option<i64>,
    pub chunks: u32,
    pub anomalies: u32,
    pub flows: u64,
    pub duration_ms: Option<u64>,
}

/// Rows of `table` (0 when it cannot be counted).
pub fn count(session: &Session, table: &str) -> u32 {
    session
        .conn()
        .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| {
            r.get::<_, i64>(0)
        })
        .ok()
        .and_then(|n| u32::try_from(n).ok())
        .unwrap_or(0)
}

impl Stats {
    pub fn read(state: &AppState, dir: PathBuf, session_state: StoreState) -> Self {
        open_db(state, dir, session_state).map_or_else(|_| Self::default(), |s| Self::of(&s))
    }

    /// Figures of an already open session.
    pub fn of(session: &Session) -> Self {
        let conn = session.conn();
        let meta = |key: &str| get_meta(conn, key).ok().flatten();
        let meta_i64 = |key: &str| meta(key).and_then(|v| v.parse::<i64>().ok());
        // Written at the end of the import; during it, the chunk rows give the period.
        let (chunk_first, chunk_last) = conn
            .query_row("SELECT min(first_ts), max(last_ts) FROM chunks", [], |r| {
                Ok((r.get::<_, Option<i64>>(0)?, r.get::<_, Option<i64>>(1)?))
            })
            .unwrap_or((None, None));
        Self {
            packets: meta("stats.packets")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0),
            first_ts: meta_i64("stats.first_ts").or(chunk_first),
            last_ts: meta_i64("stats.last_ts").or(chunk_last),
            chunks: count(session, "chunks"),
            anomalies: count(session, "anomalies"),
            flows: netsift_store_core::query::count_flows(conn).unwrap_or(0),
            duration_ms: meta("stats.duration_ms").and_then(|v| v.parse().ok()),
        }
    }
}
