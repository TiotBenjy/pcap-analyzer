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

/// Figures of a session database.
#[derive(Debug, Default)]
pub struct Stats {
    pub packets: u64,
    pub first_ts: Option<i64>,
    pub last_ts: Option<i64>,
    pub chunks: u32,
    pub anomalies: u32,
    pub duration_ms: Option<u64>,
}

/// Rows of `table`.
pub fn count(session: &Session, table: &str) -> netsift_store_core::Result<u64> {
    let n: i64 = session
        .conn()
        .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))?;
    Ok(u64::try_from(n).unwrap_or(0))
}

impl Stats {
    /// Opens the session ([`open_db`], upgrading a finished one) and reads its figures. Errors are
    /// returned, never replaced by zeros: the caller tells an unreadable session (created by a
    /// newer version, upgrade refused or failed) from an empty one.
    pub fn read(
        state: &AppState,
        dir: PathBuf,
        session_state: StoreState,
    ) -> Result<Self, ApiError> {
        let session = open_db(state, dir, session_state)?;
        Ok(Self::of(&session)?)
    }

    /// Figures of an already open session. A malformed `meta` value counts as absent; a failed
    /// query is an error. Reads `meta` and the small `chunks` and `anomalies` tables only: the
    /// sessions list calls it for every session (the flows are counted by [`Stats::flows`]).
    pub fn of(session: &Session) -> netsift_store_core::Result<Self> {
        let conn = session.conn();
        let meta = |key: &str| get_meta(conn, key);
        let parsed = |key: &str| -> netsift_store_core::Result<Option<i64>> {
            Ok(meta(key)?.and_then(|v| v.parse::<i64>().ok()))
        };
        // Written at the end of the import; during it, the chunk rows give the period.
        let (chunk_first, chunk_last) =
            conn.query_row("SELECT min(first_ts), max(last_ts) FROM chunks", [], |r| {
                Ok((r.get::<_, Option<i64>>(0)?, r.get::<_, Option<i64>>(1)?))
            })?;
        let small = |n: u64| u32::try_from(n).unwrap_or(u32::MAX);
        Ok(Self {
            packets: meta("stats.packets")?
                .and_then(|v| v.parse().ok())
                .unwrap_or(0),
            first_ts: parsed("stats.first_ts")?.or(chunk_first),
            last_ts: parsed("stats.last_ts")?.or(chunk_last),
            chunks: small(count(session, "chunks")?),
            anomalies: small(count(session, "anomalies")?),
            duration_ms: meta("stats.duration_ms")?.and_then(|v| v.parse().ok()),
        })
    }

    /// Flows of a session (a count over the `flows` table: proportional to its size).
    pub fn flows(session: &Session) -> netsift_store_core::Result<u64> {
        netsift_store_core::query::count_flows(session.conn())
    }
}
