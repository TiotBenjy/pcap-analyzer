//! Rebuild of a damaged catalog from the session folders (desktop startup, P7.4).
//!
//! `catalog.db` only lists the sessions: each `sessions/<id>/session.db` holds its own data and
//! the facts of its import in `meta` (`import.source`, `import.group`, `import.state`). When the
//! catalog cannot be opened any more ([`is_damaged`]), [`rebuild`] moves it aside (never deletes
//! it: `catalog.db.damaged-<seconds>`, with its `-wal` and `-shm` files), creates a new one and
//! registers every session folder again under its own id. Nothing in `sessions/` is written.
//!
//! What a session folder cannot tell is lost: a name given by the user (the default name of the
//! import is used: its group label, else the name of its source), the sources added by later
//! appends, the detail text of its state. A session whose import did not record its end, or whose
//! append was running, is registered `importing`: `recover_interrupted`, run at every startup right
//! after, marks it `incomplete` and clears the append, as after a crash. A folder whose database
//! cannot be read is left as is and reported.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use rusqlite::ErrorCode;

use crate::catalog::{CATALOG_DB, Catalog, MAX_NAME_LEN, SESSIONS_DIR, SessionInfo, SessionState};
use crate::error::{Result, StoreError};
use crate::id::SessionId;
use crate::query::get_meta;
use crate::session::{SESSION_DB, open_read_only};
use crate::time::now_ns;

/// Most entries of `sessions/` examined by a rebuild.
const MAX_ENTRIES: usize = 100_000;

/// True when `error`, from [`Catalog::open`], says the catalog file is not a usable NetSift
/// catalog: damaged, not a SQLite database, or another database. Not for I/O errors (permissions,
/// full disk) nor a catalog of a newer version: moving it aside would not help.
pub fn is_damaged(error: &StoreError) -> bool {
    let corrupt = |e: &rusqlite::Error| {
        matches!(e, rusqlite::Error::SqliteFailure(f, _)
            if matches!(f.code, ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase))
    };
    match error {
        StoreError::Sqlite(e) | StoreError::Migration { source: e, .. } => corrupt(e),
        StoreError::ForeignDatabase { .. } => true,
        _ => false,
    }
}

/// What [`rebuild`] did.
#[derive(Debug)]
pub struct Rebuilt {
    /// Where the damaged catalog is now.
    pub moved_to: PathBuf,
    /// Sessions registered again.
    pub sessions: Vec<SessionId>,
    /// Session folders left out (their database cannot be read), untouched.
    pub skipped: Vec<PathBuf>,
}

/// Moves the catalog of `data_dir` aside and builds a new one from the session folders (see the
/// module documentation).
pub fn rebuild(data_dir: &Path) -> Result<Rebuilt> {
    let catalog_path = data_dir.join(CATALOG_DB);
    let moved_to = move_aside(&catalog_path)?;
    let catalog = Catalog::open(data_dir)?;
    let mut sessions = Vec::new();
    let mut skipped = Vec::new();
    let root = data_dir.join(SESSIONS_DIR);
    let entries = std::fs::read_dir(&root).map_err(|e| StoreError::io(&root, e))?;
    let mut dirs: Vec<(SessionId, PathBuf)> = entries
        .take(MAX_ENTRIES)
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| {
            let id = e.file_name().to_str()?.parse::<SessionId>().ok()?;
            Some((id, e.path()))
        })
        .collect();
    dirs.sort();
    for (id, dir) in dirs {
        match read_session(&id, &dir) {
            Ok(info) => {
                if catalog.insert_existing(&info)? {
                    sessions.push(id);
                }
            }
            Err(e) => {
                tracing::warn!(session = %id, "session folder left out of the rebuilt catalog: {e}");
                skipped.push(dir);
            }
        }
    }
    Ok(Rebuilt {
        moved_to,
        sessions,
        skipped,
    })
}

/// Renames `catalog.db` (and its `-wal`, `-shm`) to `catalog.db.damaged-<seconds>[-n]`.
fn move_aside(catalog: &Path) -> Result<PathBuf> {
    let secs = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let base = |n: u32| {
        let suffix = if n == 0 {
            format!(".damaged-{secs}")
        } else {
            format!(".damaged-{secs}-{n}")
        };
        let mut name = catalog.as_os_str().to_owned();
        name.push(suffix);
        PathBuf::from(name)
    };
    let mut n = 0;
    let target = loop {
        let target = base(n);
        if !target.exists() {
            break target;
        }
        n += 1;
        if n > 1000 {
            return Err(StoreError::io(
                &target,
                std::io::Error::from(std::io::ErrorKind::AlreadyExists),
            ));
        }
    };
    if catalog.exists() {
        std::fs::rename(catalog, &target).map_err(|e| StoreError::io(catalog, e))?;
    }
    for side in ["-wal", "-shm"] {
        let mut from = catalog.as_os_str().to_owned();
        from.push(side);
        let from = PathBuf::from(from);
        if from.exists() {
            let mut to = target.as_os_str().to_owned();
            to.push(side);
            std::fs::rename(&from, PathBuf::from(to)).map_err(|e| StoreError::io(&from, e))?;
        }
    }
    Ok(target)
}

/// The catalog entry of a session folder, from its database (read-only).
fn read_session(id: &SessionId, dir: &Path) -> Result<SessionInfo> {
    let db = dir.join(SESSION_DB);
    if !db.is_file() {
        return Err(StoreError::SessionFilesMissing { path: db });
    }
    let conn = open_read_only(&db)?;
    // Readable, and a session database (SQLite opens a file lazily: a damaged one fails here).
    conn.query_row("SELECT count(*) FROM meta", [], |r| r.get::<_, i64>(0))?;
    let meta = |key: &str| get_meta(&conn, key).ok().flatten();
    let source = meta("import.source").filter(|s| !s.is_empty());
    let name = meta("import.group")
        .map(|g| clean_name(&g))
        .filter(|g| !g.is_empty())
        .or_else(|| {
            source
                .as_deref()
                .and_then(|s| Path::new(s).file_name())
                .map(|n| clean_name(&n.to_string_lossy()))
                .filter(|n| !n.is_empty())
        })
        .unwrap_or_else(|| format!("Session {id}"));
    let appending = crate::append::is_running(&conn).unwrap_or(false);
    let state = match meta("import.state").as_deref() {
        _ if appending => SessionState::Importing,
        Some("ready") => SessionState::Ready,
        Some("incomplete") => SessionState::Incomplete,
        Some("failed") => SessionState::Failed,
        // No recorded end: interrupted, recovered at startup like after a crash.
        _ => SessionState::Importing,
    };
    let source_bytes: u64 = conn
        .query_row("SELECT coalesce(sum(file_size), 0) FROM chunks", [], |r| {
            r.get::<_, i64>(0)
        })
        .map_or(0, |v| u64::try_from(v).unwrap_or(0));
    let created_ns = std::fs::metadata(&db)
        .and_then(|m| m.created().or_else(|_| m.modified()))
        .ok()
        .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_nanos()).ok())
        .unwrap_or_else(now_ns);
    Ok(SessionInfo {
        id: id.clone(),
        name,
        sources: source.map(PathBuf::from).into_iter().collect(),
        state,
        state_detail: None,
        created_ns,
        updated_ns: now_ns(),
        source_bytes,
        session_bytes: dir_size(dir),
    })
}

/// A name the catalog accepts: control characters dropped, at most [`MAX_NAME_LEN`] bytes.
fn clean_name(raw: &str) -> String {
    let mut name = String::new();
    for c in raw.trim().chars().filter(|c| !c.is_control()) {
        if name.len() + c.len_utf8() > MAX_NAME_LEN {
            break;
        }
        name.push(c);
    }
    name.trim().to_owned()
}

/// Disk usage of a directory tree, links not followed (best effort, bounded).
fn dir_size(dir: &Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    let mut seen = 0usize;
    while let Some(d) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&d) else {
            continue;
        };
        for entry in entries.flatten() {
            seen += 1;
            if seen > 10 * MAX_ENTRIES {
                return total;
            }
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_dir() {
                stack.push(entry.path());
            } else if kind.is_file() {
                total = total.saturating_add(entry.metadata().map_or(0, |m| m.len()));
            }
        }
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::{OpenMode, Session};

    fn put_meta(catalog: &Catalog, id: &SessionId, pairs: &[(&str, &str)]) {
        let session = Session::open(catalog.session_dir(id), OpenMode::ReadWrite).unwrap();
        for (k, v) in pairs {
            session
                .conn()
                .execute(
                    "INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)",
                    [k, v],
                )
                .unwrap();
        }
    }

    #[test]
    fn a_damaged_catalog_is_moved_aside_and_rebuilt_from_the_session_folders() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path();
        let (ready, renamed, interrupted, appending, unreadable) = {
            let catalog = Catalog::open(data).unwrap();
            let office = catalog
                .create("Office", &[PathBuf::from("/c/office")], 10)
                .unwrap();
            put_meta(
                &catalog,
                &office.id,
                &[
                    ("import.source", "/c/office"),
                    ("import.group", "office"),
                    ("import.state", "ready"),
                ],
            );
            let lab = catalog.create("Renamed by the user", &[], 0).unwrap();
            put_meta(
                &catalog,
                &lab.id,
                &[
                    ("import.source", "/c/lab/one.pcap"),
                    ("import.group", ""),
                    ("import.state", "incomplete"),
                ],
            );
            let killed = catalog.create("Killed", &[], 0).unwrap();
            let busy = catalog.create("Appending", &[], 0).unwrap();
            put_meta(
                &catalog,
                &busy.id,
                &[("import.state", "ready"), ("import.append_running", "1")],
            );
            let broken = catalog.create("Broken", &[], 0).unwrap();
            std::fs::write(catalog.session_dir(&broken.id).join(SESSION_DB), b"garbage").unwrap();
            (office.id, lab.id, killed.id, busy.id, broken.id)
        };
        // Not sessions: left alone.
        std::fs::create_dir_all(data.join("sessions/not-an-id")).unwrap();
        std::fs::write(data.join(CATALOG_DB), vec![0x5a; 8192]).unwrap();

        let err = Catalog::open(data).unwrap_err();
        assert!(is_damaged(&err), "{err}");
        // A side file of the damaged catalog moves with it.
        std::fs::write(data.join("catalog.db-wal"), b"x").unwrap();
        let rebuilt = rebuild(data).unwrap();
        assert!(rebuilt.moved_to.is_file());
        assert!(
            rebuilt
                .moved_to
                .to_string_lossy()
                .contains("catalog.db.damaged-")
        );
        assert_eq!(std::fs::read(&rebuilt.moved_to).unwrap(), vec![0x5a; 8192]);
        let mut wal = rebuilt.moved_to.as_os_str().to_owned();
        wal.push("-wal");
        assert!(PathBuf::from(wal).is_file());
        assert_eq!(rebuilt.skipped.len(), 1);
        assert!(rebuilt.skipped[0].ends_with(unreadable.as_str()));
        assert!(rebuilt.skipped[0].join(SESSION_DB).is_file(), "untouched");

        let catalog = Catalog::open(data).unwrap();
        let get = |id: &SessionId| catalog.get(id).unwrap().unwrap();
        let office = get(&ready);
        assert_eq!(
            (office.name.as_str(), office.state),
            ("office", SessionState::Ready)
        );
        assert_eq!(office.sources, [PathBuf::from("/c/office")]);
        assert!(office.session_bytes > 0);
        let lab = get(&renamed);
        assert_eq!(
            (lab.name.as_str(), lab.state),
            ("one.pcap", SessionState::Incomplete)
        );
        let killed = get(&interrupted);
        assert_eq!(killed.state, SessionState::Importing);
        assert_eq!(killed.name, format!("Session {interrupted}"));
        assert_eq!(get(&appending).state, SessionState::Importing);
        assert!(catalog.get(&unreadable).unwrap().is_none());
        assert_eq!(rebuilt.sessions.len(), 4);
    }

    #[test]
    fn only_a_damaged_catalog_is_offered_a_rebuild() {
        let io = StoreError::io(
            Path::new("/x"),
            std::io::Error::from(std::io::ErrorKind::PermissionDenied),
        );
        assert!(!is_damaged(&io));
        assert!(!is_damaged(&StoreError::SessionBusy));
        assert!(is_damaged(&StoreError::ForeignDatabase {
            expected: "catalog"
        }));
    }

    #[test]
    fn names_are_cleaned_and_bounded() {
        assert_eq!(clean_name("  a\u{7}b\n "), "ab");
        let long = "é".repeat(MAX_NAME_LEN);
        let name = clean_name(&long);
        assert!(name.len() <= MAX_NAME_LEN && name.chars().all(|c| c == 'é'));
    }
}
