//! Files a crash leaves in the session folders (ADR-047): temporary files of the extracted
//! objects (`blobs/<aa>/.<sha256>.<pid>.<shard>.<n>.tmp`, `blobs.rs`) and of the thumbnails
//! (`thumbs/<aa>/.<sha256>.png.<pid>.<n>.tmp`, [`crate::thumbs`]), each written then renamed, so
//! that one survives only if the process stopped in between.
//!
//! The temporary database of a re-analysis (`reanalyze-<pid>.db`, ADR-069) is left in the session
//! folder the same way.
//!
//! [`remove_orphan_temp_files`] removes them, and nothing else: only regular files (a link is
//! never followed nor removed) named exactly like those temporaries, in the two-hex-digit folders
//! of `blobs/` and `thumbs/` of each session. A file is never removed while it may still be
//! written: never one of this process (its process id is in the name), never one changed in the
//! last [`MIN_AGE`] (another process, a `netsift ingest` sharing the data folder, may be writing
//! it; a temporary file lives for the time of one write).

use std::fs::DirEntry;
use std::path::Path;
use std::time::{Duration, SystemTime};

use netsift_store::catalog::{SESSIONS_DIR, TRASH_DIR};
use netsift_store::session::{BLOBS_DIR, THUMBS_DIR};

/// Temporary files changed more recently are left alone.
pub const MIN_AGE: Duration = Duration::from_mins(5);

/// Removes the temporary files left by a crash in every session of `data_dir` (see the module).
/// Blocking, and as long as listing the object folders: run it on a thread of its own. Returns
/// how many files were removed.
pub fn remove_orphan_temp_files(data_dir: &Path, now: SystemTime) -> usize {
    let Ok(sessions) = std::fs::read_dir(data_dir.join(SESSIONS_DIR)) else {
        return 0;
    };
    let own = std::process::id();
    let mut removed = 0;
    for session in sessions.flatten() {
        if session.file_name() == TRASH_DIR || !is_dir(&session) {
            continue;
        }
        for kind in [BLOBS_DIR, THUMBS_DIR] {
            removed += clean_objects_dir(&session.path().join(kind), own, now);
        }
        removed += clean_reanalysis(&session.path(), own, now);
    }
    removed
}

/// `blobs/` or `thumbs/` of a session: its `<aa>` folders.
fn clean_objects_dir(dir: &Path, own: u32, now: SystemTime) -> usize {
    let Ok(prefixes) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut removed = 0;
    for prefix in prefixes.flatten() {
        let two_hex = prefix.file_name().to_str().is_some_and(|n| {
            n.len() == 2
                && n.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        });
        if !two_hex || !is_dir(&prefix) {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(prefix.path()) else {
            continue;
        };
        for entry in entries.flatten() {
            if is_orphan(&entry, own, now) && std::fs::remove_file(entry.path()).is_ok() {
                removed += 1;
            }
        }
    }
    removed
}

/// The temporary database of a re-analysis (`reanalyze-<pid>.db` and its `-wal`, `-shm`,
/// `-journal`) left in the folder of a session by a crash (ADR-069).
fn clean_reanalysis(dir: &Path, own: u32, now: SystemTime) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    entries
        .flatten()
        .filter(|e| is_orphan_with(e, own, now, netsift_store::reanalysis::temp_file_pid))
        .filter(|e| std::fs::remove_file(e.path()).is_ok())
        .count()
}

/// A real folder (`DirEntry::file_type` does not follow links).
fn is_dir(entry: &DirEntry) -> bool {
    entry.file_type().is_ok_and(|t| t.is_dir())
}

fn is_orphan(entry: &DirEntry, own: u32, now: SystemTime) -> bool {
    is_orphan_with(entry, own, now, temp_file_pid)
}

/// A regular file whose name `pid_of` recognizes, of another process, unchanged for [`MIN_AGE`].
fn is_orphan_with(
    entry: &DirEntry,
    own: u32,
    now: SystemTime,
    pid_of: fn(&str) -> Option<u32>,
) -> bool {
    let name = entry.file_name();
    let Some(pid) = name.to_str().and_then(pid_of) else {
        return false;
    };
    if pid == own {
        return false;
    }
    // `DirEntry::metadata` does not follow links.
    let Ok(meta) = entry.metadata() else {
        return false;
    };
    meta.file_type().is_file()
        && meta
            .modified()
            .ok()
            .and_then(|m| now.duration_since(m).ok())
            .is_some_and(|age| age >= MIN_AGE)
}

/// Process id in the name of a temporary file of an object (`.<sha256>.<pid>.<shard>.<n>.tmp`)
/// or of a thumbnail (`.<sha256>.png.<pid>.<n>.tmp`); `None` for any other name.
pub(crate) fn temp_file_pid(name: &str) -> Option<u32> {
    let rest = name.strip_prefix('.')?.strip_suffix(".tmp")?;
    let (digest, rest) = rest.split_at_checked(64)?;
    if !digest
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let rest = rest.strip_prefix('.')?;
    let (numbers, expected) = match rest.strip_prefix("png.") {
        Some(thumb) => (thumb, 2),
        None => (rest, 3),
    };
    let parts: Vec<&str> = numbers.split('.').collect();
    let valid = parts.len() == expected
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    if !valid {
        return None;
    }
    parts.first()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    const SHA: &str = "ab34567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";

    #[test]
    fn only_the_temporary_names_of_objects_and_thumbnails_are_recognised() {
        assert_eq!(temp_file_pid(&format!(".{SHA}.4242.3.17.tmp")), Some(4242));
        assert_eq!(temp_file_pid(&format!(".{SHA}.png.4242.0.tmp")), Some(4242));
        for name in [
            SHA.to_owned(),
            format!("{SHA}.png"),
            format!("{SHA}.4242.3.17.tmp"),
            format!(".{SHA}.4242.3.tmp"),
            format!(".{SHA}.4242.3.17.18.tmp"),
            format!(".{SHA}.png.4242.tmp"),
            format!(".{SHA}.png.4242.0.1.tmp"),
            format!(".{SHA}.4242.x.17.tmp"),
            format!(".{SHA}..3.17.tmp"),
            format!(".{SHA}.4242.3.17.tmp.bak"),
            format!(".{}.4242.3.17.tmp", SHA.to_uppercase()),
            format!(".{}.4242.3.17.tmp", &SHA[..63]),
            format!(".{SHA}.99999999999.3.17.tmp"),
            ".tmp".to_owned(),
            "notes.tmp".to_owned(),
        ] {
            assert_eq!(temp_file_pid(&name), None, "{name}");
        }
    }

    /// Writes `dir/name`, changed `age` ago.
    fn aged(dir: &Path, name: &str, age: Duration) -> PathBuf {
        std::fs::create_dir_all(dir).unwrap();
        let path = dir.join(name);
        std::fs::write(&path, b"partial").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(SystemTime::now() - age)
            .unwrap();
        path
    }

    #[test]
    fn crashed_writes_are_removed_and_nothing_else() {
        let tmp = tempfile::TempDir::new().unwrap();
        let data = tmp.path();
        let hour = Duration::from_hours(1);
        let session = data.join(SESSIONS_DIR).join("01JABCDEFGHJKMNPQRSTVWXYZ0");
        let blobs = session.join(BLOBS_DIR).join("ab");
        let thumbs = session.join(THUMBS_DIR).join("ab");
        let other = std::process::id().wrapping_add(1);
        let own = std::process::id();

        let blob_tmp = aged(&blobs, &format!(".{SHA}.{other}.0.1.tmp"), hour);
        let thumb_tmp = aged(&thumbs, &format!(".{SHA}.png.{other}.4.tmp"), hour);
        // Kept: this process's own, recent ones, the objects themselves, other names, a link,
        // and anything outside the two-hex-digit folders.
        let kept = [
            aged(&blobs, &format!(".{SHA}.{own}.0.1.tmp"), hour),
            aged(&blobs, &format!(".{SHA}.{other}.0.2.tmp"), Duration::ZERO),
            aged(&blobs, SHA, hour),
            aged(&thumbs, &format!("{SHA}.png"), hour),
            aged(&blobs, "notes.tmp", hour),
            aged(
                &session.join(BLOBS_DIR),
                &format!(".{SHA}.{other}.0.3.tmp"),
                hour,
            ),
            aged(
                &session.join(BLOBS_DIR).join("zz"),
                &format!(".{SHA}.{other}.0.4.tmp"),
                hour,
            ),
            aged(&session, &format!(".{SHA}.{other}.0.5.tmp"), hour),
            aged(
                &data
                    .join(SESSIONS_DIR)
                    .join(TRASH_DIR)
                    .join("x")
                    .join(BLOBS_DIR)
                    .join("ab"),
                &format!(".{SHA}.{other}.0.6.tmp"),
                hour,
            ),
        ];
        #[cfg(unix)]
        let outside = {
            let outside = aged(data, "outside", hour);
            std::os::unix::fs::symlink(&outside, blobs.join(format!(".{SHA}.{other}.0.7.tmp")))
                .unwrap();
            outside
        };

        assert_eq!(remove_orphan_temp_files(data, SystemTime::now()), 2);
        assert!(!blob_tmp.exists());
        assert!(!thumb_tmp.exists());
        for path in &kept {
            assert!(path.exists(), "{}", path.display());
        }
        #[cfg(unix)]
        {
            assert!(outside.exists());
            assert!(
                blobs
                    .join(format!(".{SHA}.{other}.0.7.tmp"))
                    .symlink_metadata()
                    .is_ok()
            );
        }
        // Once old enough, the recent one goes too; this process's own never does.
        let later = SystemTime::now() + MIN_AGE + Duration::from_secs(1);
        assert_eq!(remove_orphan_temp_files(data, later), 1);
        assert!(kept[0].exists());
        assert_eq!(remove_orphan_temp_files(&data.join("missing"), later), 0);
    }
    #[test]
    fn the_temporary_database_of_a_crashed_reanalysis_is_removed() {
        let tmp = tempfile::TempDir::new().unwrap();
        let data = tmp.path();
        let hour = Duration::from_hours(1);
        let session = data.join(SESSIONS_DIR).join("01JABCDEFGHJKMNPQRSTVWXYZ0");
        let other = std::process::id().wrapping_add(1);
        let own = std::process::id();
        let orphans = [
            aged(&session, &format!("reanalyze-{other}.db"), hour),
            aged(&session, &format!("reanalyze-{other}.db-wal"), hour),
            aged(&session, &format!("reanalyze-{other}.db-shm"), hour),
        ];
        // Kept: the session database, this process's own, a recent one, other names.
        let kept = [
            aged(&session, "session.db", hour),
            aged(&session, "session.db-wal", hour),
            aged(&session, &format!("reanalyze-{own}.db"), hour),
            aged(
                &session,
                &format!("reanalyze-{other}.db-journal"),
                Duration::ZERO,
            ),
            aged(&session, &format!("reanalyze-{other}.db.bak"), hour),
            aged(
                &session.join("ranges"),
                &format!("reanalyze-{other}.db"),
                hour,
            ),
        ];
        assert_eq!(remove_orphan_temp_files(data, SystemTime::now()), 3);
        for path in &orphans {
            assert!(!path.exists(), "{}", path.display());
        }
        for path in &kept {
            assert!(path.exists(), "{}", path.display());
        }
    }
}
