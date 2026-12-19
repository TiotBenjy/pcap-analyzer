//! Helpers of the ignored measurements of the worst cases (`docs/perf/`), run on demand in release
//! mode.

use std::time::{Duration, Instant};

use rusqlite::Connection;

/// Median of three runs of `f`, printed as soon as measured (`<range>: <label> <time>`): a slow
/// query shows before the next one runs.
pub(crate) fn time(range: &str, label: &str, f: &dyn Fn()) {
    let mut runs: Vec<Duration> = (0..3)
        .map(|_| {
            let t = Instant::now();
            f();
            t.elapsed()
        })
        .collect();
    runs.sort();
    println!("{range}: {label} {:?}", runs[1]);
}

/// With `NETSIFT_KEEP_DIR` set, copies the forged database to
/// `$NETSIFT_KEEP_DIR/sessions/<name>/session.db`, for `netsift bench sql --data-dir` (plans and
/// timings of other forms of a query without forging the data again).
pub(crate) fn keep(conn: &Connection, name: &str) {
    let Some(dir) = std::env::var_os("NETSIFT_KEEP_DIR") else {
        return;
    };
    let dir = std::path::Path::new(&dir).join("sessions").join(name);
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("session.db");
    let _ = std::fs::remove_file(&db);
    conn.execute("VACUUM INTO ?1", [db.to_str().unwrap()])
        .unwrap();
    println!("kept in {}", db.display());
}
