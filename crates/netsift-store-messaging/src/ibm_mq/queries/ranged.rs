//! Queues under a time range in one pass over the object rows of the range (P6.5,
//! `docs/perf/ibm-mq.md`).
//!
//! Regrouping `mq_objects` by key under a range sorted the rows of the range, once for the page and
//! once more for the count. Here the rows of the connections of the range are read once, in the
//! order of their connection: every key is noted for the count, and only the `limit + 1` smallest
//! keys after the cursor are summed (a key evicted from them never comes back: the largest
//! candidate key only decreases). Same answers as the regrouping, checked by the tests.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use rusqlite::Connection;

use super::{
    MAX_QUEUE_APPLICATIONS, QueueEntry, QueueFilter, merge_formats, queue_conditions, queue_cursor,
    queue_next, top_formats, unsigned, where_sql,
};
use crate::error::Result;
use crate::query::{Page, PageRequest};
use crate::records::conversion;

/// Distinct queues of a range held in memory by the pass: their names, about 30 MiB at most with
/// queue names of usual length (the view may run `/stats` and `/queues` at the same time); beyond,
/// the callers regroup the rows in SQL.
pub(in crate::ibm_mq) const MAX_QUEUES: usize = 200_000;

/// Sums of one queue over its rows.
#[derive(Debug, Default)]
struct QueueAcc {
    object_type: Option<i32>,
    connections: u64,
    /// The [`MAX_QUEUE_APPLICATIONS`] smallest distinct applications.
    applications: BTreeSet<String>,
    opens: i64,
    puts: i64,
    gets: i64,
    put_bytes: i64,
    get_bytes: i64,
    failures: i64,
    formats: BTreeMap<String, u64>,
    first_ts: i64,
    last_ts: i64,
}

/// The object columns read by the pass.
const COLUMNS: &str = "o.object_qmgr, o.object_name, o.object_type, o.appl_name, o.opens, \
    o.puts, o.gets, o.put_bytes, o.get_bytes, o.failures, o.formats, o.first_ts, o.last_ts";

impl QueueAcc {
    fn add(&mut self, r: &rusqlite::Row<'_>) -> rusqlite::Result<()> {
        let object_type: Option<i32> = r.get(2)?;
        self.object_type = match (self.object_type, object_type) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        let first: i64 = r.get(11)?;
        let last: i64 = r.get(12)?;
        if self.connections == 0 {
            self.first_ts = first;
            self.last_ts = last;
        } else {
            self.first_ts = self.first_ts.min(first);
            self.last_ts = self.last_ts.max(last);
        }
        self.connections = self.connections.saturating_add(1);
        if let Some(appl) = r.get_ref(3)?.as_str_or_null()? {
            let smaller = self.applications.len() < MAX_QUEUE_APPLICATIONS
                || self.applications.last().is_some_and(|l| appl < l.as_str());
            if smaller && !self.applications.contains(appl) {
                self.applications.insert(appl.to_owned());
                if self.applications.len() > MAX_QUEUE_APPLICATIONS {
                    self.applications.pop_last();
                }
            }
        }
        for (i, sum) in [
            &mut self.opens,
            &mut self.puts,
            &mut self.gets,
            &mut self.put_bytes,
            &mut self.get_bytes,
            &mut self.failures,
        ]
        .into_iter()
        .enumerate()
        {
            *sum = sum.saturating_add(r.get::<_, i64>(i + 4)?);
        }
        let formats = r.get_ref(10)?.as_str()?;
        let formats: Vec<(String, u64)> =
            serde_json::from_str(formats).map_err(|e| conversion(10, e))?;
        merge_formats(&mut self.formats, formats);
        Ok(())
    }

    fn entry(self, qmgr: String, name: String) -> QueueEntry {
        QueueEntry {
            qmgr,
            name,
            object_type: self.object_type,
            connections: self.connections,
            applications: self.applications.into_iter().collect(),
            opens: unsigned(self.opens),
            puts: unsigned(self.puts),
            gets: unsigned(self.gets),
            put_bytes: unsigned(self.put_bytes),
            get_bytes: unsigned(self.get_bytes),
            failures: unsigned(self.failures),
            formats: top_formats(self.formats),
            first_ts: self.first_ts,
            last_ts: self.last_ts,
        }
    }
}

/// The candidate keys of the page, by queue manager then name, at most `capacity`.
struct Candidates {
    keys: BTreeMap<String, BTreeMap<String, QueueAcc>>,
    len: usize,
    capacity: usize,
}

impl Candidates {
    /// The sums of `(qmgr, name)` if it is (now) one of the `capacity` smallest keys seen.
    fn slot(&mut self, qmgr: &str, name: &str) -> Option<&mut QueueAcc> {
        let known = self.keys.get(qmgr).is_some_and(|m| m.contains_key(name));
        if !known {
            if self.capacity == 0 {
                return None;
            }
            if self.len >= self.capacity {
                let mut last = self.keys.last_entry()?;
                let largest = last.get().last_key_value()?.0.as_str();
                if (qmgr, name) >= (last.key().as_str(), largest) {
                    return None;
                }
                last.get_mut().pop_last();
                if last.get().is_empty() {
                    last.remove();
                }
                self.len -= 1;
            }
            self.keys
                .entry(qmgr.to_owned())
                .or_default()
                .insert(name.to_owned(), QueueAcc::default());
            self.len += 1;
        }
        self.keys.get_mut(qmgr)?.get_mut(name)
    }
}

/// Under a range: the page of queues after the cursor of `request` (none for a count only) and the
/// number of queues of `filter`, from one pass over the rows of the range. `None` without range
/// or beyond `max_queues` distinct queues.
pub(in crate::ibm_mq) fn queues(
    conn: &Connection,
    filter: &QueueFilter,
    request: Option<&PageRequest>,
    max_queues: usize,
) -> Result<Option<(Page<QueueEntry>, u64)>> {
    if filter.range.is_none() {
        return Ok(None);
    }
    let after = request.map(queue_cursor).transpose()?.flatten();
    let take = request.map_or(0, |r| {
        usize::try_from(r.effective_limit()).unwrap_or(usize::MAX)
    });
    let c = queue_conditions(filter);
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {COLUMNS} FROM mq_objects o{}",
        where_sql(&c)
    ))?;
    let mut rows = stmt.query(c.params().as_slice())?;
    let mut seen: HashMap<String, HashSet<String>> = HashMap::new();
    let mut distinct: usize = 0;
    let mut candidates = Candidates {
        keys: BTreeMap::new(),
        len: 0,
        capacity: if request.is_some() {
            take.saturating_add(1)
        } else {
            0
        },
    };
    while let Some(r) = rows.next()? {
        let qmgr = r.get_ref(0)?.as_str().map_err(rusqlite::Error::from)?;
        let name = r.get_ref(1)?.as_str().map_err(rusqlite::Error::from)?;
        if !seen.contains_key(qmgr) {
            seen.insert(qmgr.to_owned(), HashSet::new());
        }
        let Some(names) = seen.get_mut(qmgr) else {
            continue;
        };
        if !names.contains(name) {
            if distinct >= max_queues {
                return Ok(None);
            }
            names.insert(name.to_owned());
            distinct += 1;
        }
        if after
            .as_ref()
            .is_some_and(|(q, n)| (qmgr, name) <= (q.as_str(), n.as_str()))
        {
            continue;
        }
        if let Some(acc) = candidates.slot(qmgr, name) {
            acc.add(r)?;
        }
    }
    drop(rows);
    drop(seen);
    let mut items: Vec<QueueEntry> = candidates
        .keys
        .into_iter()
        .flat_map(|(qmgr, names)| {
            names
                .into_iter()
                .map(move |(name, acc)| acc.entry(qmgr.clone(), name))
        })
        .collect();
    let more = items.len() > take;
    items.truncate(take);
    let next_cursor = queue_next(&items, more)?;
    Ok(Some((
        Page { items, next_cursor },
        u64::try_from(distinct).unwrap_or(u64::MAX),
    )))
}
