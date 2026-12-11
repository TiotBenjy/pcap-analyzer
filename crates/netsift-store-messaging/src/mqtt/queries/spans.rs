//! Topic reads under a time range from the rows by time of the step `mqtt` (`mqtt_topic_spans`,
//! version 2, P6.5, `docs/perf/mqtt.md`).
//!
//! Regrouping `mqtt_topic_flows` by topic name under a range sorted every row of the range by its
//! text (about 600 ms for 500 000 rows). Here the rows of the range are read in one walk of the
//! narrow table, by the start of their span (plus the partial index of the rows longer than an
//! hour), and summed in memory by the rank of their topic in tree order: the topics of a node of
//! the tree are the ranks `[seq, seq + topics)` of `mqtt_topics`. Same answers as the regrouping
//! (the connection and the row overlap the range, counters of whole rows), checked by the tests.
//!
//! A level reads its children by name until its page is full, but at most [`WALK_SLACK`] children
//! beyond the page: past that (many children, few of them in the range), it finds the children
//! that hold the ranks of the range, one lookup of the index `(parent, seq)` each, and sorts them by
//! name. The children of each node of the page are counted the same way, by the cheaper of the two.
//! So a level reads at most about as many nodes as it has topics in the range, plus its page.
//!
//! Used only when the step ran in its current version, every topic is in the tree
//! (`mqtt.topics_folded` zero) and no subtree is split (`mqtt.tree_split` zero); otherwise, and
//! when more than [`MAX_RANGE_TOPICS`] topics below the parent are in the range (the level is then
//! built from the first ones by name), the callers regroup `mqtt_topic_flows` as before.

use rusqlite::types::Value;
use rusqlite::{Connection, OptionalExtension, params};

use super::{MAX_RANGE_TOPICS, TopicLevel, TopicNode, group_cursor, read_group_cursor, unsigned};
use crate::error::Result;
use crate::query::{Conditions, Page, PageRequest};
use crate::range::{LONG_FLOW_NS, TimeRange};

/// One row of `mqtt_topic_spans` in a range.
#[derive(Debug, Clone, Copy)]
struct SpanRow {
    seq: u64,
    client: bool,
    messages: u64,
    payload_bytes: u64,
    retained: u64,
    first_ts: i64,
    last_ts: i64,
}

/// Sums of one topic over its rows in the range.
#[derive(Debug, Clone, Copy)]
struct TopicAcc {
    messages_pub: u64,
    messages_del: u64,
    payload_bytes: u64,
    retained: u64,
    first_ts: i64,
    last_ts: i64,
}

impl TopicAcc {
    fn new(row: &SpanRow) -> Self {
        Self {
            messages_pub: 0,
            messages_del: 0,
            payload_bytes: 0,
            retained: 0,
            first_ts: row.first_ts,
            last_ts: row.last_ts,
        }
    }

    fn add(&mut self, row: &SpanRow) {
        if row.client {
            self.messages_pub = self.messages_pub.saturating_add(row.messages);
        } else {
            self.messages_del = self.messages_del.saturating_add(row.messages);
        }
        self.payload_bytes = self.payload_bytes.saturating_add(row.payload_bytes);
        self.retained = self.retained.saturating_add(row.retained);
        self.first_ts = self.first_ts.min(row.first_ts);
        self.last_ts = self.last_ts.max(row.last_ts);
    }
}

/// True when the reads under a range may use `mqtt_topic_spans`: the step `mqtt` ran in its
/// current version, left no topic out of the tree and split no subtree.
pub(in crate::mqtt) fn ready(conn: &Connection) -> Result<bool> {
    if !crate::mqtt::FINALIZER.done(conn)? {
        return Ok(false);
    }
    let left_out: i64 = conn.query_row(
        "SELECT coalesce(sum(CAST(value AS INTEGER) != 0), 0) FROM meta WHERE key IN (?1, ?2)",
        params![
            crate::mqtt::META_TOPICS_FOLDED,
            crate::mqtt::META_TREE_SPLIT
        ],
        |r| r.get(0),
    )?;
    Ok(left_out == 0)
}

/// Topics of the tree (ranks `0..total`).
fn total_topics(conn: &Connection) -> Result<u64> {
    let n: i64 = conn.query_row(
        "SELECT coalesce(sum(topics), 0) FROM mqtt_topics WHERE parent IS NULL",
        [],
        |r| r.get(0),
    )?;
    Ok(unsigned(n))
}

/// SQL of the rows overlapping a range whose topic rank is in `[?4, ?5)`: the rows that start at
/// most an hour before the range (primary key), and the longer ones (partial index
/// `mqtt_topic_spans_long`, whose condition is repeated word for word). `?1` = start of the range
/// minus an hour, `?2` = end, `?3` = start.
fn scan_sql(columns: &str) -> String {
    format!(
        "SELECT {columns} FROM mqtt_topic_spans WHERE span_first >= ?1 AND span_first < ?2 \
         AND span_last >= ?3 AND seq >= ?4 AND seq < ?5 \
         UNION ALL SELECT {columns} FROM mqtt_topic_spans \
         WHERE span_last - span_first > {LONG_FLOW_NS} AND span_last >= ?3 AND span_first < ?1 \
         AND seq >= ?4 AND seq < ?5"
    )
}

const FULL_COLUMNS: &str = "seq, dir, messages, payload_bytes, retained, first_ts, last_ts";

/// Parameters of [`scan_sql`].
fn scan_params(range: TimeRange, seqs: (u64, u64)) -> [i64; 5] {
    let sat = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
    [
        range.from_ns().saturating_sub(LONG_FLOW_NS),
        range.to_ns(),
        range.from_ns(),
        sat(seqs.0),
        sat(seqs.1),
    ]
}

/// Calls `f` with every row overlapping `range` whose topic rank is in `[seqs.0, seqs.1)`, until
/// it returns `false`.
fn scan(
    conn: &Connection,
    range: TimeRange,
    seqs: (u64, u64),
    mut f: impl FnMut(&SpanRow) -> bool,
) -> Result<()> {
    let mut stmt = conn.prepare_cached(&scan_sql(FULL_COLUMNS))?;
    let mut rows = stmt.query(scan_params(range, seqs))?;
    while let Some(r) = rows.next()? {
        let row = SpanRow {
            seq: unsigned(r.get(0)?),
            client: r.get(1)?,
            messages: unsigned(r.get(2)?),
            payload_bytes: unsigned(r.get(3)?),
            retained: unsigned(r.get(4)?),
            first_ts: r.get(5)?,
            last_ts: r.get(6)?,
        };
        if !f(&row) {
            break;
        }
    }
    Ok(())
}

/// Distinct topics with a row overlapping `range`, `None` when [`ready`] is false.
pub(in crate::mqtt) fn topic_count(conn: &Connection, range: TimeRange) -> Result<Option<u64>> {
    if !ready(conn)? {
        return Ok(None);
    }
    let total = total_topics(conn)?;
    // One bit per topic of the tree (at most `MAX_TREE_TOPICS`: 128 KiB).
    let mut bits = vec![0_u64; usize::try_from(total.div_ceil(64)).unwrap_or(0)];
    let mut stmt = conn.prepare_cached(&scan_sql("seq"))?;
    let mut rows = stmt.query(scan_params(range, (0, total)))?;
    while let Some(r) = rows.next()? {
        let seq = unsigned(r.get(0)?);
        let word = usize::try_from(seq / 64).unwrap_or(usize::MAX);
        if let Some(w) = bits.get_mut(word) {
            *w |= 1 << (seq % 64);
        }
    }
    Ok(Some(bits.iter().map(|w| u64::from(w.count_ones())).sum()))
}

/// A node of `mqtt_topics` as the level reads it.
struct TreeNode {
    path: String,
    name: String,
    seq: u64,
    topics: u64,
    is_topic: bool,
    /// Children in the whole session.
    children: u64,
}

const NODE_COLUMNS: &str = "path, name, seq, topics, is_topic, children";

#[cfg(test)]
thread_local! {
    /// Rows of `mqtt_topics` read by the levels of this thread (tests of the bounds).
    pub(in crate::mqtt) static NODES_READ: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn tree_node(r: &rusqlite::Row<'_>) -> rusqlite::Result<TreeNode> {
    #[cfg(test)]
    NODES_READ.with(|c| c.set(c.get().saturating_add(1)));
    Ok(TreeNode {
        path: r.get(0)?,
        name: r.get(1)?,
        seq: unsigned(r.get(2)?),
        topics: unsigned(r.get(3)?),
        is_topic: r.get(4)?,
        children: unsigned(r.get(5)?),
    })
}

/// Children of a level read by name, beyond the page, before the level is found by rank instead
/// ([`present_children`]): a level of many children with few of them in the range does not read
/// every child.
pub(in crate::mqtt) const WALK_SLACK: usize = 1_024;

/// Children of `parent` (`None`: first level) with a topic in `range`, by name: the ranged
/// [`super::topic_children`]. `None` when [`ready`] is false or when more than
/// [`MAX_RANGE_TOPICS`] topics below `parent` are in the range.
pub(in crate::mqtt) fn children(
    conn: &Connection,
    parent: Option<&str>,
    range: TimeRange,
    request: &PageRequest,
) -> Result<Option<TopicLevel>> {
    children_bounded(conn, parent, range, request, MAX_RANGE_TOPICS, WALK_SLACK)
}

/// [`children`] with at most `max_topics` topics in memory and `walk_slack` children read by name
/// beyond the page.
pub(in crate::mqtt) fn children_bounded(
    conn: &Connection,
    parent: Option<&str>,
    range: TimeRange,
    request: &PageRequest,
    max_topics: usize,
    walk_slack: usize,
) -> Result<Option<TopicLevel>> {
    if !ready(conn)? {
        return Ok(None);
    }
    let Some((ranks, depth)) = below(conn, parent)? else {
        // Not in the tree: nothing was published below it.
        return Ok(Some(TopicLevel {
            page: Page {
                items: Vec::new(),
                next_cursor: None,
            },
            partial: false,
        }));
    };
    let Some(present) = accumulate(conn, range, ranks, max_topics)? else {
        return Ok(None);
    };
    let after = read_group_cursor(request.cursor.as_deref())?.map(|(_, k)| k);
    let limit = usize::try_from(request.effective_limit()).unwrap_or(usize::MAX);
    let walked = walk_by_name(
        conn,
        parent,
        after.as_deref(),
        &present,
        depth,
        limit,
        walk_slack,
    )?;
    let mut items = if let Some(items) = walked {
        items
    } else {
        // Few children in the range among many: the children that hold their ranks.
        let mut nodes = present_children(conn, parent, present.all())?;
        nodes.retain(|n| after.as_deref().is_none_or(|a| n.name.as_str() > a));
        nodes.sort_by(|a, b| a.name.cmp(&b.name));
        nodes
            .into_iter()
            .filter_map(|n| present.node(n, depth))
            .take(limit.saturating_add(1))
            .collect()
    };
    let more = items.len() > limit;
    items.truncate(limit);
    // Children of each node with a topic in the range (the next level of the tree): its children
    // read whole when they are fewer than its ranks in the range, else found by these ranks.
    let mut all_children = conn.prepare_cached(&format!(
        "SELECT {NODE_COLUMNS} FROM mqtt_topics WHERE parent = ?1"
    ))?;
    for item in &mut items {
        let held = present.within(item.seq, item.topics_whole);
        let count = if item.children_whole <= u64::try_from(held.len()).unwrap_or(u64::MAX) {
            all_children
                .query_map(params![item.node.path], tree_node)?
                .collect::<rusqlite::Result<Vec<TreeNode>>>()?
                .into_iter()
                .filter(|n| !present.within(n.seq, n.topics).is_empty())
                .count()
        } else {
            present_children(conn, Some(&item.node.path), held)?.len()
        };
        item.node.children = u64::try_from(count).unwrap_or(u64::MAX);
    }
    let next_cursor = match (more, items.last()) {
        (true, Some(last)) => Some(group_cursor(0, &last.node.name)?),
        _ => None,
    };
    Ok(Some(TopicLevel {
        page: Page {
            items: items.into_iter().map(|i| i.node).collect(),
            next_cursor,
        },
        partial: false,
    }))
}

/// The first `limit + 1` children of `parent` after `after` with a topic in the range, by name,
/// reading at most `limit + 1 + slack` children; `None` when that was not enough.
fn walk_by_name(
    conn: &Connection,
    parent: Option<&str>,
    after: Option<&str>,
    present: &Present,
    depth: usize,
    limit: usize,
    slack: usize,
) -> Result<Option<Vec<LevelItem>>> {
    let mut c = Conditions::new();
    match parent {
        Some(p) => c.push("parent = ?", [Value::Text(p.to_owned())]),
        None => c.push("parent IS NULL", []),
    }
    if let Some(a) = after {
        c.push("name > ?", [Value::Text(a.to_owned())]);
    }
    let sql = format!(
        "SELECT {NODE_COLUMNS} FROM mqtt_topics WHERE {} ORDER BY name",
        c.sql().unwrap_or_default()
    );
    let mut stmt = conn.prepare_cached(&sql)?;
    let mut rows = stmt.query(c.params().as_slice())?;
    let budget = limit.saturating_add(1).saturating_add(slack);
    let mut read = 0_usize;
    let mut items = Vec::new();
    while let Some(r) = rows.next()? {
        if read >= budget {
            return Ok(None);
        }
        read += 1;
        if let Some(item) = present.node(tree_node(r)?, depth) {
            items.push(item);
            if items.len() > limit {
                break;
            }
        }
    }
    Ok(Some(items))
}

/// SQL of the child of `?1` (first level when `root`) that holds the rank `?2`, if any: the last
/// one starting at or before it (index `mqtt_topics_seq`).
fn lookup_sql(root: bool) -> String {
    format!(
        "SELECT {NODE_COLUMNS} FROM mqtt_topics WHERE {} AND seq <= ?2 ORDER BY seq DESC LIMIT 1",
        if root { "parent IS ?1" } else { "parent = ?1" }
    )
}

/// The children of `parent` that hold the ranks of `held` (sorted), one lookup of the index
/// `(parent, seq)` per child found: at most one per rank.
fn present_children(
    conn: &Connection,
    parent: Option<&str>,
    held: &[(u64, TopicAcc)],
) -> Result<Vec<TreeNode>> {
    let mut stmt = conn.prepare_cached(&lookup_sql(parent.is_none()))?;
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(&(rank, _)) = held.get(i) {
        let sat = i64::try_from(rank).unwrap_or(i64::MAX);
        let child = stmt
            .query_row(params![parent, sat], tree_node)
            .optional()?
            .filter(|n| rank < n.seq.saturating_add(n.topics));
        match child {
            Some(node) => {
                let end = node.seq.saturating_add(node.topics);
                i += held
                    .get(i..)
                    .unwrap_or_default()
                    .partition_point(|p| p.0 < end);
                out.push(node);
            }
            // The rank of `parent` itself (a topic node), before its children.
            None => i += 1,
        }
    }
    Ok(out)
}

/// Ranks of the topics strictly below `parent` (its subtree without itself) and the depth of
/// `parent`; `None` when `parent` is not a node of the tree.
fn below(conn: &Connection, parent: Option<&str>) -> Result<Option<((u64, u64), usize)>> {
    let Some(p) = parent else {
        return Ok(Some(((0, total_topics(conn)?), 0)));
    };
    let node: Option<(i64, i64, bool)> = conn
        .query_row(
            "SELECT seq, topics, is_topic FROM mqtt_topics WHERE path = ?1",
            params![p],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    Ok(node.map(|(seq, topics, is_topic)| {
        let (seq, topics) = (unsigned(seq), unsigned(topics));
        (
            (
                seq.saturating_add(u64::from(is_topic)),
                seq.saturating_add(topics),
            ),
            crate::mqtt::levels(p).len(),
        )
    }))
}

/// A child of the level summed over its topics in the range, with what the next level needs.
struct LevelItem {
    node: TopicNode,
    seq: u64,
    /// Topics and children of the node in the whole session.
    topics_whole: u64,
    children_whole: u64,
}

/// The topics of a level with a row in the range, by rank.
struct Present(Vec<(u64, TopicAcc)>);

impl Present {
    fn all(&self) -> &[(u64, TopicAcc)] {
        &self.0
    }

    /// The topics of ranks `[seq, seq + topics)`: those of a node.
    fn within(&self, seq: u64, topics: u64) -> &[(u64, TopicAcc)] {
        let a = self.0.partition_point(|p| p.0 < seq);
        let b = self.0.partition_point(|p| p.0 < seq.saturating_add(topics));
        self.0.get(a..b).unwrap_or_default()
    }

    /// A node at `depth + 1` summed over its topics in the range, `None` without any.
    fn node(&self, node: TreeNode, depth: usize) -> Option<LevelItem> {
        let (seq, topics_whole, children_whole) = (node.seq, node.topics, node.children);
        let topics = self.within(seq, topics_whole);
        let (first_seq, first) = topics.first()?;
        let mut out = TopicNode {
            path: node.path,
            name: node.name,
            depth: u32::try_from(depth.saturating_add(1)).unwrap_or(u32::MAX),
            is_topic: node.is_topic && *first_seq == seq,
            children: 0,
            topics: u64::try_from(topics.len()).unwrap_or(u64::MAX),
            messages_pub: 0,
            messages_del: 0,
            payload_bytes: 0,
            retained: 0,
            first_ts: first.first_ts,
            last_ts: first.last_ts,
        };
        for (_, acc) in topics {
            out.messages_pub = out.messages_pub.saturating_add(acc.messages_pub);
            out.messages_del = out.messages_del.saturating_add(acc.messages_del);
            out.payload_bytes = out.payload_bytes.saturating_add(acc.payload_bytes);
            out.retained = out.retained.saturating_add(acc.retained);
            out.first_ts = out.first_ts.min(acc.first_ts);
            out.last_ts = out.last_ts.max(acc.last_ts);
        }
        Some(LevelItem {
            node: out,
            seq,
            topics_whole,
            children_whole,
        })
    }
}

/// Sums by topic of the rows overlapping `range` whose rank is in `[ranks.0, ranks.1)`, `None`
/// beyond `max_topics` distinct topics.
fn accumulate(
    conn: &Connection,
    range: TimeRange,
    (start, end): (u64, u64),
    max_topics: usize,
) -> Result<Option<Present>> {
    // Rank to accumulator, over the ranks below the parent (at most `MAX_TREE_TOPICS`: 4 MiB);
    // at most `max_topics` accumulators.
    let width = usize::try_from(end.saturating_sub(start)).unwrap_or(0);
    let mut slots: Vec<u32> = vec![u32::MAX; width];
    let mut accs: Vec<TopicAcc> = Vec::new();
    let mut overflow = false;
    scan(conn, range, (start, end), |row| {
        let index = usize::try_from(row.seq.saturating_sub(start)).unwrap_or(usize::MAX);
        let Some(slot) = slots.get_mut(index) else {
            return true;
        };
        if *slot == u32::MAX {
            if accs.len() >= max_topics {
                overflow = true;
                return false;
            }
            *slot = u32::try_from(accs.len()).unwrap_or(u32::MAX);
            accs.push(TopicAcc::new(row));
        }
        if let Some(acc) = usize::try_from(*slot).ok().and_then(|i| accs.get_mut(i)) {
            acc.add(row);
        }
        true
    })?;
    if overflow {
        return Ok(None);
    }
    // In tree order.
    let present = slots
        .iter()
        .enumerate()
        .filter(|(_, s)| **s != u32::MAX)
        .filter_map(|(i, s)| {
            let acc = accs.get(usize::try_from(*s).ok()?)?;
            Some((start.saturating_add(u64::try_from(i).ok()?), *acc))
        })
        .collect();
    Ok(Some(Present(present)))
}

#[cfg(test)]
pub(in crate::mqtt) fn plan_sql() -> String {
    scan_sql(FULL_COLUMNS)
}

#[cfg(test)]
pub(in crate::mqtt) fn lookup_plan_sql(root: bool) -> String {
    lookup_sql(root)
}
