//! Range databases of the aggregated views (P5.2b, ADR-030, `docs/specs/time-filter.md`,
//! « Agrégats précalculés »): what they hold and how they are built.
//!
//! Connections, Open Ports, Servers and Network read tables derived from the whole session:
//! conversations and traffic per host (written by the `connections` analyzer), open ports per host,
//! server roles and ranks, graph tables (end-of-import steps, ADR-014). Under a time range they are
//! derived again from the records of the range, by the code of those steps, into a **range
//! database**: a SQLite file that holds only these tables, under the same names and with the same
//! schema (copied from the session), plus a copy of `meta`. A view opens it as `main` with the
//! session attached as [`ATTACHED`]: an unqualified name finds the range table first and any other
//! table in the session, so the read queries of the views are unchanged.
//!
//! The cache of these databases (`RangeCache`: one build per range, the most recently used kept,
//! cancellation) is in the core, `netsift_store_core::ranges`, re-exported here; it builds them with
//! [`BUILDER`] (ADR-036).

mod build;
mod fold;

pub use fold::{MAX_LABELS, absent_id};
pub use netsift_store_core::ranges::*;

/// Tables of a range database copied from the session schema (`meta` first): the same names and
/// columns as in the session, rows of the range.
pub const RANGE_TABLES: &[&str] = build::COPIED;

/// Build of the range databases, given to `RangeCache::new` (`netsift_store::ASSEMBLY`).
pub const BUILDER: RangeBuilder = RangeBuilder {
    // Bumped when the build changes what it writes: older range databases are no longer used.
    // 2: MQTT and IBM MQ roles, DHCP signals (P6.9).
    // 3: first and last activity of the server evidence cut to the range (P6.13).
    // 4: stable ids of the conversations absent from the session (P7.2).
    version: 4,
    build: build::build,
};

#[cfg(test)]
mod tests;
