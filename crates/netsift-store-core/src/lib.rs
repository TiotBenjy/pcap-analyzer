//! Core of the session store (ADR-036): what every group of tabs shares.
//!
//! - [`append`]: appending chunks to a finished session (ADR-040);
//! - [`Catalog`]: `catalog.db`, the list of sessions of a data directory; [`catalog_repair`]: its
//!   rebuild from the session folders when it is damaged;
//! - [`Session`]: one `sessions/<id>/` directory (`session.db` in WAL mode, `blobs/`, `thumbs/`),
//!   its pragmas and the upgrade of older sessions (ADR-013);
//! - [`schema`]: migration registries of every table, core and groups (`migrations/NNNN_<name>.sql`,
//!   discovered by `build.rs`);
//! - [`StoreWriter`]: single writer thread committing [`WriteRecord`]s in batches;
//! - [`finalize`]: end-of-import steps (ADR-014) and their markers in `meta`; [`deferred`]: the
//!   first step, `indexes` (ADR-023);
//! - [`host`]: activity of one host in the tables of a group (host page);
//! - [`query`]: base read queries (chunks, anomalies, flows, `meta`) and keyset pagination;
//! - [`range`]: time ranges of the filtered routes (ADR-030); [`ranges`]: cache of the range
//!   databases of the aggregated views;
//! - [`reanalysis`]: sessions analyzed by an older version, the temporary database of their
//!   re-analysis and its swap (ADR-069);
//! - [`records`]: rows of the core tables (`meta`, `chunks`, `anomalies`, `timeseries`, `hosts`,
//!   `flows`).
//!
//! The queries and end-of-import steps of each group of tabs live in `netsift-store-<group>`
//! (`local`, `web`, `files`, `messaging`, `traffic`), which depend on this crate only.
//! `netsift-store` assembles them: the enum of every record, the list of every step and the
//! [`Assembly`] given to the API.

pub mod append;
pub mod catalog;
pub mod catalog_repair;
pub mod deferred;
mod error;
pub mod finalize;
pub mod host;
mod id;
pub mod migrate;
pub mod query;
pub mod range;
pub mod ranges;
pub mod reanalysis;
pub mod records;
pub mod schema;
pub mod session;
mod time;
pub mod writer;

pub use catalog::{Catalog, CatalogLock, SessionInfo, SessionState};
pub use error::{Result, StoreError};
pub use finalize::{FinalizeReport, Finalizer, StepProgress};
pub use id::SessionId;
pub use query::{EndpointInfo, Keyset, Page, PageRequest, keyset_page};
pub use range::TimeRange;
pub use ranges::RangeBuilder;
pub use records::{
    AnomalyRow, ChunkCodec, ChunkFormat, ChunkRow, ChunkStatus, FlowRow, HostRow, MetaRow,
    TimeseriesRow, WriteRecord,
};
/// Connection type of the read queries (for callers that hold one without naming `rusqlite`).
pub use rusqlite::Connection;
pub use session::{OpenMode, Session, Upgrade};
pub use writer::{Abandon, FinalizeWatch, StoreSender, StoreWriter, WriterConfig, WriterStats};

/// What the crates of groups bring to the core at run time, assembled once by `netsift-store`
/// (`netsift_store::ASSEMBLY`, ADR-036) and handed to the code that only depends on the core
/// (the API): the end-of-import steps, run by [`Session::open_finished`] on older sessions, and the
/// build of the range databases.
#[derive(Debug, Clone, Copy)]
pub struct Assembly {
    /// End-of-import steps, in execution order.
    pub steps: &'static [Finalizer],
    /// Build of the range databases of the aggregated views.
    pub ranges: RangeBuilder,
}

#[cfg(feature = "test-util")]
impl Assembly {
    /// The core alone: its step only (`indexes`), no range database. **Tests only** (feature
    /// `test-util`, never in a build that serves sessions): for crates that open no session of the
    /// groups (tests of the online features of the API); a session opened with it would keep the
    /// steps of the groups pending.
    pub const CORE_ONLY: Self = Self {
        steps: &[deferred::FINALIZER],
        ranges: RangeBuilder {
            version: 0,
            build: |_, _, _, _| {
                Err(StoreError::RangeBuild(
                    "no range database without the groups of the store".to_owned(),
                ))
            },
        },
    };
}

/// Crate name, used by smoke tests and diagnostics.
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

#[cfg(test)]
mod tests {
    #[test]
    fn smoke() {
        assert_eq!(super::CRATE_NAME, "netsift-store-core");
    }
}
