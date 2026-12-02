//! The session store, assembled (ADR-036): SQLite session schema, migrations, batched writer
//! and queries, under the paths the rest of the workspace uses.
//!
//! The code lives in `netsift-store-core` (connection, migrations, writer, end-of-import steps,
//! ranges, keyset pagination) and in one crate per group of tabs, `netsift-store-<group>`
//! (`local`, `web`, `files`, `messaging`, `traffic`), all re-exported here. This crate only
//! assembles what spans every group:
//!
//! - [`StoreRecord`]: the enum of every record, written by [`StoreWriter`];
//! - [`finalize::SESSION_FINALIZERS`]: every end-of-import step, in execution order;
//! - [`ASSEMBLY`]: both lists given to the code that depends on the core only (the API).
//!
//! Modules: [`Catalog`] (`catalog.db`); [`Session`] (one session directory); [`schema`]
//! (migration registries); [`query`] (base read queries and keyset pagination); [`traffic`]
//! (overview); [`connections`], [`ports`], [`servers`], [`network`], [`credentials`]; [`arp`],
//! [`ethernet`], [`ssdp`]; [`dns`], [`http`], [`tls`]; [`ftp`], [`objects`], [`smb`]; [`mqtt`],
//! [`sip`], [`telnet`]; [`range`] and [`ranges`] (time ranges and range databases, ADR-030).

pub mod finalize;
pub mod records;
pub mod writer;

pub use netsift_store_core::{catalog, deferred, migrate, query, range, schema, session};
pub use netsift_store_files::{ftp, objects, smb};
pub use netsift_store_local::{arp, ethernet, ssdp};
pub use netsift_store_messaging::{mqtt, sip, telnet};
pub use netsift_store_traffic::{
    connections, credentials, network, ports, ranges, servers, traffic,
};
pub use netsift_store_web::{dns, http, tls};

pub use connections::{ConversationRow, HostTrafficRow};
pub use finalize::{FinalizeReport, StepProgress, run_finalizers};
pub use netsift_store_core::{
    Assembly, Catalog, Connection, EndpointInfo, Keyset, OpenMode, Page, PageRequest, Result,
    Session, SessionId, SessionInfo, SessionState, StoreError, TimeRange, Upgrade, keyset_page,
};
pub use ports::OpenPortRow;
pub use records::{
    AnomalyRow, ChunkFormat, ChunkRow, ChunkStatus, FlowRow, HostRow, MetaRow, StoreRecord,
    TimeseriesRow,
};
pub use smb::{SmbAnnounceEntry, SmbAnnounceRow, SmbSessionEntry, SmbSessionRow};
pub use writer::{FinalizeWatch, StoreSender, StoreWriter, WriterConfig, WriterStats};

/// The end-of-import steps and the build of range databases of this build, for the code that
/// depends on the core only (`netsift_api_core::AppState`).
pub static ASSEMBLY: Assembly = Assembly {
    steps: finalize::SESSION_FINALIZERS,
    ranges: ranges::BUILDER,
};

/// Crate name, used by smoke tests and diagnostics.
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

#[cfg(test)]
mod deferred_tests;
#[cfg(test)]
mod tests {
    #[test]
    fn smoke() {
        assert_eq!(super::CRATE_NAME, "netsift-store");
    }
}
