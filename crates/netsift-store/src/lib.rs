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
//! Every module of the core and of the groups is re-exported at the root under its own name
//! (`netsift_store::dns`, `netsift_store::query`...), [`ranges`] being the one of
//! `netsift-store-traffic` (which includes the cache of the core). Registration point of a new
//! module: one sorted `pub use` line below (ADR-036).

pub mod finalize;
pub mod records;
pub mod writer;

// Modules of the core and of the groups: one line per module, in the sorted order of rustfmt.
pub use netsift_store_core::append;
pub use netsift_store_core::catalog;
pub use netsift_store_core::catalog_repair;
pub use netsift_store_core::deferred;
pub use netsift_store_core::host;
pub use netsift_store_core::migrate;
pub use netsift_store_core::query;
pub use netsift_store_core::range;
pub use netsift_store_core::reanalysis;
pub use netsift_store_core::schema;
pub use netsift_store_core::session;
pub use netsift_store_files::documents;
pub use netsift_store_files::ftp;
pub use netsift_store_files::host_files;
pub use netsift_store_files::objects;
pub use netsift_store_files::smb;
pub use netsift_store_local::arp;
pub use netsift_store_local::ethernet;
pub use netsift_store_local::host_local;
pub use netsift_store_local::ssdp;
pub use netsift_store_local::wifi;
pub use netsift_store_messaging::host_messaging;
pub use netsift_store_messaging::ibm_mq;
pub use netsift_store_messaging::mqtt;
pub use netsift_store_messaging::mqtt_sn;
pub use netsift_store_messaging::sip;
pub use netsift_store_messaging::telnet;
pub use netsift_store_traffic::connections;
pub use netsift_store_traffic::credentials;
pub use netsift_store_traffic::hosts;
pub use netsift_store_traffic::network;
pub use netsift_store_traffic::ports;
pub use netsift_store_traffic::ranges;
pub use netsift_store_traffic::servers;
pub use netsift_store_traffic::traffic;
pub use netsift_store_web::dns;
pub use netsift_store_web::host_web;
pub use netsift_store_web::http;
pub use netsift_store_web::tls;

pub use connections::{ConversationRow, HostTrafficRow};
pub use finalize::{FinalizeReport, StepProgress, run_finalizers};
pub use netsift_store_core::{
    Assembly, Catalog, CatalogLock, Connection, EndpointInfo, Keyset, OpenMode, Page, PageRequest,
    Result, Session, SessionId, SessionInfo, SessionState, StoreError, TimeRange, Upgrade,
    keyset_page,
};
pub use ports::OpenPortRow;
pub use records::{
    AnomalyRow, ChunkCodec, ChunkFormat, ChunkRow, ChunkStatus, FlowRow, HostRow, MetaRow,
    StoreRecord, TimeseriesRow,
};
pub use smb::{SmbAnnounceEntry, SmbAnnounceRow, SmbFileRow, SmbSessionEntry, SmbSessionRow};
pub use writer::{Abandon, FinalizeWatch, StoreSender, StoreWriter, WriterConfig, WriterStats};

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
