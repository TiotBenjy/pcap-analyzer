//! Session store of the traffic tabs (ADR-036): tables written by the analyzers, read queries of the
//! views and end-of-import steps. Depends on `netsift-store-core` only; `netsift-store` assembles
//! the records and the steps of every group.

pub mod connections;
pub mod credentials;
pub mod hosts;
pub mod network;
pub mod ports;
pub mod ranges;
pub mod servers;
pub mod traffic;

// The modules of the core, under the paths the modules of this crate use.
use netsift_store_core::{append, finalize, query, range, records, session};
#[cfg(test)]
use netsift_store_core::{migrate, schema};

mod error {
    pub use netsift_store_core::{Result, StoreError};
}

#[cfg(test)]
mod testing {
    use netsift_store_core::{Connection, Finalizer, FlowRow, HostRow, WriteRecord};

    use crate::connections::{ConversationRow, HostTrafficRow};
    use crate::ports::OpenPortRow;

    /// The records these tests write, as in `netsift_store::StoreRecord` (which assembles every
    /// group, so this crate cannot use it).
    #[derive(Debug, Clone)]
    pub enum StoreRecord {
        Conversation(ConversationRow),
        Flow(FlowRow),
        Host(HostRow),
        HostTraffic(HostTrafficRow),
        OpenPort(OpenPortRow),
    }

    impl StoreRecord {
        pub fn insert(&self, conn: &Connection) -> netsift_store_core::Result<()> {
            match self {
                Self::Conversation(r) => r.insert(conn),
                Self::Flow(r) => WriteRecord::insert(r, conn),
                Self::Host(r) => WriteRecord::insert(r, conn),
                Self::HostTraffic(r) => r.insert(conn),
                Self::OpenPort(r) => r.insert(conn),
            }
        }
    }

    /// The steps of the core and of this crate, in the order of `SESSION_FINALIZERS`, with the
    /// step `dns` (web group), which `servers` comes after, as a no-op: these tests write no DNS
    /// record.
    pub const STEPS: &[Finalizer] = &[
        netsift_store_core::deferred::FINALIZER,
        crate::traffic::FINALIZER,
        Finalizer {
            id: "dns",
            version: 1,
            after: &["indexes"],
            fills: &[],
            reads: &[],
            run: |_| Ok(()),
            incremental: None,
        },
        crate::servers::FINALIZER,
        crate::network::FINALIZER,
        crate::connections::FINALIZER,
        crate::ports::FINALIZER,
    ];

    /// Runs [`STEPS`]; every one must succeed.
    pub fn run_steps(conn: &Connection) {
        let report = netsift_store_core::finalize::run_steps(conn, STEPS, &mut |_| {}).unwrap();
        assert!(report.is_complete(), "{report:?}");
    }
}
