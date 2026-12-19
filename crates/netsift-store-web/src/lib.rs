//! Session store of the web tabs (ADR-036): tables written by the analyzers, read queries of the
//! views and end-of-import steps. Depends on `netsift-store-core` only; `netsift-store` assembles
//! the records and the steps of every group.

pub mod dns;
pub mod host_web;
pub mod http;
pub mod tls;

// The modules of the core, under the paths the modules of this crate use.
use netsift_store_core::{append, finalize, query, range, records};
#[cfg(test)]
use netsift_store_core::{migrate, schema, session};

mod error {
    pub use netsift_store_core::{Result, StoreError};
}

#[cfg(test)]
mod testing {
    use netsift_store_core::{
        Connection, Finalizer, HostRow, Session, StoreWriter, WriteRecord, WriterConfig,
    };

    use crate::dns::DnsRow;

    /// The steps of the core and of this crate, in the order of `SESSION_FINALIZERS`.
    pub const STEPS: &[Finalizer] = &[
        netsift_store_core::deferred::FINALIZER,
        crate::dns::FINALIZER,
        crate::http::FINALIZER,
    ];

    /// The records these tests write, as in `netsift_store::StoreRecord` (which assembles every
    /// group, so this crate cannot use it).
    #[derive(Debug, Clone)]
    pub enum StoreRecord {
        Dns(Box<DnsRow>),
        Host(HostRow),
    }

    impl WriteRecord for StoreRecord {
        fn kind(&self) -> &'static str {
            match self {
                Self::Dns(r) => r.kind(),
                Self::Host(r) => r.kind(),
            }
        }

        fn insert(&self, conn: &Connection) -> netsift_store_core::Result<()> {
            match self {
                Self::Dns(r) => WriteRecord::insert(r, conn),
                Self::Host(r) => WriteRecord::insert(r, conn),
            }
        }
    }

    /// The writer of an import, with [`STEPS`].
    pub fn writer(session: Session) -> StoreWriter<StoreRecord> {
        StoreWriter::spawn(session, WriterConfig::default(), STEPS).unwrap()
    }
}
