//! Session store of the file tabs (ADR-036): tables written by the analyzers, read queries of the
//! views and end-of-import steps. Depends on `netsift-store-core`, and on `netsift-dissect` for the
//! pure classification of the documents only (ADR-049); `netsift-store` assembles the records and
//! the steps of every group.

pub mod documents;
pub mod ftp;
pub mod host_files;
pub mod objects;
pub mod smb;
#[cfg(test)]
mod testutil;

// The modules of the core, under the paths the modules of this crate use.
use netsift_store_core::{finalize, query, range, records};
#[cfg(test)]
use netsift_store_core::{migrate, schema, session};

mod error {
    pub use netsift_store_core::Result;
}
