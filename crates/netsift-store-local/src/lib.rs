//! Session store of the local network tabs (ADR-036): tables written by the analyzers, read queries of the
//! views and end-of-import steps. Depends on `netsift-store-core` only; `netsift-store` assembles
//! the records and the steps of every group.

pub mod arp;
pub mod ethernet;
pub mod host_local;
pub mod ssdp;
#[cfg(test)]
mod testutil;
pub mod wifi;

// The modules of the core, under the paths the modules of this crate use.
#[cfg(test)]
use netsift_store_core::{migrate, schema};
use netsift_store_core::{query, range, records};

mod error {
    pub use netsift_store_core::Result;
}
