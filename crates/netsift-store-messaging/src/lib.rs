//! Session store of the messaging tabs (ADR-036): tables written by the analyzers, read queries of the
//! views and end-of-import steps. Depends on `netsift-store-core` only; `netsift-store` assembles
//! the records and the steps of every group.

pub mod host_messaging;
pub mod ibm_mq;
pub mod mqtt;
pub mod mqtt_sn;
pub mod sip;
pub mod telnet;
pub mod tls_sessions;

// The modules of the core, under the paths the modules of this crate use.
use netsift_store_core::{finalize, query, range, records};
#[cfg(test)]
use netsift_store_core::{migrate, schema};

mod error {
    pub use netsift_store_core::{Result, StoreError};
}
