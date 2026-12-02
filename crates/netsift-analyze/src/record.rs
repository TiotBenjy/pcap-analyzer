//! Records emitted by analyzers, as the engine receives them.
//!
//! `netsift-analyze` does not depend on the store: the engine translates each [`Record`] into
//! the corresponding store row. Each group crate defines the record enum of its analyzers
//! ([`LocalRecord`], [`WebRecord`]...); [`Record`] only assembles them (ADR-034), so that adding
//! a record to a group recompiles that group and the crates above it, never the other groups. An
//! analyzer that adds tables (its own `NNNN_<name>.sql` migration) adds **one variant** in the
//! sorted zone of its group's enum and the matching arm in the engine's translation
//! (`netsift-engine`, `translate.rs`).
//!
//! Records fed by several shards must be mergeable in any order: counters are additive,
//! hosts and flows are merged by key (see the merge rules of `netsift-store`).

use netsift_analyze_files::FilesRecord;
use netsift_analyze_local::LocalRecord;
use netsift_analyze_messaging::MessagingRecord;
use netsift_analyze_traffic::TrafficRecord;
use netsift_analyze_web::WebRecord;

/// One record for the store: the record of one group. Not `Eq`: variants may carry
/// floating-point values.
#[derive(Debug, Clone, PartialEq)]
pub enum Record {
    // --- groups: registration point, one variant per group crate, sorted alphabetically ---
    /// Analyzers of the files group (`netsift-analyze-files`).
    Files(FilesRecord),
    /// Analyzers of the local network group (`netsift-analyze-local`).
    Local(LocalRecord),
    /// Analyzers of the messaging group (`netsift-analyze-messaging`).
    Messaging(MessagingRecord),
    /// Analyzers of the traffic group (`netsift-analyze-traffic`).
    Traffic(TrafficRecord),
    /// Analyzers of the web group (`netsift-analyze-web`).
    Web(WebRecord),
}

impl From<FilesRecord> for Record {
    fn from(r: FilesRecord) -> Self {
        Self::Files(r)
    }
}

impl From<LocalRecord> for Record {
    fn from(r: LocalRecord) -> Self {
        Self::Local(r)
    }
}

impl From<MessagingRecord> for Record {
    fn from(r: MessagingRecord) -> Self {
        Self::Messaging(r)
    }
}

impl From<TrafficRecord> for Record {
    fn from(r: TrafficRecord) -> Self {
        Self::Traffic(r)
    }
}

impl From<WebRecord> for Record {
    fn from(r: WebRecord) -> Self {
        Self::Web(r)
    }
}
