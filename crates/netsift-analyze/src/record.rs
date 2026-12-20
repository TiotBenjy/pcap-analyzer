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

#[cfg(test)]
mod tests {
    use super::*;

    /// Every record is moved by value from a shard to the writer through bounded channels and
    /// `lift`: its size is the one of its largest variant. Measured in P7.6: 264 bytes, set by
    /// `Credential` (256, not boxed since P5.23), the other variants of the group enums fitting
    /// in it; copying them costs nothing next to their analysis. A record that grows beyond the
    /// bound boxes its large variant (`Credential` first).
    #[test]
    fn records_stay_small() {
        let sizes = [
            ("files", size_of::<FilesRecord>()),
            ("local", size_of::<LocalRecord>()),
            ("messaging", size_of::<MessagingRecord>()),
            ("traffic", size_of::<TrafficRecord>()),
            ("web", size_of::<WebRecord>()),
            (
                "credential",
                size_of::<netsift_analyze_core::credential::Credential>(),
            ),
            ("record", size_of::<Record>()),
        ];
        assert!(size_of::<Record>() <= 288, "{sizes:?}");
    }
}
