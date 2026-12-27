//! Ingestion pipeline orchestration: threads, progress, cancellation.
//!
//! [`ingest`] imports a capture file or a folder of chunks into a new session ([`append`] adds
//! chunks to an existing one, ADR-040; [`reanalyze`] reads the chunks of a session again with this
//! build, ADR-069):
//!
//! 1. [`plan_input`]: inventory, grouping into chunk sets, [`GroupSelection`];
//! 2. one reader thread (`ChunkSetSource`: ordering, k-way merge, continuity checks);
//! 3. one decoder thread routing every packet to a flow shard (`shard_hash`);
//! 4. N shard threads, each with its own `FlowTable` and analyzer instances;
//! 5. the single store writer thread (`netsift-store`).
//!
//! Progress is reported through a callback on the calling thread; cancellation through a
//! shared [`CancelToken`].

// Captures are hostile input: no panic paths in library code (tests exempted by clippy.toml).
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod append;
mod blobs;
mod error;
pub mod export;
pub mod housekeeping;
mod ingest;
mod options;
mod pipeline;
mod plan;
pub mod reanalyze;
pub mod thumbs;
pub mod translate;
pub mod watch;

pub use append::{APPEND_FAILED_DETAIL, AppendRefusal, AppendReport, append, append_files};
pub use error::EngineError;
pub use export::{
    ExportError, ExportPlan, ExportProgress, ExportReport, Selection as ExportSelection,
    plan_export,
};
pub use ingest::{INTERRUPTED_DETAIL, IngestReport, ingest, ingest_files, recover_interrupted};
pub use netsift_capture::path::canonicalize as canonical_path;
pub use options::{CancelToken, IngestOptions, MAX_SHARDS, Phase, Progress, default_shards};
pub use pipeline::ANALYZER_PANICKED;
pub use plan::{GroupSelection, GroupSummary, InputPlan, kind_name, plan_files, plan_input};
pub use reanalyze::{
    ReanalysisPlan, ReanalyzeRefusal, ReanalyzeReport, SourceIssue, SourceProblem, plan_reanalysis,
    reanalyze,
};

/// Crate name, used by smoke tests and diagnostics.
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

#[cfg(test)]
mod tests {
    #[test]
    fn smoke() {
        assert_eq!(super::CRATE_NAME, "netsift-engine");
    }
}
