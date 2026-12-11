//! End-of-import steps of every group (ADR-014), in execution order: [`SESSION_FINALIZERS`].
//! The runner, the markers and the [`Finalizer`] type are in the core
//! ([`netsift_store_core::finalize`], re-exported here); each step is declared next to its tables,
//! in the crate of its group (`FINALIZER` of its module, ADR-036).

use netsift_store_core::Connection;
pub use netsift_store_core::finalize::*;

use crate::Result;

/// End-of-import steps, **in execution order**. Registration point: one line per analyzer.
/// A step goes after every step listed in its `after` (checked by a test); between
/// independent steps, append at the end. The order is never alphabetical by construction.
pub static SESSION_FINALIZERS: &[Finalizer] = &[
    // --- core ---
    crate::deferred::FINALIZER,
    crate::traffic::FINALIZER,
    // --- analyzers: one line each, in execution order ---
    crate::dns::FINALIZER,
    crate::servers::FINALIZER,
    crate::objects::FINALIZER,
    crate::http::FINALIZER,
    crate::network::FINALIZER,
    crate::connections::FINALIZER,
    crate::ports::FINALIZER,
    crate::sip::FINALIZER,
    crate::mqtt::FINALIZER,
    crate::mqtt_sn::FINALIZER,
    crate::ibm_mq::FINALIZER,
];

/// True when the current version of step `id` of [`SESSION_FINALIZERS`] is recorded as done
/// (false for an unknown step). Code of a group asks its own step: `FINALIZER.done(conn)`.
pub fn step_done(conn: &Connection, id: &str) -> Result<bool> {
    match SESSION_FINALIZERS.iter().find(|f| f.id == id) {
        Some(step) => step.done(conn),
        None => Ok(false),
    }
}

/// True when every step of [`SESSION_FINALIZERS`] is recorded as done.
pub fn finalizers_complete(conn: &Connection) -> Result<bool> {
    steps_complete(conn, SESSION_FINALIZERS)
}

/// Runs the steps of [`SESSION_FINALIZERS`] not recorded as done ([`run_steps`]).
/// Requires a writable connection outside any transaction.
pub fn run_finalizers(conn: &Connection) -> Result<FinalizeReport> {
    run_steps(conn, SESSION_FINALIZERS, &mut |_| {})
}

/// [`run_finalizers`], calling `progress` before each pending step and once after the last one.
pub fn run_finalizers_with_progress(
    conn: &Connection,
    progress: &mut dyn FnMut(StepProgress),
) -> Result<FinalizeReport> {
    run_steps(conn, SESSION_FINALIZERS, progress)
}

#[cfg(test)]
mod tests;
