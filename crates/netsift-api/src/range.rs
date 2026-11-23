//! End-to-end tests of the global time filter (P5.2, ADR-030) through the full router: every
//! filtered route of every crate of views. The parameters are read in `netsift_api_core::range`.

mod aggregate_tests;
mod equivalence_tests;
mod tests;
