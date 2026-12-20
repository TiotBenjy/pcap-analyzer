//! Masking of the secrets of a text (`credential::{json, markup, uri}`).
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    netsift_analyze::fuzz::credential_text(data);
});
