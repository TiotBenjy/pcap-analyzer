//! IEEE 802.11 management frame bodies (`netsift_dissect::wifi::mgmt`): the first byte is the
//! management subtype, the rest is the frame body after the MAC header.
#![no_main]

use libfuzzer_sys::fuzz_target;
use netsift_analyze::dissect::mgmt;

fuzz_target!(|data: &[u8]| {
    let subtype = data.first().copied().unwrap_or(0);
    let body = data.get(1..).unwrap_or_default();
    let m = mgmt::parse(subtype, body);
    let _ = format!("{m:?}");
    let _ = m.encryption.as_str();
    let _ = m.encryption.rank();
    let _ = mgmt::Encryption::from_rank(m.encryption.rank());
});
