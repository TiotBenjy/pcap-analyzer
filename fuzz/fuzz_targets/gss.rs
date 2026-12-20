//! GSS-API tokens (`gss`): SPNEGO, Kerberos AP-REQ, NTLMSSP.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    netsift_analyze::fuzz::gss(data);
});
