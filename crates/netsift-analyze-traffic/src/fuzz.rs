//! Entry point of the `snmp` cargo-fuzz target (`fuzz/`, feature `fuzzing`, never enabled by the
//! application), re-exported by `netsift_analyze::fuzz`. It reaches a parser that is private to
//! its module without widening the public API.

/// SNMP v1/v2c communities (`credentials::snmp`).
pub fn snmp(data: &[u8]) {
    let _ = crate::credentials::snmp::parse(data);
}

#[cfg(test)]
mod tests {
    #[test]
    fn entry_point_accepts_any_bytes() {
        let samples: [&[u8]; 5] = [
            b"",
            b"\x00\x00\x00\x04\xfeSMB",
            b"NTLMSSP\x00\x03\x00\x00\x00",
            b"/login?password=x\nAuthorization: Basic dTpw\n\npassword=a%2",
            b"\x30\x03\x02\x01\x00",
        ];
        for s in samples {
            super::snmp(s);
        }
    }
}
