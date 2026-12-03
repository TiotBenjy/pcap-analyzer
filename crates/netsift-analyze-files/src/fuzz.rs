//! Entry point of the `smb` cargo-fuzz target (`fuzz/`, feature `fuzzing`, never enabled by the
//! application), re-exported by `netsift_analyze::fuzz`. It reaches parsers that are private to
//! their module without widening the public API: it runs them on arbitrary bytes and drops what
//! they return.

use crate::smb::{browser, message, os};

/// Most NBSS frames walked in one input.
const MAX_FRAMES: usize = 64;

/// SMB and NetBIOS (`smb::message`, `smb::browser`, `smb::os`): the input as a sequence of NBSS
/// frames, as one bare PDU, and as a NetBIOS datagram (UDP 138).
pub fn smb(data: &[u8]) {
    let mut rest = data;
    for _ in 0..MAX_FRAMES {
        let Some((_, _, total)) = message::nbss_header(rest) else {
            break;
        };
        let end = total.min(rest.len());
        if let Some(pdu) = rest.get(4..end) {
            let _ = message::parse_pdu(pdu);
        }
        match rest.get(end..) {
            Some(next) if !next.is_empty() => rest = next,
            _ => break,
        }
    }
    let _ = message::parse_pdu(data);
    if let Some(a) = browser::parse_datagram(data) {
        let _ = a.destination.display();
        let _ = os::os_label(a.os_major, a.os_minor);
    }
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
            super::smb(s);
        }
    }
}
