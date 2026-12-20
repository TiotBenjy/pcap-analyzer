//! Entry points of the `credential_text`, `gss` and `ntlmssp` cargo-fuzz targets (`fuzz/`,
//! feature `fuzzing`, never enabled by the application), re-exported by `netsift_analyze::fuzz`
//! with those of the group crates.

use crate::credential::{json, markup, uri};
use crate::ntlmssp::{self, NtlmMessage};

/// Server challenge paired with a fuzzed AUTHENTICATE: the hashcat line only hex-encodes it, so
/// a fixed value loses nothing.
const SERVER_CHALLENGE: [u8; 8] = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];

/// Masking of the secrets of a text before it is stored ([`crate::credential`]): JSON keys and
/// fields, XML / GraphQL names, loose pairs, form parameters and URIs. Input: any text.
pub fn credential_text(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let _ = json::looks_like_json(&text);
    let _ = json::mask_json(&text);
    let _ = json::fields(&text, 64);
    let _ = markup::mask_markup(&text);
    let _ = markup::mask_loose_pairs(&text);
    let _ = uri::looks_like_form(&text);
    let _ = uri::mask_params(&text);
    let _ = uri::mask_uri(&text);
}

/// GSS-API tokens ([`crate::gss`]): SPNEGO wrapping, Kerberos AP-REQ (realm and service of
/// the ticket) or NTLMSSP. Input: a token.
pub fn gss(data: &[u8]) {
    let _ = format!("{:?}", crate::gss::parse(data));
}

/// NTLMSSP ([`crate::ntlmssp`]): any message (found anywhere in the input, as behind a SPNEGO
/// wrapping), then, for an AUTHENTICATE, its hashcat line with [`SERVER_CHALLENGE`].
pub fn ntlmssp(data: &[u8]) {
    if let Some(NtlmMessage::Authenticate(auth)) = ntlmssp::parse(data) {
        let _ = ntlmssp::hashcat(SERVER_CHALLENGE, &auth);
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
            super::ntlmssp(s);
            super::credential_text(s);
            super::gss(s);
        }
    }
}
