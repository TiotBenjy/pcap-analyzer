//! `ntlmssp`: NTLMSSP messages found in any flow, and written by hand.

use netsift_fixtures::proto::smb;

use super::{Flow, Out, Result, Seeds};

pub const SEEDS: Seeds = Seeds {
    flow,
    handmade,
    ..Seeds::NONE
};

fn flow(out: &mut Out, name: &str, flow: &Flow) -> Result {
    for (_, _, payload) in &flow.pieces {
        if let Some(at) = find(payload, b"NTLMSSP\0") {
            out.put("ntlmssp", name, payload.get(at..).unwrap_or_default())?;
        }
    }
    Ok(())
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// NTLMSSP messages, bare (as in a Negotiate header).
fn handmade(out: &mut Out) -> Result {
    let auth = smb::ntlmssp_authenticate("CORP", "alice", "WS01", &[1; 24], &[2; 48]);
    out.put("ntlmssp", "negotiate", &smb::ntlmssp_negotiate())?;
    out.put(
        "ntlmssp",
        "challenge",
        &smb::ntlmssp_challenge([7; 8], "CORP"),
    )?;
    out.put("ntlmssp", "authenticate", &auth)
}
