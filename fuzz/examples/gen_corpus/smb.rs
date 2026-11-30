//! `smb`: NetBIOS datagrams, SMB streams per direction, session setups by hand.

use netsift_fixtures::proto::smb;

use super::{Flow, Out, Result, Seeds, side, udp_payloads};

pub const SEEDS: Seeds = Seeds {
    flow,
    handmade,
    ..Seeds::NONE
};

fn flow(out: &mut Out, name: &str, flow: &Flow) -> Result {
    match (flow.udp, flow.key.server.port) {
        (true, 138) => {
            for payload in udp_payloads(flow) {
                out.put("smb", name, payload)?;
            }
        }
        (false, 139 | 445) => {
            out.put("smb", name, &side(flow, true))?;
            out.put("smb", name, &side(flow, false))?;
        }
        _ => {}
    }
    Ok(())
}

fn handmade(out: &mut Out) -> Result {
    let auth = smb::ntlmssp_authenticate("CORP", "alice", "WS01", &[1; 24], &[2; 48]);
    out.put(
        "smb",
        "session-setup",
        &smb::nbss(&smb::smb2_session_setup_request(&auth)),
    )?;
    out.put(
        "smb",
        "smb1-setup",
        &smb::nbss(&smb::smb1_session_setup_andx_request(&auth)),
    )?;
    out.put(
        "smb",
        "negotiate",
        &smb::nbss(&smb::smb2_negotiate_response(0x0311, 1, [3; 16])),
    )
}
