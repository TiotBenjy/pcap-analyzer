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
    )?;
    // Both directions of a connection that reads a file by two out-of-order pieces, one of them
    // larger than the framing buffer of the target (`fuzz::connection_input`).
    let head = |m| smb::Head::new(m, 1, 1);
    let file = (5, 6);
    let data: Vec<u8> = (0..3000u32).map(|i| u8::try_from(i % 251).unwrap_or(0)).collect();
    let messages = [
        (false, smb::tree_connect_request(smb::Head::new(1, 0, 1), "\\\\FS\\docs")),
        (true, smb::tree_connect_response(head(1), 1)),
        (false, smb::create_request(head(2), "a\\b.pdf", 1)),
        (true, smb::create_response(head(2), file, 3000, false)),
        (false, smb::read_request(head(3), file, 0, 1000)),
        (false, smb::read_request(head(4), file, 1000, 2000)),
        (true, smb::read_response(head(4), &data[1000..])),
        (true, smb::read_response(head(3), &data[..1000])),
        (false, smb::close_request(head(5), file)),
        (true, smb::close_response(head(5), Some(3000))),
    ];
    let framed: Vec<(bool, Vec<u8>)> = messages.iter().map(|(d, m)| (*d, smb::nbss(m))).collect();
    let pieces: Vec<(bool, &[u8])> = framed.iter().map(|(d, m)| (*d, m.as_slice())).collect();
    out.put(
        "smb",
        "file-read",
        &netsift_analyze::fuzz::smb_connection_input(&pieces),
    )
}
