//! `http` and `http_auth`: HTTP streams of varied traffic and images, credentials by hand.

use netsift_fixtures::proto::smb;
use netsift_fixtures::{credentials, http_mix, images};

use super::{Flow, Out, Result, Seeds, scenario, segments_of, side};

pub const SEEDS: Seeds = Seeds {
    sources: || {
        vec![
            scenario("httpmix", &http_mix::round),
            scenario("images", &images::gallery),
        ]
    },
    flow,
    handmade,
};

fn flow(out: &mut Out, name: &str, flow: &Flow) -> Result {
    if flow.udp || !matches!(flow.key.server.port, 80 | 8080) {
        return Ok(());
    }
    out.put("http", name, &segments_of(flow))?;
    let request = side(flow, true);
    if let Some(input) = http_auth_input(&request) {
        out.put("http_auth", name, &input)?;
    }
    Ok(())
}

/// `GET /x HTTP/1.1\r\nA: b\r\n\r\nbody` -> `/x\nA: b\n\nbody` (input of `http_auth`).
fn http_auth_input(request: &[u8]) -> Option<Vec<u8>> {
    let text = String::from_utf8_lossy(request);
    let (head, body) = text.split_once("\r\n\r\n")?;
    let mut lines = head.split("\r\n");
    let target = lines.next()?.split(' ').nth(1)?;
    let mut out = format!("{target}\n");
    for l in lines {
        out.push_str(l);
        out.push('\n');
    }
    out.push('\n');
    out.push_str(body);
    Some(out.into_bytes())
}

/// HTTP credentials: Basic, proxy, NTLM, Negotiate, form and query string.
fn handmade(out: &mut Out) -> Result {
    let auth = smb::ntlmssp_authenticate("CORP", "alice", "WS01", &[1; 24], &[2; 48]);
    let b64 = credentials::base64(&auth);
    let challenge = credentials::base64(&smb::ntlmssp_challenge([9; 8], "CORP"));
    for input in [
        "/login\nAuthorization: Basic YWxpY2U6c2VjcmV0\n\n".to_owned(),
        "/proxy\nProxy-Authorization: Basic Ym9iOnB3ZA==\n\n".to_owned(),
        format!("/ntlm\nWWW-Authenticate: NTLM {challenge}\nAuthorization: NTLM {b64}\n\n"),
        format!(
            "/neg\nWWW-Authenticate: Negotiate {challenge}\nAuthorization: Negotiate {b64}\n\n"
        ),
        "/form\nContent-Type: application/x-www-form-urlencoded\n\nuser=alice&password=s%3Acr+t"
            .to_owned(),
        "/q?username=bob&passwd=hunter2&x=%zz\nHost: example.test\n\n".to_owned(),
    ] {
        out.put("http_auth", "handmade", input.as_bytes())?;
    }
    Ok(())
}
