//! `lineproto`: FTP, SMTP, POP3 and IMAP streams, behind a selector byte, on their ports and on a
//! port that identifies nothing (recognition by content, ADR-056); the sources add the upgrades
//! to TLS of the four protocols (`STARTTLS`), on both kinds of ports, and look-alike traffic.

use netsift_fixtures::Packet;
use netsift_fixtures::credentials as fx;
use netsift_fixtures::detection::{self, TextProto};
use netsift_fixtures::scenario::TlsHandshake;
use netsift_fixtures::scenarios::hosts;

use super::{Flow, Out, Result, Seeds, scenario, segments_of};

pub const SEEDS: Seeds = Seeds {
    sources,
    flow,
    ..Seeds::NONE
};

/// Selector of the port that identifies nothing in the target (`PORTS[4]`).
const OFF_PORT: u8 = 4;

fn sources() -> Vec<(String, Vec<Packet>)> {
    let (ws, server) = (hosts::workstation(), hosts::web_server());
    vec![
        scenario("starttls", &|sc| {
            for proto in TextProto::ALL {
                let hs = TlsHandshake::new(&format!("{}.example.test", proto.label()));
                detection::starttls(sc, (ws, server, proto.port()), proto, &hs);
                detection::starttls(sc, (ws, server, proto.port() + 10_000), proto, &hs);
            }
        }),
        scenario("off-port", &|sc| {
            fx::pop3_login_on(sc, (ws, server, 1110), "carol", "pw");
            fx::imap_login_on(sc, (ws, server, 1143), "dave", "pw", false);
            detection::sip_tcp(sc, ws, server, 5080);
            detection::look_alikes(sc, ws, server);
        }),
    ]
}

fn flow(out: &mut Out, name: &str, flow: &Flow) -> Result {
    let sport = flow.key.server.port;
    if flow.udp {
        return Ok(());
    }
    let sel = match sport {
        21 => 0u8,
        25 | 587 | 2525 => 1,
        110 => 2,
        143 => 3,
        1110 | 1143 | 2121 | 5080 | 7000 | 7001 | 9000 | 9090 | 10021 | 10110 | 10143 | 10587 => {
            OFF_PORT
        }
        _ => return Ok(()),
    };
    let mut d = vec![sel];
    d.extend_from_slice(&segments_of(flow));
    out.put("lineproto", name, &d)
}
