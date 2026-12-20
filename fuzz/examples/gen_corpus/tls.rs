//! `tls`: TLS streams and records of the showcase, DTLS datagrams (P7.8), certificates by hand.

use netsift_fixtures::proto::x509;
use netsift_fixtures::scenarios::{self, hosts};
use netsift_fixtures::{Scenario, dtls};

use super::{Flow, Out, Result, Seeds, scenario, segments_of, side};

pub const SEEDS: Seeds = Seeds {
    sources: || {
        vec![
            scenario("tlsshow", &scenarios::tls_showcase),
            scenario("dtlsshow", &dtls_showcase),
        ]
    },
    flow,
    handmade,
};

fn dtls_showcase(sc: &mut Scenario) {
    dtls::showcase(sc, hosts::workstation(), hosts::tls_server());
}

fn flow(out: &mut Out, name: &str, flow: &Flow) -> Result {
    if flow.udp && flow.key.server.port == dtls::COAPS_PORT {
        let mut datagrams = vec![2u8];
        datagrams.extend_from_slice(&segments_of(flow));
        return out.put("tls", name, &datagrams);
    }
    if flow.udp || !matches!(flow.key.server.port, 443 | 8443) {
        return Ok(());
    }
    let mut stream = vec![1u8];
    stream.extend_from_slice(&segments_of(flow));
    out.put("tls", name, &stream)?;
    for to_server in [true, false] {
        let mut records = vec![0u8];
        records.extend_from_slice(&side(flow, to_server));
        out.put("tls", name, &records)?;
    }
    Ok(())
}

/// Certificates (bare DER, TLS pure mode).
fn handmade(out: &mut Out) -> Result {
    for (i, cn) in ["example.test", "ca.example.test"].iter().enumerate() {
        let mut spec = x509::CertSpec::new(*cn);
        spec.dns_names = vec![(*cn).to_owned(), format!("www.{cn}")];
        spec.ca = i == 1;
        let mut d = vec![0u8];
        d.extend_from_slice(&x509::self_signed_certificate(&spec));
        out.put("tls", "cert", &d)?;
    }
    Ok(())
}
