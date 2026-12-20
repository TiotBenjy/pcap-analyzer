//! DTLS handshakes over UDP (RFC 6347, RFC 9147) for the TLS analyzer (P7.8): a DTLS 1.2
//! handshake with a `HelloVerifyRequest` (the client sends its `ClientHello` twice), a certificate
//! split into fragments sent out of order with a retransmission, then encrypted traffic; a
//! DTLS 1.3 handshake (encrypted records with the unified header); and helpers to send several
//! handshakes on the same UDP flow (same ports).
//!
//! Hosts are those of [`crate::scenarios::hosts`]; keys and cookies are filler bytes.

use crate::packet::Host;
use crate::proto::tls::{self, ClientHello, ServerHello, dtls};
use crate::proto::x509::{CertSpec, self_signed_certificate};
use crate::scenario::Scenario;
use crate::time::NS_PER_MS;

/// CoAP over DTLS (RFC 7252), a common DTLS port.
pub const COAPS_PORT: u16 = 5684;

/// One DTLS handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DtlsSpec {
    pub sni: String,
    /// `dtls::DTLS_1_2`, `dtls::DTLS_1_0` or `dtls::DTLS_1_3`.
    pub version: u16,
    /// The server first answers with a `HelloVerifyRequest` (DTLS 1.0 and 1.2).
    pub hello_verify: bool,
    /// Client random (distinguishes two handshakes of the same flow).
    pub random: [u8; 32],
    /// Ends the handshake and exchanges application data.
    pub complete: bool,
}

impl DtlsSpec {
    pub fn new(sni: &str, version: u16) -> Self {
        Self {
            sni: sni.to_owned(),
            version,
            hello_verify: version != dtls::DTLS_1_3,
            random: [0x5a; 32],
            complete: true,
        }
    }
}

/// Datagram carrying `records`.
fn send(sc: &mut Scenario, from: Host, to: Host, ports: (u16, u16), records: &[Vec<u8>]) {
    sc.udp(from, to, ports.0, ports.1, &records.concat());
    sc.advance(NS_PER_MS);
}

/// Sends one DTLS handshake from `client:client_port` to `server:COAPS_PORT`.
#[allow(clippy::too_many_lines)] // One flight of the handshake after the other, in order.
pub fn handshake(sc: &mut Scenario, client: Host, server: Host, client_port: u16, spec: &DtlsSpec) {
    let tls13 = spec.version == dtls::DTLS_1_3;
    let to_server = (client_port, COAPS_PORT);
    let to_client = (COAPS_PORT, client_port);
    let hello = ClientHello {
        version: 0x0303,
        random: spec.random,
        session_id: Vec::new(),
        cipher_suites: vec![tls::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, 0xc0ae],
        sni: Some(spec.sni.clone()),
        alpn: vec!["coap".to_owned()],
        supported_versions: if tls13 {
            vec![dtls::DTLS_1_3, dtls::DTLS_1_2]
        } else {
            Vec::new()
        },
        key_share_groups: if tls13 {
            vec![tls::GROUP_X25519]
        } else {
            Vec::new()
        },
        grease: None,
    };
    let legacy = if spec.version == dtls::DTLS_1_0 {
        dtls::DTLS_1_0
    } else {
        dtls::DTLS_1_2
    };
    let tls_body = tls::client_hello_body(&hello);
    let mut client_seq = 0u16;
    let mut record_seq = 0u64;
    let ch = |cookie: &[u8], seq: u16, rseq: u64| {
        dtls::record(
            dtls::HANDSHAKE,
            dtls::DTLS_1_0,
            0,
            rseq,
            &dtls::message(
                dtls::CLIENT_HELLO,
                seq,
                &dtls::client_hello_body(&tls_body, legacy, cookie),
            ),
        )
    };
    let mut server_seq = 0u16;
    send(
        sc,
        client,
        server,
        to_server,
        &[ch(&[], client_seq, record_seq)],
    );
    if spec.hello_verify {
        let cookie = [0xc0; 20];
        send(
            sc,
            server,
            client,
            to_client,
            &[dtls::record(
                dtls::HANDSHAKE,
                dtls::DTLS_1_0,
                0,
                0,
                &dtls::message(
                    dtls::HELLO_VERIFY_REQUEST,
                    0,
                    &dtls::hello_verify_request_body(&cookie),
                ),
            )],
        );
        server_seq += 1;
        client_seq += 1;
        record_seq += 1;
        send(
            sc,
            client,
            server,
            to_server,
            &[ch(&cookie, client_seq, record_seq)],
        );
    }
    let sh = tls::server_hello_body(&ServerHello {
        version: 0x0303,
        random: [0x33; 32],
        session_id: if tls13 { Vec::new() } else { vec![0x44; 32] },
        cipher_suite: tls::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        alpn: (!tls13).then(|| "coap".to_owned()),
        selected_version: tls13.then_some(dtls::DTLS_1_3),
    });
    let sh = dtls::record(
        dtls::HANDSHAKE,
        legacy,
        0,
        1,
        &dtls::message(
            dtls::SERVER_HELLO,
            server_seq,
            &dtls::server_hello_body(&sh, legacy),
        ),
    );
    if tls13 {
        // Encrypted handshake and traffic: unified header with a 16-bit sequence and a length.
        let encrypted = |n: u16| {
            let mut r = vec![0x2c, 0, 1];
            r.extend_from_slice(&n.to_be_bytes());
            r.extend(std::iter::repeat_n(0xe3, usize::from(n)));
            r
        };
        send(sc, server, client, to_client, &[sh, encrypted(300)]);
        if spec.complete {
            send(sc, client, server, to_server, &[encrypted(60)]);
            send(sc, server, client, to_client, &[encrypted(40)]);
        }
        return;
    }
    // Certificate in three fragments: the last one first, then the first, the middle one,
    // and the first one again (retransmission).
    let cert = tls::certificate_body(&[self_signed_certificate(&CertSpec::new(&spec.sni))]);
    let third = cert.len() / 3 + 1;
    let frag = |i: usize, rseq: u64| {
        dtls::record(
            dtls::HANDSHAKE,
            legacy,
            0,
            rseq,
            &dtls::fragment(dtls::CERTIFICATE, server_seq + 1, &cert, i * third, third),
        )
    };
    send(sc, server, client, to_client, &[sh, frag(2, 2)]);
    send(sc, server, client, to_client, &[frag(0, 3)]);
    send(
        sc,
        server,
        client,
        to_client,
        &[
            frag(1, 4),
            frag(0, 5),
            dtls::record(
                dtls::HANDSHAKE,
                legacy,
                0,
                6,
                &dtls::message(dtls::SERVER_HELLO_DONE, server_seq + 2, &[]),
            ),
        ],
    );
    if !spec.complete {
        return;
    }
    send(
        sc,
        client,
        server,
        to_server,
        &[
            dtls::record(
                dtls::HANDSHAKE,
                legacy,
                0,
                record_seq + 1,
                &dtls::message(dtls::CLIENT_KEY_EXCHANGE, client_seq + 1, &[0x21; 33]),
            ),
            dtls::record(dtls::CHANGE_CIPHER_SPEC, legacy, 0, record_seq + 2, &[1]),
            dtls::record(dtls::HANDSHAKE, legacy, 1, 0, &[0x77; 40]),
        ],
    );
    send(
        sc,
        server,
        client,
        to_client,
        &[
            dtls::record(dtls::CHANGE_CIPHER_SPEC, legacy, 0, 7, &[1]),
            dtls::record(dtls::HANDSHAKE, legacy, 1, 0, &[0x78; 40]),
        ],
    );
    send(
        sc,
        client,
        server,
        to_server,
        &[dtls::record(
            dtls::APPLICATION_DATA,
            legacy,
            1,
            1,
            &[0xa1; 50],
        )],
    );
    send(
        sc,
        server,
        client,
        to_client,
        &[dtls::record(
            dtls::APPLICATION_DATA,
            legacy,
            1,
            1,
            &[0xa2; 70],
        )],
    );
}

/// A DTLS 1.2 session (with `HelloVerifyRequest`), a DTLS 1.3 session from another port, and two
/// DTLS 1.2 handshakes from the same port (one UDP flow, two sessions).
pub fn showcase(sc: &mut Scenario, client: Host, server: Host) {
    let port = sc.ephemeral_port();
    handshake(
        sc,
        client,
        server,
        port,
        &DtlsSpec::new("sensor.example.test", dtls::DTLS_1_2),
    );
    let port = sc.ephemeral_port();
    handshake(
        sc,
        client,
        server,
        port,
        &DtlsSpec::new("gw.example.test", dtls::DTLS_1_3),
    );
    let port = sc.ephemeral_port();
    let mut first = DtlsSpec::new("lamp.example.test", dtls::DTLS_1_2);
    first.hello_verify = false;
    handshake(sc, client, server, port, &first);
    sc.advance(2_000 * NS_PER_MS);
    let mut second = first.clone();
    second.random = [0x6b; 32];
    handshake(sc, client, server, port, &second);
}
