//! Protocols recognized by content (ADR-056): FTP, mail, SIP, LDAP and SNMP on ports that do not
//! identify them, upgrades of SMTP, IMAP, POP3 and FTP to TLS (`STARTTLS`, `STLS`, `AUTH TLS`), and
//! look-alike traffic on unknown ports that must not be recognized.

use crate::packet::Host;
use crate::scenario::{HttpGet, Scenario, TcpExchange, TcpOptions, TlsHandshake};
use crate::sip::Message;

/// Lines of a scripted exchange: `(from_server, bytes)`.
type Script = [(bool, &'static [u8])];

/// A text protocol that can upgrade to TLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextProto {
    Ftp,
    Smtp,
    Pop3,
    Imap,
}

impl TextProto {
    pub const ALL: [Self; 4] = [Self::Ftp, Self::Smtp, Self::Pop3, Self::Imap];

    /// Well-known port (submission for SMTP).
    pub const fn port(self) -> u16 {
        match self {
            Self::Ftp => 21,
            Self::Smtp => 587,
            Self::Pop3 => 110,
            Self::Imap => 143,
        }
    }

    /// Label of the protocol (`flows.app_proto`, `tls_sessions.starttls`).
    pub const fn label(self) -> &'static str {
        match self {
            Self::Ftp => "ftp",
            Self::Smtp => "smtp",
            Self::Pop3 => "pop3",
            Self::Imap => "imap",
        }
    }

    /// Server and client lines up to the positive reply to the upgrade command.
    fn upgrade(self) -> &'static Script {
        match self {
            Self::Ftp => &[
                (true, b"220 Files of example.test ready\r\n"),
                (false, b"AUTH TLS\r\n"),
                (true, b"234 Proceed with negotiation.\r\n"),
            ],
            Self::Smtp => &[
                (true, b"220 mail.example.test ESMTP\r\n"),
                (false, b"EHLO ws01.example.test\r\n"),
                (
                    true,
                    b"250-mail.example.test\r\n250-PIPELINING\r\n250 STARTTLS\r\n",
                ),
                (false, b"STARTTLS\r\n"),
                (true, b"220 2.0.0 Ready to start TLS\r\n"),
            ],
            Self::Pop3 => &[
                (true, b"+OK POP3 server ready\r\n"),
                (false, b"CAPA\r\n"),
                (
                    true,
                    b"+OK Capability list follows\r\nUSER\r\nSTLS\r\n.\r\n",
                ),
                (false, b"STLS\r\n"),
                (true, b"+OK Begin TLS negotiation\r\n"),
            ],
            Self::Imap => &[
                (
                    true,
                    b"* OK [CAPABILITY IMAP4rev1 STARTTLS LOGINDISABLED] ready\r\n",
                ),
                (false, b"a1 STARTTLS\r\n"),
                (true, b"a1 OK Begin TLS negotiation now\r\n"),
            ],
        }
    }
}

/// A connection of `proto` to `server_port` that upgrades to TLS, then the handshake `hs` (its
/// own `tcp` options are ignored) and the close. `request` and `response` are the TLS data.
pub fn starttls(
    sc: &mut Scenario,
    (client, server, server_port): (Host, Host, u16),
    proto: TextProto,
    hs: &TlsHandshake,
) -> TcpExchange {
    let flights = sc.tls_flights(hs);
    let mut s = sc.tcp_open(client, server, &TcpOptions::new(server_port));
    for (from_server, line) in proto.upgrade() {
        if *from_server {
            s.server_send(line);
        } else {
            s.client_send(line);
        }
    }
    let (request, response) = s.tls(&flights);
    let client_port = s.client_port();
    let packets = s.close();
    TcpExchange {
        client_port,
        packets,
        request,
        response,
    }
}

/// A SIP `OPTIONS` (`REGISTER` over TCP) answered `200 OK`, from `client` to `server`.
fn sip_pair(
    method: &str,
    client: Host,
    server: Host,
    transport: &str,
    call_id: &str,
) -> [Vec<u8>; 2] {
    let via = format!(
        "SIP/2.0/{transport} {}:5062;branch=z9hG4bK{call_id}",
        client.ip
    );
    let from = format!("<sip:201@{}>;tag=f{call_id}", client.ip);
    let to = format!("<sip:201@{}>", server.ip);
    let uri = format!("sip:{}", server.ip);
    let request = Message::request(method, &uri)
        .header("Via", via.clone())
        .header("Max-Forwards", "70")
        .header("From", from.clone())
        .header("To", to.clone())
        .header("Call-ID", call_id)
        .header("CSeq", format!("1 {method}"))
        .header("User-Agent", "Deskphone 7.4.2")
        .bytes();
    let response = Message::response(200, "OK")
        .header("Via", via)
        .header("From", from)
        .header("To", format!("{to};tag=t{call_id}"))
        .header("Call-ID", call_id)
        .header("CSeq", format!("1 {method}"))
        .header("Server", "Example PBX 18.2")
        .bytes();
    [request, response]
}

/// SIP over TCP to `server_port`: a `REGISTER` and its `200 OK`.
pub fn sip_tcp(sc: &mut Scenario, client: Host, server: Host, server_port: u16) -> TcpExchange {
    let [request, response] = sip_pair("REGISTER", client, server, "TCP", "tcp1");
    let mut s = sc.tcp_open(client, server, &TcpOptions::new(server_port));
    let request = s.client_send(&request);
    let response = s.server_send(&response);
    let client_port = s.client_port();
    let packets = s.close();
    TcpExchange {
        client_port,
        packets,
        request,
        response,
    }
}

/// HTTP/2 with prior knowledge (`h2c`, RFC 9113 section 3.3) to `server_port`: the client
/// preface, its `SETTINGS` and a `HEADERS` frame, then the server's `SETTINGS`, its
/// acknowledgement and a `HEADERS` frame (header blocks not HPACK-valid: never decoded).
pub fn h2c(sc: &mut Scenario, client: Host, server: Host, server_port: u16) {
    let frame = |kind: u8, flags: u8, stream: u32, payload: &[u8]| {
        let len = u32::try_from(payload.len())
            .expect("short payload")
            .to_be_bytes();
        let mut f = vec![len[1], len[2], len[3], kind, flags];
        f.extend(stream.to_be_bytes());
        f.extend_from_slice(payload);
        f
    };
    // SETTINGS_MAX_CONCURRENT_STREAMS (3) = 100.
    let settings = frame(4, 0, 0, &[0, 3, 0, 0, 0, 100]);
    let mut request = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    request.extend(&settings);
    request.extend(frame(1, 0x05, 1, &[0x82, 0x84, 0x86]));
    let mut response = settings.clone();
    response.extend(frame(4, 0x01, 0, &[]));
    response.extend(frame(1, 0x05, 1, &[0x88]));
    let mut s = sc.tcp_open(client, server, &TcpOptions::new(server_port));
    s.client_send(&request);
    s.server_send(&response);
    s.close();
}

/// SIP over UDP between two ports that are not 5060: an `OPTIONS` and its `200 OK`.
pub fn sip_udp(sc: &mut Scenario, client: (Host, u16), server: (Host, u16)) {
    let [request, response] = sip_pair("OPTIONS", client.0, server.0, "UDP", "udp1");
    sc.udp(client.0, server.0, client.1, server.1, &request);
    sc.udp(server.0, client.0, server.1, client.1, &response);
}

/// Traffic on unknown ports that looks like the recognized protocols without being one: none of
/// it may be recognized.
pub fn look_alikes(sc: &mut Scenario, client: Host, server: Host) {
    // HTTP on an unknown port.
    sc.http_get(
        client,
        server,
        &HttpGet {
            tcp: TcpOptions::new(8_081),
            ..HttpGet::default()
        },
    );
    // A server that greets like FTP / SMTP, then a chat that is neither.
    let exchanges: [(u16, &Script); 5] = [
        (
            7_000,
            &[
                (true, b"220 hello\r\n"),
                (false, b"hi there\r\n"),
                (true, b"ok\r\n"),
            ],
        ),
        // Redis: `+OK` answers a client command (the server did not speak first).
        (
            6_380,
            &[
                (false, b"*1\r\n$4\r\nPING\r\n"),
                (true, b"+PONG\r\n"),
                (false, b"QUIT\r\n"),
                (true, b"+OK\r\n"),
            ],
        ),
        // A text protocol whose first line names SIP but is not a SIP message.
        (
            9_090,
            &[
                (
                    false,
                    b"INVITE sip:a@b SIP/2.0\r\nX-Only: one header\r\n\r\n",
                ),
                (true, b"SIP/2.0 200 OK\r\n\r\n"),
            ],
        ),
        // Binary.
        (
            9_000,
            &[
                (false, b"\x30\x05\x02\x01\x01\x42\x00\xff\xfe"),
                (true, b"\x00\x01\x02\x03"),
            ],
        ),
        // A greeting followed by an FTP command but a non-FTP reply.
        (
            7_001,
            &[
                (true, b"220 ready\r\n"),
                (false, b"USER bob\r\n"),
                (true, b"hello bob\r\n"),
            ],
        ),
    ];
    for (port, lines) in exchanges {
        let mut s = sc.tcp_open(client, server, &TcpOptions::new(port));
        for (from_server, data) in lines {
            if *from_server {
                s.server_send(data);
            } else {
                s.client_send(data);
            }
        }
        s.close();
    }
    // UDP text and an SNMP-looking datagram with a trailing byte.
    sc.udp(
        client,
        server,
        40_001,
        9_999,
        b"INVITE someone to lunch\r\n",
    );
    sc.udp(
        client,
        server,
        40_002,
        9_998,
        b"\x30\x0b\x02\x01\x01\x04\x01p\xa0\x03\x02\x01\x01\x00",
    );
}
