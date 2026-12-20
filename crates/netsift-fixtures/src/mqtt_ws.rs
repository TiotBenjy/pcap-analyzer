//! MQTT over WebSocket and over TLS for the MQTT view (P5.15b): a WebSocket encoder ([`ws`]:
//! opening handshake, frames masked or not, RFC 6455), and scenarios: a browser dashboard on
//! port 9001 with subprotocol `mqtt` (masked frames, a PUBLISH cut between two frames of a
//! fragmented message and another between two messages, two packets in one frame, ping and pong
//! inside a fragmented message, a text frame, close), a client negotiating `permessage-deflate`
//! whose later messages are compressed, a WebSocket without subprotocol detected by its first
//! CONNECT, WebSocket and HTTP traffic that is not MQTT, and TLS sessions to port 8883 or
//! announcing MQTT by ALPN.
//!
//! Hosts are invented (RFC 1918 addresses, one arbitrary public address for the cloud
//! endpoint); every password is a fake, fixture-only value.

use crate::mqtt::mqtt_hosts;
use crate::mqtt::wire::{ConnectSpec, Mqtt};
use crate::packet::Host;
use crate::scenario::{Scenario, TcpOptions, TlsHandshake};
use crate::time::NS_PER_MS;

/// WebSocket port of the LAN broker (a common default of open-source brokers).
pub const WS_PORT: u16 = 9001;
/// Port of the WebSocket detected by its CONNECT (no subprotocol).
pub const WS_PLAIN_PORT: u16 = 8080;
/// IANA `secure-mqtt`.
pub const TLS_PORT: u16 = 8883;

/// Encoder of the WebSocket opening handshake and frames (RFC 6455).
pub mod ws {
    use std::fmt::Write as _;

    pub const CONTINUATION: u8 = 0;
    pub const TEXT: u8 = 1;
    pub const BINARY: u8 = 2;
    pub const CLOSE: u8 = 8;
    pub const PING: u8 = 9;
    pub const PONG: u8 = 10;

    /// One frame: FIN, RSV1, opcode, masking key (client frames), payload.
    pub fn frame(
        fin: bool,
        rsv1: bool,
        opcode: u8,
        mask: Option<[u8; 4]>,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut out = vec![(u8::from(fin) << 7) | (u8::from(rsv1) << 6) | (opcode & 0x0F)];
        let m = if mask.is_some() { 0x80 } else { 0 };
        match payload.len() {
            n @ 0..=125 => out.push(m | u8::try_from(n).expect("below 126")),
            n @ 126..=65_535 => {
                out.push(m | 0x7E);
                out.extend(u16::try_from(n).expect("16 bits").to_be_bytes());
            }
            n => {
                out.push(m | 0x7F);
                out.extend((n as u64).to_be_bytes());
            }
        }
        match mask {
            Some(key) => {
                out.extend(key);
                out.extend(payload.iter().enumerate().map(|(i, b)| b ^ key[i % 4]));
            }
            None => out.extend_from_slice(payload),
        }
        out
    }

    /// A whole binary message in one frame, masked with `key` when set.
    pub fn binary(mask: Option<[u8; 4]>, payload: &[u8]) -> Vec<u8> {
        frame(true, false, BINARY, mask, payload)
    }

    /// Close frame with a status code and reason.
    pub fn close(mask: Option<[u8; 4]>, code: u16, reason: &str) -> Vec<u8> {
        let mut p = code.to_be_bytes().to_vec();
        p.extend_from_slice(reason.as_bytes());
        frame(true, false, CLOSE, mask, &p)
    }

    /// The client's Upgrade request.
    pub fn request(
        path: &str,
        host: &str,
        protocols: &[&str],
        extensions: Option<&str>,
    ) -> Vec<u8> {
        let mut s = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"
        );
        if !protocols.is_empty() {
            let _ = write!(s, "Sec-WebSocket-Protocol: {}\r\n", protocols.join(", "));
        }
        if let Some(e) = extensions {
            let _ = write!(s, "Sec-WebSocket-Extensions: {e}\r\n");
        }
        s.push_str("User-Agent: fixture-browser/1.0\r\n\r\n");
        s.into_bytes()
    }

    /// The server's `101 Switching Protocols`.
    pub fn response(protocol: Option<&str>, extensions: Option<&str>) -> Vec<u8> {
        let mut s =
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
                     Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"
                .to_owned();
        if let Some(p) = protocol {
            let _ = write!(s, "Sec-WebSocket-Protocol: {p}\r\n");
        }
        if let Some(e) = extensions {
            let _ = write!(s, "Sec-WebSocket-Extensions: {e}\r\n");
        }
        s.push_str("\r\n");
        s.into_bytes()
    }
}

/// Hosts of the WebSocket and TLS connections.
pub mod ws_hosts {
    use super::Host;
    use crate::scenarios::hosts;

    /// Browser dashboard, 192.168.1.64.
    pub fn browser() -> Host {
        Host::v4([0x02, 0x00, 0x5e, 0x10, 0x00, 0x64], [192, 168, 1, 64])
    }

    /// Mobile application, 192.168.1.65.
    pub fn mobile() -> Host {
        Host::v4([0x02, 0x00, 0x5e, 0x10, 0x00, 0x65], [192, 168, 1, 65])
    }

    /// Device of a cloud `IoT` platform, 192.168.1.66.
    pub fn device() -> Host {
        Host::v4([0x02, 0x00, 0x5e, 0x10, 0x00, 0x66], [192, 168, 1, 66])
    }

    /// Cloud `IoT` endpoint in public address space (arbitrary address), through the router.
    pub fn cloud() -> Host {
        Host::v4(hosts::router().mac, [52, 214, 80, 17])
    }
}

/// Masking keys of the client frames, one per frame (a client picks a new key per frame).
#[derive(Debug, Default)]
struct Keys(u32);

impl Keys {
    #[allow(clippy::unnecessary_wraps)] // The masking key argument of the encoder.
    fn next(&mut self) -> Option<[u8; 4]> {
        self.0 = self.0.wrapping_mul(0x9E37_79B9).wrapping_add(0x7F4A_7C15);
        Some(self.0.to_be_bytes())
    }
}

const GAP_NS: i64 = 40 * NS_PER_MS;

/// Browser dashboard on [`WS_PORT`], subprotocol `mqtt`, MQTT 3.1.1 with a password: masked
/// client frames; SUBSCRIBE; a PUBLISH cut between the two frames of a fragmented message with a
/// ping between them (and its pong); a PUBLISH cut between two messages; two packets in one
/// frame; a text frame (not allowed, counted); deliveries from the broker in unmasked frames;
/// DISCONNECT, then close 1000.
#[allow(clippy::many_single_char_names)] // m, k, s, a, b: encoder, keys, session, halves.
pub fn dashboard_ws(sc: &mut Scenario, client: Host, broker: Host, password: &str) {
    let m = Mqtt::V311;
    let mut k = Keys::default();
    let mut s = sc.tcp_open(client, broker, &TcpOptions::new(WS_PORT));
    s.client_send(&ws::request("/mqtt", "192.168.1.40:9001", &["mqtt"], None));
    s.server_send(&ws::response(Some("mqtt"), None));
    let connect = ConnectSpec::v311("web-dashboard")
        .login("dashboard", Some(password))
        .encode();
    s.client_send(&ws::binary(k.next(), &connect));
    s.server_send(&ws::binary(None, &m.connack(false, 0, None)));
    let sub = m.subscribe(1, &[("plant/+/temperature", 0)], None);
    s.client_send(&ws::binary(k.next(), &sub));
    s.server_send(&ws::binary(None, &m.suback(1, &[0])));
    s.scenario().advance(GAP_NS);
    // A PUBLISH cut between the two frames of one message, with a ping in between.
    let set = m.publish_with(
        "plant/line1/setpoint",
        Some(5),
        1,
        false,
        false,
        None,
        b"21.0",
    );
    let (a, b) = set.split_at(7);
    s.client_send(&ws::frame(false, false, ws::BINARY, k.next(), a));
    s.client_send(&ws::frame(true, false, ws::PING, k.next(), b"hb"));
    s.server_send(&ws::frame(true, false, ws::PONG, None, b"hb"));
    s.client_send(&ws::frame(true, false, ws::CONTINUATION, k.next(), b));
    s.server_send(&ws::binary(None, &m.ack(4, 5, None)));
    // A PUBLISH cut between two messages.
    let note = m.publish("plant/line1/note", b"shift change at 14:00");
    let (a, b) = note.split_at(12);
    s.client_send(&ws::binary(k.next(), a));
    s.client_send(&ws::binary(k.next(), b));
    // Two packets in one frame.
    let mut both = m.publish("plant/line1/mode", b"auto");
    both.extend(m.pingreq());
    s.client_send(&ws::binary(k.next(), &both));
    s.server_send(&ws::binary(None, &m.pingresp()));
    // A text frame: not allowed by MQTT over WebSocket, counted and ignored.
    s.client_send(&ws::frame(true, false, ws::TEXT, k.next(), b"hello"));
    s.scenario().advance(GAP_NS);
    s.server_send(&ws::binary(
        None,
        &m.publish("plant/line1/temperature", br#"{"t":21.5}"#),
    ));
    s.server_send(&ws::binary(
        None,
        &m.publish("plant/line2/temperature", br#"{"t":19.8}"#),
    ));
    s.client_send(&ws::binary(k.next(), &m.disconnect(None, None)));
    s.client_send(&ws::close(k.next(), 1000, "bye"));
    s.server_send(&ws::close(None, 1000, ""));
    s.close();
}

/// Mobile application negotiating `permessage-deflate` (subprotocol `mqtt`, 5.0): CONNECT and
/// CONNACK uncompressed, then compressed messages (RSV1), not decoded.
pub fn mobile_deflate(sc: &mut Scenario, client: Host, broker: Host, password: &str) {
    let m = Mqtt::V5;
    let mut k = Keys(7);
    let mut s = sc.tcp_open(client, broker, &TcpOptions::new(WS_PORT));
    s.client_send(&ws::request(
        "/mqtt",
        "broker.lan:9001",
        &["mqtt"],
        Some("permessage-deflate; client_max_window_bits"),
    ));
    s.server_send(&ws::response(Some("mqtt"), Some("permessage-deflate")));
    let connect = ConnectSpec::v5("mobile-app")
        .login("mobile", Some(password))
        .encode();
    s.client_send(&ws::binary(k.next(), &connect));
    s.server_send(&ws::binary(None, &m.connack(false, 0, None)));
    for i in 0u8..3 {
        let deflated: Vec<u8> = (0..24).map(|j| j ^ i.wrapping_mul(31) ^ 0xA5).collect();
        s.client_send(&ws::frame(true, true, ws::BINARY, k.next(), &deflated));
        s.server_send(&ws::frame(true, true, ws::BINARY, None, &deflated[..12]));
    }
    s.client_send(&ws::close(k.next(), 1001, "going away"));
    s.close();
}

/// WebSocket on [`WS_PLAIN_PORT`] without subprotocol: MQTT 5.0 recognized by its first binary
/// message, a CONNECT; anonymous, one PUBLISH.
pub fn plain_ws(sc: &mut Scenario, client: Host, broker: Host) {
    let m = Mqtt::V5;
    let mut k = Keys(3);
    let mut s = sc.tcp_open(client, broker, &TcpOptions::new(WS_PLAIN_PORT));
    s.client_send(&ws::request("/ws", "broker.lan:8080", &[], None));
    s.server_send(&ws::response(None, None));
    s.client_send(&ws::binary(k.next(), &ConnectSpec::v5("kiosk-3").encode()));
    s.server_send(&ws::binary(None, &m.connack(false, 0, None)));
    s.client_send(&ws::binary(
        k.next(),
        &m.publish("kiosk/3/status", b"ready"),
    ));
    s.close();
}

/// Secrets of [`authorizer_ws`] (P7.1): signatures and tokens of the WebSocket query and of the
/// user name.
pub const AUTHORIZER_SECRETS: &[&str] = &[
    "ws-sig-5e7a91",
    "ws-token-c4d2",
    "user-sig-7f3b",
    "user-token-1a9c",
];

/// A device behind an AWS `IoT` custom authorizer over WebSocket on [`WS_PORT`] (P7.1): the query
/// of the Upgrade request and the user name both carry a signature and a token
/// ([`AUTHORIZER_SECRETS`]); no password. Client `thermo-ws`.
pub fn authorizer_ws(sc: &mut Scenario, client: Host, broker: Host) {
    let m = Mqtt::V311;
    let mut k = Keys(17);
    let mut s = sc.tcp_open(client, broker, &TcpOptions::new(WS_PORT));
    s.client_send(&ws::request(
        "/mqtt?x-amz-customauthorizer-name=plant&X-Amz-Signature=ws-sig-5e7a91\
         &token=ws-token-c4d2",
        "broker.lan:9001",
        &["mqtt"],
        None,
    ));
    s.server_send(&ws::response(Some("mqtt"), None));
    let user = "thermo-ws?x-amz-customauthorizer-name=plant\
                &x-amz-customauthorizer-signature=user-sig-7f3b&token=user-token-1a9c";
    s.client_send(&ws::binary(
        k.next(),
        &ConnectSpec::v311("thermo-ws").login(user, None).encode(),
    ));
    s.server_send(&ws::binary(None, &m.connack(false, 0, None)));
    s.client_send(&ws::binary(
        k.next(),
        &m.publish("plant/thermo/humidity", b"40"),
    ));
    s.close();
}

/// Traffic that is not MQTT over WebSocket: a chat WebSocket with text messages on port 8080, a
/// WebSocket whose first binary message is not a CONNECT, and an ordinary HTTP GET.
pub fn not_mqtt_ws(sc: &mut Scenario, client: Host, server: Host) {
    let mut k = Keys(11);
    let mut s = sc.tcp_open(client, server, &TcpOptions::new(WS_PLAIN_PORT));
    s.client_send(&ws::request("/chat", "chat.lan:8080", &["chat"], None));
    s.server_send(&ws::response(Some("chat"), None));
    s.client_send(&ws::frame(
        true,
        false,
        ws::TEXT,
        k.next(),
        b"{\"hello\":1}",
    ));
    s.server_send(&ws::frame(true, false, ws::TEXT, None, b"{\"ok\":1}"));
    s.close();
    let mut s = sc.tcp_open(client, server, &TcpOptions::new(WS_PLAIN_PORT));
    s.client_send(&ws::request("/stream", "chat.lan:8080", &[], None));
    s.server_send(&ws::response(None, None));
    s.client_send(&ws::binary(k.next(), &[0x82, 0x00, 0x13, 0x37]));
    s.close();
    let mut s = sc.tcp_open(client, server, &TcpOptions::new(WS_PLAIN_PORT));
    s.client_send(b"GET /index.html HTTP/1.1\r\nHost: chat.lan\r\n\r\n");
    s.server_send(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    s.close();
}

/// Server names of the TLS sessions.
pub const TLS_SNI: &str = "broker.plant.example";
pub const ALPN_SNI: &str = "mqtt.cloud.example";
pub const AMZN_SNI: &str = "device-gw.iot.example";

/// TLS sessions of MQTT: TLS 1.3 to [`TLS_PORT`] with a server name and no ALPN, TLS 1.2 to 443
/// offering and selecting ALPN `mqtt`, TLS 1.3 to 443 offering `x-amzn-mqtt-ca`; then an HTTPS
/// session (not MQTT).
pub fn tls_sessions(sc: &mut Scenario, client: Host, broker: Host, cloud: Host) {
    let mut hs = TlsHandshake::tls13(TLS_SNI);
    hs.alpn = Vec::new();
    hs.tcp = TcpOptions::new(TLS_PORT);
    sc.tls_handshake(client, broker, &hs);
    sc.advance(GAP_NS);
    let mut hs = TlsHandshake::new(ALPN_SNI);
    hs.alpn = vec!["mqtt".to_owned()];
    hs.selected_alpn = Some("mqtt".to_owned());
    hs.complete = true;
    sc.tls_handshake(client, cloud, &hs);
    sc.advance(GAP_NS);
    let mut hs = TlsHandshake::tls13(AMZN_SNI);
    hs.alpn = vec!["x-amzn-mqtt-ca".to_owned()];
    sc.tls_handshake(ws_hosts::device(), cloud, &hs);
    sc.advance(GAP_NS);
    sc.tls_handshake(client, cloud, &TlsHandshake::tls13("www.cloud.example"));
}

/// Expected results of [`mqtt_ws_showcase`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WsShowcaseCounts {
    /// MQTT connections over WebSocket.
    pub ws_connections: u64,
    /// TLS sessions of MQTT (port 8883 or ALPN).
    pub tls_sessions: u64,
}

/// Counts of [`mqtt_ws_showcase`].
pub const WS_SHOWCASE: WsShowcaseCounts = WsShowcaseCounts {
    ws_connections: 3,
    tls_sessions: 3,
};

/// Every WebSocket and TLS connection of the view, two seconds apart (counts: [`WS_SHOWCASE`]).
pub fn mqtt_ws_showcase(sc: &mut Scenario) {
    use mqtt_hosts::broker;
    use ws_hosts::{browser, cloud, mobile};
    let step = 2_000 * NS_PER_MS;
    dashboard_ws(sc, browser(), broker(), "web-fixture");
    sc.advance(step);
    mobile_deflate(sc, mobile(), broker(), "mobile-fixture");
    sc.advance(step);
    plain_ws(sc, mobile(), broker());
    sc.advance(step);
    not_mqtt_ws(sc, browser(), broker());
    sc.advance(step);
    tls_sessions(sc, mobile(), broker(), cloud());
}
