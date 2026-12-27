//! SIP over WebSocket (RFC 7118) authenticated by OAuth 2.0 bearer tokens (RFC 8898), and calls
//! sharing one RTP flow (P7.11):
//!
//! - a web softphone fetches a token from a Keycloak-like OIDC provider over HTTP in clear
//!   (discovery document, token endpoint), then registers over WebSocket on port 8088: REGISTER,
//!   401 with a `Bearer` challenge naming the provider (`authz_server`), REGISTER with
//!   `Authorization: Bearer <JWT>` (masked client frames, the message fragmented with a ping
//!   between its frames), 200; then a MESSAGE in a binary frame;
//! - a second softphone whose provider is only reached over TLS (server name of the issuer),
//!   registering with `Proxy-Authorization: Bearer` after a 407;
//! - an opaque (non-JWT) bearer token, refused with `error="invalid_token"`;
//! - a WebSocket that is not SIP (subprotocol `chat`) and a TLS session to 7443 (WSS);
//! - two calls between the same media endpoints within the UDP flow timeout: one RTP flow
//!   carries both, each with its own SSRC ([`SHARED_FIRST_PACKETS`], [`SHARED_SECOND_PACKETS`]).
//!
//! Every token is a fixture value: the JWT signatures are placeholders, never valid; hosts are
//! private addresses and `.test` names.

use crate::mqtt_ws::ws;
use crate::packet::Host;
use crate::scenario::{Scenario, TcpOptions, TlsHandshake};
use crate::sip::{self, Message, Phone, rtp_packet, sip_hosts};
use crate::time::NS_PER_MS;

/// WebSocket port of the PBX (a common default of open-source PBXs for SIP over WebSocket).
pub const WS_PORT: u16 = 8088;
/// HTTP port of the OIDC provider reached in clear.
pub const KC_PORT: u16 = 8080;
/// Host name of the provider reached in clear.
pub const KC_HOST: &str = "kc.example.test";
/// Realm of the provider reached in clear.
pub const KC_REALM: &str = "voip";
/// Host name of the provider reached over TLS only.
pub const SSO_HOST: &str = "sso.example.test";
/// Server name of the WSS session (not decrypted).
pub const WSS_SNI: &str = "pbx.example.test";
/// WSS port.
pub const WSS_PORT: u16 = 7443;
/// Call-IDs of the registrations.
pub const REGISTER_KC: &str = "ws-reg-dave-3c1f@df7jal23ls0d.invalid";
pub const REGISTER_SSO: &str = "ws-reg-erin-8a2b@k2v9q1x7.invalid";
pub const REGISTER_OPAQUE: &str = "ws-reg-opaque-11aa@m4n5b6.invalid";
/// Call-IDs of the two calls sharing one RTP flow.
pub const SHARED_FIRST: &str = "shared-rtp-1@10.20.0.21";
pub const SHARED_SECOND: &str = "shared-rtp-2@10.20.0.21";
/// RTP packets each way of the first and second call sharing one flow.
pub const SHARED_FIRST_PACKETS: usize = 25;
pub const SHARED_SECOND_PACKETS: usize = 12;
/// Opaque bearer token of [`REGISTER_OPAQUE`] (a fixture value).
pub const OPAQUE_TOKEN: &str = "op4que-f1xture-t0ken-9d8c7b6a5f4e";
/// Opaque bearer token of [`bearer_secrets_elsewhere`], with the `+`, `/` and `=` that RFC 6750
/// allows (sent percent-encoded in a URI).
pub const PLUS_TOKEN: &str = "pl+s/f1xture=t0ken+4b3a2918";
/// [`PLUS_TOKEN`] percent-encoded, as in the URI of [`bearer_secrets_elsewhere`].
pub const PLUS_TOKEN_ENCODED: &str = "pl%2Bs%2Ff1xture%3Dt0ken%2B4b3a2918";
/// Issue time of the fixture tokens (seconds, 2026-01-01T00:00:00Z).
pub const TOKEN_IAT: i64 = 1_767_225_600;

/// Hosts of the scenarios.
pub mod oauth_hosts {
    use super::Host;

    /// Web softphone of Dave, 10.20.0.40.
    pub fn dave() -> Host {
        Host::v4([0x02, 0x00, 0x5e, 0x20, 0x00, 0x40], [10, 20, 0, 40])
    }

    /// Web softphone of Erin, 10.20.0.41.
    pub fn erin() -> Host {
        Host::v4([0x02, 0x00, 0x5e, 0x20, 0x00, 0x41], [10, 20, 0, 41])
    }

    /// OIDC provider reached in clear (`kc.example.test`), 10.20.0.5.
    pub fn keycloak() -> Host {
        Host::v4([0x02, 0x00, 0x5e, 0x20, 0x00, 0x05], [10, 20, 0, 5])
    }

    /// OIDC provider reached over TLS (`sso.example.test`), 10.20.0.6.
    pub fn sso() -> Host {
        Host::v4([0x02, 0x00, 0x5e, 0x20, 0x00, 0x06], [10, 20, 0, 6])
    }
}

use oauth_hosts::{dave, erin, keycloak, sso};

/// base64url without padding (RFC 4648 section 5).
pub fn base64url(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let take = chunk.len() + 1;
        for i in 0..take {
            let idx = (n >> (18 - 6 * i)) & 0x3f;
            out.push(char::from(ALPHABET[idx as usize]));
        }
    }
    out
}

/// A fake JWT access token of `issuer` for `user` (placeholder signature, never valid).
pub fn fake_jwt(issuer: &str, user: &str, client: &str) -> String {
    let header = r#"{"alg":"RS256","typ":"JWT","kid":"fixture-key"}"#;
    let payload = format!(
        r#"{{"exp":{},"iat":{TOKEN_IAT},"jti":"fixture-{user}","iss":"{issuer}","aud":["pbx","account"],"sub":"0b5e7a4c-{user}","typ":"Bearer","azp":"{client}","preferred_username":"{user}","scope":"openid sip"}}"#,
        TOKEN_IAT + 300
    );
    format!(
        "{}.{}.{}",
        base64url(header.as_bytes()),
        base64url(payload.as_bytes()),
        base64url(b"fixture-signature-not-valid")
    )
}

/// The token of the softphone of Dave, issued by the provider in clear.
pub fn dave_token() -> String {
    fake_jwt(
        &format!("http://{KC_HOST}:{KC_PORT}/realms/{KC_REALM}"),
        "dave",
        "webphone",
    )
}

/// The token of the softphone of Erin, issued by the provider reached over TLS.
pub fn erin_token() -> String {
    fake_jwt(
        &format!("https://{SSO_HOST}/realms/corp"),
        "erin",
        "softphone",
    )
}

pub fn dave_phone() -> Phone {
    Phone {
        host: dave(),
        user: "dave",
        name: "Dave",
        agent: "WebPhone/2.4 (WebRTC)",
        rtp_port: 50_000,
    }
}

pub fn erin_phone() -> Phone {
    Phone {
        host: erin(),
        user: "erin",
        name: "Erin",
        agent: "SIP.js/0.21",
        rtp_port: 52_000,
    }
}

/// Successive masking keys of client frames.
struct Keys(u8);

impl Keys {
    fn next(&mut self) -> [u8; 4] {
        self.0 = self.0.wrapping_add(1);
        let k = self.0;
        [k, k ^ 0x5a, k.wrapping_mul(7), 0xc3]
    }
}

/// One HTTP/1.1 exchange on its own connection (request head and body, response).
fn http(sc: &mut Scenario, client: Host, server: Host, request: &str, response: &str) {
    let mut s = sc.tcp_open(client, server, &TcpOptions::new(KC_PORT));
    s.client_send(request.as_bytes());
    s.server_send(response.as_bytes());
    s.close();
}

fn json_response(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

/// The softphone of `phone` asks the provider in clear for its discovery document and a token
/// (password grant of a test client).
pub fn keycloak_token(sc: &mut Scenario, phone: &Phone, token: &str) {
    let base = format!("/realms/{KC_REALM}");
    let issuer = format!("http://{KC_HOST}:{KC_PORT}{base}");
    let discovery = format!(
        "{{\"issuer\":\"{issuer}\",\"token_endpoint\":\"{issuer}/protocol/openid-connect/token\",\
         \"jwks_uri\":\"{issuer}/protocol/openid-connect/certs\"}}"
    );
    http(
        sc,
        phone.host,
        keycloak(),
        &format!(
            "GET {base}/.well-known/openid-configuration HTTP/1.1\r\nHost: {KC_HOST}:{KC_PORT}\r\n\
             User-Agent: {}\r\n\r\n",
            phone.agent
        ),
        &json_response(&discovery),
    );
    sc.advance(40 * NS_PER_MS);
    let form = "grant_type=password&client_id=webphone&username=dave&password=fixture-pass-1";
    let reply = format!(
        "{{\"access_token\":\"{token}\",\"expires_in\":300,\"token_type\":\"Bearer\",\
         \"scope\":\"openid sip\"}}"
    );
    http(
        sc,
        phone.host,
        keycloak(),
        &format!(
            "POST {base}/protocol/openid-connect/token HTTP/1.1\r\nHost: {KC_HOST}:{KC_PORT}\r\n\
             Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{form}",
            form.len()
        ),
        &json_response(&reply),
    );
    sc.advance(40 * NS_PER_MS);
    http(
        sc,
        phone.host,
        keycloak(),
        &format!(
            "GET {base}/protocol/openid-connect/certs HTTP/1.1\r\nHost: {KC_HOST}:{KC_PORT}\r\n\r\n"
        ),
        &json_response("{\"keys\":[]}"),
    );
}

/// A REGISTER of `phone` to the PBX over WebSocket.
fn register(phone: &Phone, call_id: &str, cseq: u32) -> Message {
    let aor = format!("sip:{}@{}", phone.user, sip::REALM);
    Message::request("REGISTER", &format!("sip:{}", sip::REALM))
        .header(
            "Via",
            format!(
                "SIP/2.0/WS {}.invalid;branch=z9hG4bK{cseq}{}",
                phone.user, phone.rtp_port
            ),
        )
        .header("Max-Forwards", "70")
        .header("From", format!("<{aor}>;tag=ws{}", phone.rtp_port))
        .header("To", format!("<{aor}>"))
        .header("Call-ID", call_id)
        .header("CSeq", format!("{cseq} REGISTER"))
        .header(
            "Contact",
            format!("<sip:{}@{}.invalid;transport=ws>", phone.user, phone.user),
        )
        .header("Expires", "600")
        .header("User-Agent", phone.agent)
}

/// The PBX's answer to the REGISTER of `phone`.
fn answer(phone: &Phone, call_id: &str, cseq: u32, status: u16, reason: &str) -> Message {
    let aor = format!("sip:{}@{}", phone.user, sip::REALM);
    Message::response(status, reason)
        .header(
            "Via",
            format!(
                "SIP/2.0/WS {}.invalid;branch=z9hG4bK{cseq}{}",
                phone.user, phone.rtp_port
            ),
        )
        .header("From", format!("<{aor}>;tag=ws{}", phone.rtp_port))
        .header("To", format!("<{aor}>;tag=pbx{cseq}"))
        .header("Call-ID", call_id)
        .header("CSeq", format!("{cseq} REGISTER"))
        .header("Server", sip::pbx_party().agent)
}

/// How the registration authenticates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Challenge {
    /// 401 with `WWW-Authenticate`, then `Authorization`.
    Www,
    /// 407 with `Proxy-Authenticate`, then `Proxy-Authorization`.
    Proxy,
}

/// A registration over WebSocket with a bearer token: Upgrade (`sip`), REGISTER, challenge
/// naming `authz_server`, REGISTER with the token, then `final_status` (200, or 401 with
/// `error="invalid_token"`); a MESSAGE in a binary frame after a success.
#[allow(clippy::many_single_char_names)] // k, s, a, b, c: keys, session, halves, challenge.
pub fn ws_register_bearer(
    sc: &mut Scenario,
    phone: &Phone,
    call_id: &str,
    authz_server: &str,
    token: &str,
    challenge: Challenge,
    accepted: bool,
) {
    let pbx = sip_hosts::pbx();
    let mut k = Keys(phone.rtp_port.to_le_bytes()[0]);
    let mut s = sc.tcp_open(phone.host, pbx, &TcpOptions::new(WS_PORT));
    s.client_send(&ws::request("/ws", "10.20.0.2:8088", &["sip"], None));
    s.server_send(&ws::response(Some("sip"), None));
    // The first REGISTER fragmented in two text frames, a ping between them.
    let first = register(phone, call_id, 1).bytes();
    let (a, b) = first.split_at(first.len() / 2);
    s.client_send(&ws::frame(false, false, ws::TEXT, Some(k.next()), a));
    s.client_send(&ws::frame(true, false, ws::PING, Some(k.next()), b"ka"));
    s.server_send(&ws::frame(true, false, ws::PONG, None, b"ka"));
    s.client_send(&ws::frame(true, false, ws::CONTINUATION, Some(k.next()), b));
    let (status, reason, challenge_header, auth_header) = match challenge {
        Challenge::Www => (401, "Unauthorized", "WWW-Authenticate", "Authorization"),
        Challenge::Proxy => (
            407,
            "Proxy Authentication Required",
            "Proxy-Authenticate",
            "Proxy-Authorization",
        ),
    };
    let c = answer(phone, call_id, 1, status, reason).header(
        challenge_header,
        format!(
            "Bearer realm=\"{}\", scope=\"openid sip\", authz_server=\"{authz_server}\"",
            sip::REALM
        ),
    );
    s.server_send(&ws::frame(true, false, ws::TEXT, None, &c.bytes()));
    s.scenario().advance(120 * NS_PER_MS);
    let with_token = register(phone, call_id, 2).header(auth_header, format!("Bearer {token}"));
    s.client_send(&ws::frame(
        true,
        false,
        ws::TEXT,
        Some(k.next()),
        &with_token.bytes(),
    ));
    if accepted {
        let ok = answer(phone, call_id, 2, 200, "OK").header("Expires", "600");
        s.server_send(&ws::frame(true, false, ws::TEXT, None, &ok.bytes()));
        s.scenario().advance(500 * NS_PER_MS);
        let text = format!("{} is online", phone.name);
        let msg = Message::request("MESSAGE", &format!("sip:300@{}", sip::REALM))
            .header(
                "Via",
                format!(
                    "SIP/2.0/WS {}.invalid;branch=z9hG4bKm{}",
                    phone.user, phone.rtp_port
                ),
            )
            .header("Max-Forwards", "70")
            .header(
                "From",
                format!("<sip:{}@{}>;tag=m1", phone.user, sip::REALM),
            )
            .header("To", format!("<sip:300@{}>", sip::REALM))
            .header("Call-ID", format!("msg-{call_id}"))
            .header("CSeq", "1 MESSAGE")
            .header("User-Agent", phone.agent)
            .body("text/plain", &text)
            .bytes();
        s.client_send(&ws::binary(Some(k.next()), &msg));
    } else {
        let refused = answer(phone, call_id, 2, status, reason).header(
            challenge_header,
            format!(
                "Bearer realm=\"{}\", error=\"invalid_token\", \
                 error_description=\"Token is not active\", authz_server=\"{authz_server}\"",
                sip::REALM
            ),
        );
        s.server_send(&ws::frame(true, false, ws::TEXT, None, &refused.bytes()));
    }
    s.client_send(&ws::close(Some(k.next()), 1000, ""));
    s.server_send(&ws::close(None, 1000, ""));
    s.close();
}

/// Traffic that is not SIP over WebSocket: a chat WebSocket on [`WS_PORT`], and a TLS session to
/// [`WSS_PORT`] (SIP over secure WebSocket, not decrypted).
pub fn not_sip_ws(sc: &mut Scenario, client: Host) {
    let pbx = sip_hosts::pbx();
    let mut s = sc.tcp_open(client, pbx, &TcpOptions::new(WS_PORT));
    s.client_send(&ws::request("/chat", "10.20.0.2:8088", &["chat"], None));
    s.server_send(&ws::response(Some("chat"), None));
    let fake = Message::request("OPTIONS", "sip:x@y").bytes();
    s.client_send(&ws::frame(true, false, ws::TEXT, Some([1, 2, 3, 4]), &fake));
    s.close();
    sc.advance(100 * NS_PER_MS);
    let mut hs = TlsHandshake::tls13(WSS_SNI);
    hs.alpn = Vec::new();
    hs.tcp = TcpOptions::new(WSS_PORT);
    sc.tls_handshake(client, pbx, &hs);
}

/// Two calls from Alice to Bob 20 s apart reusing the same RTP ports: one UDP flow carries
/// both, with distinct SSRCs ([`SHARED_FIRST_PACKETS`] and [`SHARED_SECOND_PACKETS`] each way).
pub fn shared_rtp_calls(sc: &mut Scenario) {
    let (mut a, mut b) = (sip::alice_phone(), sip::bob_phone());
    a.rtp_port = 41_000;
    b.rtp_port = 43_000;
    for (call_id, packets, ssrc) in [
        (SHARED_FIRST, SHARED_FIRST_PACKETS, 0x5100_0001_u32),
        (SHARED_SECOND, SHARED_SECOND_PACKETS, 0x5200_0001_u32),
    ] {
        sip::sip_call_with(sc, call_id, &a, &b, |sc| {
            for i in 0..packets {
                let seq = u16::try_from(i).unwrap_or(u16::MAX);
                sc.udp(
                    a.host,
                    b.host,
                    a.rtp_port,
                    b.rtp_port,
                    &rtp_packet(seq, ssrc),
                );
                sc.udp(
                    b.host,
                    a.host,
                    b.rtp_port,
                    a.rtp_port,
                    &rtp_packet(seq, ssrc + 1),
                );
                sc.advance(100 * NS_PER_MS);
            }
        });
        sc.advance(20_000 * NS_PER_MS);
    }
}

/// The JWT that [`bearer_secrets_elsewhere`] quotes in an error description.
pub fn quoted_token() -> String {
    fake_jwt(
        &format!("https://{SSO_HOST}/realms/corp"),
        "frank",
        "deskphone",
    )
}

/// Bearer tokens out of the authorization headers, over UDP (not in the showcase): a 401 whose
/// `error_description` quotes a JWT, then a REGISTER with [`PLUS_TOKEN`] in
/// `Authorization: Bearer`, percent-encoded in an `access_token` URI parameter and in a custom
/// header. Every one of them must be masked before storage.
pub fn bearer_secrets_elsewhere(sc: &mut Scenario) {
    let phone = dave_phone();
    let pbx = sip::pbx_party();
    let call_id = "bearer-elsewhere-6f5e@10.20.0.40";
    let refused = answer(&phone, call_id, 1, 401, "Unauthorized").header(
        "WWW-Authenticate",
        format!(
            "Bearer realm=\"{}\", error=\"insufficient_scope\", \
             error_description=\"token {} lacks sip\"",
            sip::REALM,
            quoted_token()
        ),
    );
    sc.udp(pbx.host, phone.host, sip::PORT, sip::PORT, &refused.bytes());
    sc.advance(10 * NS_PER_MS);
    let again = register(&phone, call_id, 2)
        .header("Authorization", format!("Bearer {PLUS_TOKEN}"))
        .header("X-Auth-Token", PLUS_TOKEN)
        .header(
            "Reply-To",
            format!("<sip:dave@dave.invalid?access_token={PLUS_TOKEN_ENCODED}>"),
        );
    sc.udp(phone.host, pbx.host, sip::PORT, sip::PORT, &again.bytes());
}

/// Every case above (the bearer scenarios a few hundred milliseconds apart).
pub fn sip_oauth_showcase(sc: &mut Scenario) {
    let (d, e) = (dave_phone(), erin_phone());
    let token = dave_token();
    keycloak_token(sc, &d, &token);
    sc.advance(300 * NS_PER_MS);
    ws_register_bearer(
        sc,
        &d,
        REGISTER_KC,
        &format!("http://{KC_HOST}:{KC_PORT}/realms/{KC_REALM}"),
        &token,
        Challenge::Www,
        true,
    );
    sc.advance(800 * NS_PER_MS);
    let mut hs = TlsHandshake::tls13(SSO_HOST);
    hs.alpn = vec!["http/1.1".to_owned()];
    sc.tls_handshake(e.host, sso(), &hs);
    sc.advance(300 * NS_PER_MS);
    ws_register_bearer(
        sc,
        &e,
        REGISTER_SSO,
        &format!("https://{SSO_HOST}/realms/corp"),
        &erin_token(),
        Challenge::Proxy,
        true,
    );
    sc.advance(800 * NS_PER_MS);
    let mut opaque_phone = e.clone();
    opaque_phone.rtp_port += 2;
    ws_register_bearer(
        sc,
        &opaque_phone,
        REGISTER_OPAQUE,
        &format!("https://{SSO_HOST}/realms/corp"),
        OPAQUE_TOKEN,
        Challenge::Www,
        false,
    );
    sc.advance(800 * NS_PER_MS);
    not_sip_ws(sc, d.host);
    sc.advance(800 * NS_PER_MS);
    shared_rtp_calls(sc);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_matches_rfc4648() {
        for (raw, enc) in [
            ("", ""),
            ("f", "Zg"),
            ("fo", "Zm8"),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg"),
            ("fooba", "Zm9vYmE"),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64url(raw.as_bytes()), enc);
        }
        assert_eq!(base64url(&[0xfb, 0xff]), "-_8");
    }

    #[test]
    fn tokens_have_three_parts_and_the_showcase_builds() {
        let t = dave_token();
        assert_eq!(t.split('.').count(), 3);
        assert!(t.starts_with("eyJ"));
        let mut sc = Scenario::new();
        sip_oauth_showcase(&mut sc);
        assert!(sc.len() > 100);
    }
}
