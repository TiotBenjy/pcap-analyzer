use std::fmt::Write as _;

use super::*;

const INVITE: &str = "INVITE sip:bob@biloxi.example.com SIP/2.0\r\n\
Via: SIP/2.0/UDP pc33.atlanta.example.com:5060;branch=z9hG4bK776asdhds\r\n\
Max-Forwards: 70\r\n\
To: Bob <sip:bob@biloxi.example.com>\r\n\
From: \"Alice \\\"A\\\" Liddell\" <sip:alice@atlanta.example.com>;tag=1928301774\r\n\
Call-ID: a84b4c76e66710@pc33.atlanta.example.com\r\n\
CSeq: 314159 INVITE\r\n\
Contact: <sip:alice@pc33.atlanta.example.com>\r\n\
User-Agent: Softphone/1.2\r\n\
Content-Type: application/sdp\r\n\
Content-Length: 132\r\n\
\r\n\
v=0\r\n\
o=alice 2890844526 2890844526 IN IP4 192.0.2.10\r\n\
s=-\r\n\
c=IN IP4 192.0.2.10\r\n\
t=0 0\r\n\
m=audio 49170 RTP/AVP 0 8\r\n\
a=sendrecv\r\n";

#[test]
fn parses_a_request_with_sdp() {
    let m = parse(INVITE.as_bytes()).unwrap();
    assert_eq!(
        m.start,
        StartLine::Request {
            method: "INVITE".to_owned(),
            uri: "sip:bob@biloxi.example.com".to_owned()
        }
    );
    assert!(m.is_request());
    assert_eq!(m.method(), Some("INVITE"));
    assert_eq!(
        m.call_id.as_deref(),
        Some("a84b4c76e66710@pc33.atlanta.example.com")
    );
    assert_eq!(m.from.name.as_deref(), Some("Alice \"A\" Liddell"));
    assert_eq!(m.from.uri.as_deref(), Some("sip:alice@atlanta.example.com"));
    assert_eq!(m.from.tag.as_deref(), Some("1928301774"));
    assert_eq!(m.to.name.as_deref(), Some("Bob"));
    assert_eq!(m.to.tag, None);
    assert_eq!(
        (m.cseq, m.cseq_method.as_deref()),
        (Some(314_159), Some("INVITE"))
    );
    assert_eq!(
        m.contact.as_deref(),
        Some("sip:alice@pc33.atlanta.example.com")
    );
    assert_eq!(
        m.via.as_deref(),
        Some("SIP/2.0/UDP pc33.atlanta.example.com:5060")
    );
    assert_eq!(m.software(), Some("Softphone/1.2"));
    assert_eq!(m.content_type.as_deref(), Some("application/sdp"));
    let sdp = m.sdp.unwrap();
    assert_eq!(sdp.media[0].port, 49170);
    assert_eq!(sdp.media[0].codecs, ["PCMU", "PCMA"]);
    assert_eq!(m.size, INVITE.len());
    assert!(!m.raw_truncated);
    assert!(!m.raw.contains('\r'));
}

#[test]
fn parses_responses_compact_forms_folding_and_lf() {
    let text = "SIP/2.0 180 Ringing\n\
v: SIP/2.0/TCP 192.0.2.4;branch=z9hG4bKnashds8\n\
f: sip:alice@example.com;tag=88sja8x\n\
t: <sip:bob@example.com>;tag=a6c85cf\n\
i: 3848276298220188511@example.com\n\
CSEQ: 1\n  invite\n\
server: PBX\n\tversion 2\n\
l: 0\n\n";
    let m = parse(text.as_bytes()).unwrap();
    assert_eq!(
        m.start,
        StartLine::Response {
            status: 180,
            reason: "Ringing".to_owned()
        }
    );
    assert_eq!(m.status(), Some(180));
    assert_eq!(m.method(), Some("INVITE"));
    assert_eq!(m.from.uri.as_deref(), Some("sip:alice@example.com"));
    assert_eq!(m.from.tag.as_deref(), Some("88sja8x"));
    assert_eq!(m.to.tag.as_deref(), Some("a6c85cf"));
    assert_eq!(m.server.as_deref(), Some("PBX version 2"));
    assert_eq!(m.software(), Some("PBX version 2"));
    assert_eq!(m.content_length, Some(0));
    let reason = parse(b"SIP/2.0 486 Busy  Here\r\n\r\n").unwrap();
    assert_eq!(
        reason.start,
        StartLine::Response {
            status: 486,
            reason: "Busy  Here".to_owned()
        }
    );
}

#[test]
fn digest_keeps_only_non_secret_parameters() {
    let text = "REGISTER sip:registrar.example.com SIP/2.0\r\n\
Call-ID: reg-1\r\n\
CSeq: 2 REGISTER\r\n\
Authorization: Digest username=\"alice\", realm=\"example.com\", nonce=\"ea9c8e88df84f1cec4341ae6cbe5a359\", uri=\"sip:registrar.example.com\", response=\"dfe56131d1958046689d83306477ecc\", algorithm=MD5, qop=auth, nc=00000001, cnonce=\"0a4f113b\"\r\n\
Expires: 3600\r\n\r\n";
    let m = parse(text.as_bytes()).unwrap();
    let auth = m.auth.unwrap();
    assert_eq!(auth.header, AuthHeader::Authorization);
    assert_eq!(auth.username.as_deref(), Some("alice"));
    assert_eq!(auth.realm.as_deref(), Some("example.com"));
    assert_eq!(auth.uri.as_deref(), Some("sip:registrar.example.com"));
    assert_eq!(auth.algorithm.as_deref(), Some("MD5"));
    assert_eq!(auth.qop.as_deref(), Some("auth"));
    assert_eq!(m.expires, Some(3600));
    assert!(!format!("{auth:?}").contains("ea9c8e88"));

    let challenge = parse(
        b"SIP/2.0 407 Proxy Authentication Required\r\nProxy-Authenticate: Digest realm=\"pbx\", nonce=\"x\"\r\n\r\n",
    )
    .unwrap();
    assert_eq!(challenge.challenge_realm.as_deref(), Some("pbx"));
    let basic = parse(b"OPTIONS sip:a SIP/2.0\r\nAuthorization: Basic YWxpY2U=\r\n\r\n").unwrap();
    assert!(basic.auth.is_none());
    let proxy =
        parse(b"INVITE sip:a SIP/2.0\r\nProxy-Authorization: digest username=bob\r\n\r\n").unwrap();
    assert_eq!(proxy.auth.unwrap().header, AuthHeader::ProxyAuthorization);
}

#[test]
fn rejects_what_is_not_sip() {
    for bad in [
        &b""[..],
        b"\x00\x01\x02\x03",
        b"GET / HTTP/1.1\r\n\r\n",
        b"HTTP/1.1 200 OK\r\n\r\n",
        b"INVITE sip:a SIP/3.0\r\n\r\n",
        b"INVITE sip:a\r\n\r\n",
        b"SIP/2.0 99 Too Low\r\n\r\n",
        b"SIP/2.0 2000 Big\r\n\r\n",
        b"IN VITE sip:a SIP/2.0\r\n\r\n",
    ] {
        assert!(parse(bad).is_none(), "{:?}", String::from_utf8_lossy(bad));
    }
}

#[test]
fn bounds_fields_headers_and_raw_text() {
    let mut text = String::from("OPTIONS sip:100@192.0.2.4 SIP/2.0\r\n");
    let _ = write!(text, "Call-ID: {}\r\n", "c".repeat(1000));
    let _ = write!(text, "User-Agent: {}\r\n", "é".repeat(1000));
    text.push_str("Subject: bidi\u{202E}text\u{1}\r\n");
    for i in 0..100 {
        let _ = write!(text, "X-Pad-{i}: {}\r\n", "p".repeat(40));
    }
    text.push_str("To: <sip:late@example.com>\r\n\r\n");
    let m = parse(text.as_bytes()).unwrap();
    assert_eq!(m.call_id.as_ref().unwrap().len(), MAX_CALL_ID);
    assert!(m.user_agent.as_ref().unwrap().len() <= MAX_FIELD);
    assert!(m.headers_truncated);
    assert!(m.to.uri.is_none(), "headers past the bound are ignored");
    assert!(m.raw_truncated);
    assert!(m.raw.len() <= 3 * MAX_RAW);
    assert!(
        !m.raw
            .chars()
            .any(|c| (c.is_control() && c != '\n' && c != '\t') || is_invisible(c))
    );
}

#[test]
fn cut_datagram_and_content_length_bound_the_body() {
    // No final empty line: the head is read up to its end.
    let cut = parse(b"BYE sip:bob@example.com SIP/2.0\r\nCall-ID: x1\r\nCSeq: 2 BYE").unwrap();
    assert_eq!(cut.call_id.as_deref(), Some("x1"));
    assert_eq!(cut.cseq_method.as_deref(), Some("BYE"));
    // The body stops at Content-Length: the trailing line is not SDP.
    let body = "SIP/2.0 200 OK\r\nContent-Type: application/sdp\r\nContent-Length: 20\r\n\r\n\
        c=IN IP4 192.0.2.1\r\nm=audio 4000 RTP/AVP 0\r\n";
    let m = parse(body.as_bytes()).unwrap();
    let sdp = m.sdp.unwrap();
    assert_eq!(sdp.connection, Some("192.0.2.1".parse().unwrap()));
    assert_eq!(sdp.media.len(), 0);
}

#[test]
fn frames_a_tcp_stream() {
    let one = "MESSAGE sip:bob@example.com SIP/2.0\r\nl: 5\r\n\r\nhello";
    let mut stream = one.as_bytes().to_vec();
    stream.extend_from_slice(b"SIP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n");
    assert_eq!(message_len(&stream), Ok(Some(one.len())));
    let rest = &stream[one.len()..];
    assert_eq!(message_len(rest), Ok(Some(rest.len())));
    // Partial: first line incomplete, head incomplete, body incomplete.
    assert_eq!(message_len(b"MESS"), Ok(None));
    assert_eq!(message_len(b"MESSAGE sip:b SIP/2.0\r\nl: 5"), Ok(None));
    assert_eq!(message_len(&stream[..one.len() - 1]), Ok(None));
    // No Content-Length over TCP: an empty body.
    assert_eq!(
        message_len(b"OPTIONS sip:b SIP/2.0\r\n\r\nNEXT"),
        Ok(Some(25))
    );
    assert_eq!(
        message_len(b"\x16\x03\x01\x02\x00"),
        Err(FrameError::NotSip)
    );
    assert_eq!(message_len(b"GET / HTTP/1.1\r\n"), Err(FrameError::NotSip));
    assert_eq!(
        message_len(b"OPTIONS sip:b SIP/2.0\r\nContent-Length: abc\r\n\r\n"),
        Err(FrameError::BadLength)
    );
    assert_eq!(
        message_len(b"OPTIONS sip:b SIP/2.0\r\nContent-Length: 999999\r\n\r\n"),
        Err(FrameError::TooLarge)
    );
    let endless = format!("OPTIONS sip:b SIP/2.0\r\n{}", "X-A: b\r\n".repeat(4000));
    assert_eq!(message_len(endless.as_bytes()), Err(FrameError::TooLarge));
    assert_eq!(keepalive_len(b"\r\n\r\nINVITE"), 4);
    assert_eq!(keepalive_len(b"INVITE"), 0);
}

#[test]
fn sdp_media_beyond_the_bound_are_flagged() {
    let mut body = String::from("c=IN IP4 192.0.2.1\r\n");
    for i in 0..12 {
        let _ = write!(body, "m=audio {} RTP/AVP 0\r\n", 4000 + i * 2);
    }
    let sdp = crate::sdp::parse(body.as_bytes()).unwrap();
    assert_eq!(sdp.media.len(), crate::sdp::MAX_MEDIA);
    assert!(sdp.media_truncated);
}

mod props {
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn never_panics_and_stays_bounded(data in proptest::collection::vec(any::<u8>(), 0..2048)) {
            if let Some(m) = super::parse(&data) {
                prop_assert!(m.raw.len() <= 3 * super::MAX_RAW);
                prop_assert!(m.call_id.as_ref().is_none_or(|c| c.len() <= super::MAX_CALL_ID));
            }
            let _ = super::message_len(&data);
        }

        #[test]
        fn sip_like_input_never_panics(
            lines in proptest::collection::vec("[A-Za-z:;=<>\" @.0-9/\t-]{0,40}", 0..30)
        ) {
            let text = format!("INVITE sip:x SIP/2.0\r\n{}\r\n\r\n", lines.join("\r\n"));
            prop_assert!(super::parse(text.as_bytes()).is_some());
            let _ = super::message_len(text.as_bytes());
        }
    }
}

#[test]
fn raw_text_masks_the_authentication_secrets() {
    let text = "REGISTER sip:registrar.example.com SIP/2.0\r\n\
Call-ID: reg-1\r\n\
Authorization: Digest username=\"alice\", realm=\"example.com\",\r\n \
nonce=\"ea9c8e88df84f1cec4341ae6cbe5a359\", uri=\"sip:registrar.example.com\",\r\n\
\tresponse=\"dfe56131d1958046689d83306477ecc\", algorithm=MD5, cnonce=\"0a4f113b\", opaque=\"5ccc\", nc=00000001\r\n\
Proxy-Authorization: Basic dXNlcjpzZWNyZXQ=\r\n\
WWW-Authenticate: Digest realm=\"pbx\", nonce=\"ea9c8e88df84f1cec4341ae6cbe5a359\"\r\n\
proxy-authorization:NewScheme token=abcdef\r\n\
Authentication-Info: nextnonce=\"47364c23432d2e131a5fb210812c\", rspauth=\"7d4a\"\r\n\
Content-Length: 0\r\n\r\n";
    let m = parse(text.as_bytes()).unwrap();
    for secret in [
        "ea9c8e88df84f1cec4341ae6cbe5a359",
        "dfe56131d1958046689d83306477ecc",
        "0a4f113b",
        "5ccc",
        "dXNlcjpzZWNyZXQ=",
        "abcdef",
        "47364c23432d2e131a5fb210812c",
        "7d4a",
    ] {
        assert!(!m.raw.contains(secret), "{secret} in {}", m.raw);
    }
    // Identity and context stay readable; the parsed fields are unchanged.
    assert!(
        m.raw.contains(
            "Authorization: Digest username=\"alice\", realm=\"example.com\", nonce=<masked>, \
         uri=\"sip:registrar.example.com\", response=<masked>, algorithm=MD5, cnonce=<masked>, \
         opaque=<masked>, nc=<masked>\n"
        ),
        "{}",
        m.raw
    );
    assert!(m.raw.contains("Proxy-Authorization: <masked>\n"));
    assert!(
        m.raw
            .contains("WWW-Authenticate: Digest realm=\"pbx\", nonce=<masked>\n")
    );
    assert!(m.raw.contains("proxy-authorization: <masked>\n"));
    assert!(m.raw.contains("Authentication-Info: <masked>\n"));
    assert!(
        m.raw
            .starts_with("REGISTER sip:registrar.example.com SIP/2.0\nCall-ID: reg-1\n")
    );
    assert!(m.raw.ends_with("Content-Length: 0\n\n"));
    assert_eq!(m.auth.as_ref().unwrap().username.as_deref(), Some("alice"));
    assert_eq!(m.challenge_realm.as_deref(), Some("pbx"));
    assert!(
        !format!("{m:?}").contains("Call-ID: reg-1"),
        "Debug never prints the raw text"
    );
}

#[test]
fn masking_spares_the_body_and_survives_a_cut_header() {
    // The body is not a head: a line that looks like a header is kept.
    let body = "MESSAGE sip:b SIP/2.0\r\nContent-Length: 30\r\n\r\nAuthorization: Basic not-head\n";
    let m = parse(body.as_bytes()).unwrap();
    assert!(m.raw.ends_with("\n\nAuthorization: Basic not-head\n"));
    // A datagram cut inside the value: what is there is masked, no line end is added.
    let cut = parse(b"INVITE sip:b SIP/2.0\r\nAuthorization: Basic dXNlcjpw").unwrap();
    assert_eq!(cut.raw, "INVITE sip:b SIP/2.0\nAuthorization: <masked>");
    assert_eq!(redact_auth("no header"), "no header");
}

#[test]
fn content_length_out_of_range_is_refused() {
    assert_eq!(
        message_len(b"OPTIONS sip:b SIP/2.0\r\nContent-Length: -5\r\n\r\n"),
        Err(FrameError::BadLength)
    );
    assert_eq!(
        message_len(b"OPTIONS sip:b SIP/2.0\r\nContent-Length: 99999999999999\r\n\r\n"),
        Err(FrameError::TooLarge)
    );
    // A folded continuation line is never read as Content-Length (as `collect_headers` does).
    assert_eq!(
        message_len(b"OPTIONS sip:b SIP/2.0\r\nSubject: a\r\n Content-Length: 5\r\n\r\nNEXT"),
        Ok(Some(57))
    );
    let m = parse(b"OPTIONS sip:b SIP/2.0\r\nContent-Length: -5\r\n\r\n").unwrap();
    assert_eq!(m.content_length, None);
}

#[test]
fn a_lone_carriage_return_never_hides_an_authorization() {
    let text = b"REGISTER sip:r SIP/2.0\r\nVia: SIP/2.0/UDP x\r\r\nAuthorization: Digest username=\"a\", response=\"cafe1234\"\r\n\r\n";
    let m = parse(text).unwrap();
    assert!(!m.raw.contains("cafe1234"), "{}", m.raw);
    assert!(m.raw.contains(
        "Via: SIP/2.0/UDP x\u{FFFD}\nAuthorization: Digest username=\"a\", response=<masked>"
    ));
}

#[test]
fn unquoted_digest_values_end_at_a_blank() {
    let m = parse(
        b"REGISTER sip:r SIP/2.0\r\nAuthorization: Digest username=alice response=abc123\r\n\r\n",
    )
    .unwrap();
    assert_eq!(m.auth.as_ref().unwrap().username.as_deref(), Some("alice"));
    assert!(!m.raw.contains("abc123"), "{}", m.raw);
}

#[test]
fn uri_passwords_are_masked() {
    let text = "INVITE sip:bob:hunter2@example.com SIP/2.0\r\n\
From: \"A\" <sips:alice:s3cret@example.com;transport=tls>;tag=1\r\n\
To: sip:bob:hunter2@example.com\r\n\
Contact: <sip:alice@10.0.0.1:5060>\r\n\
Content-Length: 18\r\n\r\nsip:not:head@body\n";
    let m = parse(text.as_bytes()).unwrap();
    for secret in ["hunter2", "s3cret"] {
        assert!(
            !m.raw
                .get(..m.raw.find("\n\n").unwrap())
                .unwrap()
                .contains(secret),
            "{}",
            m.raw
        );
    }
    assert!(
        m.raw
            .starts_with("INVITE sip:bob:<masked>@example.com SIP/2.0\n")
    );
    assert!(m.raw.ends_with("sip:not:head@body\n"), "the body is kept");
    assert_eq!(
        m.from.uri.as_deref(),
        Some("sips:alice:<masked>@example.com;transport=tls")
    );
    assert_eq!(m.to.uri.as_deref(), Some("sip:bob:<masked>@example.com"));
    // A port is not a password: `user@host:port` and `host:port` are kept.
    assert_eq!(m.contact.as_deref(), Some("sip:alice@10.0.0.1:5060"));
    assert_eq!(
        mask_uri_passwords("sip:10.0.0.1:5060;lr"),
        "sip:10.0.0.1:5060;lr"
    );
    assert_eq!(mask_uri_passwords("SIP:u:p@h"), "SIP:u:<masked>@h");
    assert_eq!(
        mask_uri_passwords("gossip:u:p@h is sip"),
        "gossip:u:<masked>@h is sip"
    );
    assert!(
        matches!(&m.start, StartLine::Request { uri, .. } if uri == "sip:bob:<masked>@example.com")
    );
}

#[test]
fn strict_recognition_needs_every_mandatory_header() {
    // INVITE announces 132 body bytes but carries 126: an incomplete message is not recognized.
    assert!(parse_strict(INVITE.as_bytes()).is_none());
    let full = INVITE.replacen("Content-Length: 132", "Content-Length: 126", 1);
    let invite = full.as_bytes();
    assert!(parse_strict(invite).is_some());
    let ok = "SIP/2.0 200 OK\r\nVia: SIP/2.0/TCP h;branch=z9hG4bK1\r\nFrom: <sip:a@x>;tag=1\r\n\
              To: <sip:b@y>;tag=2\r\nCall-ID: c1\r\nCSeq: 1 REGISTER\r\nContent-Length: 0\r\n\r\n";
    assert!(parse_strict(ok.as_bytes()).is_some());
    // Each mandatory header removed in turn: not recognized.
    for header in ["Via:", "From:", "To:", "Call-ID:", "CSeq:"] {
        let cut: String = full
            .split_inclusive("\r\n")
            .filter(|l| !l.starts_with(header))
            .collect();
        assert!(parse_strict(cut.as_bytes()).is_none(), "{header}");
    }
    // Unknown method, CSeq method that does not match, request URI of another scheme.
    for bad in [
        full.replacen("INVITE sip:", "FOO sip:", 1),
        full.replacen("CSeq: 314159 INVITE", "CSeq: 314159 BYE", 1),
        full.replacen("INVITE sip:bob", "INVITE http://bob", 1),
        full.replacen("Via: SIP/2.0/UDP", "Via: HTTP/1.1", 1),
    ] {
        assert!(parse_strict(bad.as_bytes()).is_none(), "{bad}");
    }
    // Head not complete, or body shorter than Content-Length.
    assert!(parse_strict(&invite[..200]).is_none());
    assert!(parse_strict(&invite[..invite.len() - 10]).is_none());
    // Other text protocols.
    for other in [
        &b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"[..],
        b"220 ftp.example.test FTP ready\r\n",
        b"\x16\x03\x01\x00\x10",
        b"",
    ] {
        assert!(parse_strict(other).is_none());
    }
}

#[test]
fn malformed_digest_parameters_are_masked() {
    // A key that is not a token: `response "..."` has no `=` and reads as part of the next key.
    let m = parse(
        b"REGISTER sip:r SIP/2.0\r\nAuthorization: Digest username=\"alice\", response \"f00dfeed01\", nonce=\"n1\"\r\n\r\n",
    )
    .unwrap();
    assert!(!m.raw.contains("f00dfeed01"), "{}", m.raw);
    assert!(
        m.raw
            .contains("Authorization: Digest username=\"alice\", <masked>\n"),
        "{}",
        m.raw
    );
    assert_eq!(m.auth.as_ref().unwrap().username.as_deref(), Some("alice"));
    // A kept parameter whose quote is never closed swallows the rest: masked, never parsed.
    let m = parse(
        b"REGISTER sip:r SIP/2.0\r\nAuthorization: Digest realm=\"r\", username=\"alice, response=c0ffee02\r\n\r\n",
    )
    .unwrap();
    assert!(!m.raw.contains("c0ffee02"), "{}", m.raw);
    assert!(m.raw.contains("username=<masked>"), "{}", m.raw);
    let auth = m.auth.as_ref().unwrap();
    assert_eq!(
        (auth.username.as_deref(), auth.realm.as_deref()),
        (None, Some("r"))
    );
    // An unquoted kept value that holds `=` swallowed the next parameter.
    let m = parse(
        b"REGISTER sip:r SIP/2.0\r\nAuthorization: Digest username=alice;response=beef9abc, algorithm=MD5\r\n\r\n",
    )
    .unwrap();
    assert!(!m.raw.contains("beef9abc"), "{}", m.raw);
    assert!(
        m.raw
            .contains("Authorization: Digest username=<masked>, algorithm=MD5\n"),
        "{}",
        m.raw
    );
    assert_eq!(m.auth.as_ref().unwrap().username, None);
    // An empty key is not a token either.
    let m = parse(b"REGISTER sip:r SIP/2.0\r\nAuthorization: Digest =d00d0003\r\n\r\n").unwrap();
    assert!(!m.raw.contains("d00d0003"), "{}", m.raw);
}

#[test]
fn uri_passwords_cut_by_a_bound_are_masked() {
    // The raw text stops at MAX_RAW inside the password of a URI.
    let pad = "p".repeat(MAX_RAW - 60);
    let text = format!(
        "MESSAGE sip:b SIP/2.0\r\nX-Pad: {pad}\r\nFrom: <sip:alice:zz9secretzz9secretzz9@example.com>\r\n\r\n"
    );
    let cut_at = text.find("zz9").unwrap();
    assert!(
        cut_at < MAX_RAW && MAX_RAW < cut_at + 20,
        "the bound falls in the password"
    );
    let m = parse(text.as_bytes()).unwrap();
    assert!(m.raw_truncated);
    assert!(!m.raw.contains("zz9"), "{}", &m.raw[m.raw.len() - 80..]);
    assert!(
        m.raw.ends_with("From: <sip:alice:<masked>"),
        "{}",
        &m.raw[m.raw.len() - 80..]
    );
    assert_eq!(
        m.from.uri.as_deref(),
        Some("sip:alice:<masked>@example.com")
    );
    // A datagram cut inside a URI password: the raw text and the extracted URI.
    let m = parse(b"INVITE sip:b SIP/2.0\r\nTo: <sip:bob:hunter").unwrap();
    assert!(!m.raw.contains("hunter"), "{}", m.raw);
    assert_eq!(m.raw, "INVITE sip:b SIP/2.0\nTo: <sip:bob:<masked>");
    assert_eq!(m.to.uri.as_deref(), Some("<sip:bob:<masked>"));
    // A header value cut at its bound inside a long password.
    let long = "q".repeat(MAX_FIELD + 100);
    let m = parse(
        format!("INVITE sip:b SIP/2.0\r\nFrom: <sip:alice:{long}@example.com>;tag=1\r\nTo: sip:carol:{long}@example.com\r\n\r\n")
            .as_bytes(),
    )
    .unwrap();
    for uri in [m.from.uri.as_deref(), m.to.uri.as_deref()] {
        let uri = uri.unwrap();
        assert!(!uri.contains("qqq"), "{uri}");
    }
    assert!(!m.raw.contains("qqq"), "{}", m.raw);
    // A start line URI longer than a field.
    let m =
        parse(format!("INVITE sip:alice:{long}@example.com SIP/2.0\r\n\r\n").as_bytes()).unwrap();
    assert!(
        matches!(&m.start, StartLine::Request { uri, .. } if uri == "sip:alice:<masked>@example.com")
    );
    // Without a cut, a port at the end of a complete head stays.
    let m = parse(b"OPTIONS sip:10.0.0.1:5060 SIP/2.0\r\nTo: sip:10.0.0.1:5060\r\n\r\n").unwrap();
    assert_eq!(m.to.uri.as_deref(), Some("sip:10.0.0.1:5060"));
    assert!(m.raw.contains("To: sip:10.0.0.1:5060\n"));
    assert_eq!(mask_cut_uri_passwords("sip:u:p"), "sip:u:<masked>");
    assert_eq!(mask_cut_uri_passwords("sip:u@h:5060 x"), "sip:u@h:5060 x");
}

#[test]
fn hostile_heads_never_panic_and_never_leak() {
    // Every prefix of a message with secrets in its authentication and URIs.
    let text = "REGISTER sip:alice:pw1secret@r SIP/2.0\r\nFrom: <sip:alice:pw2secret@r>\r\n\
Authorization: Digest username=\"alice\", response=\"pw3secret\", uri=\"sip:alice:pw4secret@r\"\r\n\r\n";
    for end in 1..=text.len() {
        let Some(m) = parse(text.as_bytes().get(..end).unwrap()) else {
            continue;
        };
        for secret in ["pw1secret", "pw2secret", "pw3secret", "pw4secret"] {
            // A cut may leave a prefix of the secret: three characters or more never show.
            assert!(!m.raw.contains(&secret[..3]), "{end}: {}", m.raw);
        }
    }
}

#[test]
fn uri_passwords_holding_separators_are_masked_whole() {
    assert_eq!(
        mask_uri_passwords("<sip:alice:se,cret@pbx>"),
        "<sip:alice:<masked>@pbx>"
    );
    assert_eq!(
        mask_uri_passwords("sip:alice:se;cr?et@pbx;transport=udp"),
        "sip:alice:<masked>@pbx;transport=udp"
    );
    // Two URIs on one line: a blank or a bracket ends the first.
    assert_eq!(
        mask_uri_passwords("<sip:a@h>,<sip:b:p,w@h2> sip:c:x@h3"),
        "<sip:a@h>,<sip:b:<masked>@h2> sip:c:<masked>@h3"
    );
    // Without `@` before the end, `,` and `;` still end a user part that is not one.
    assert_eq!(
        mask_uri_passwords("<sip:pbx:5060;lr>, <sip:x:1>"),
        "<sip:pbx:5060;lr>, <sip:x:1>"
    );
    // Cut after a separator of the password.
    assert_eq!(
        mask_cut_uri_passwords("sip:alice:se,cr"),
        "sip:alice:<masked>"
    );
    assert_eq!(
        mask_cut_uri_passwords("<sip:alice:se;c"),
        "<sip:alice:<masked>"
    );

    let text = "REGISTER sip:pbx.test SIP/2.0\r\n\
        From: <sip:alice:se,cret@pbx.test>;tag=1\r\n\
        To: sip:alice:se;cret@pbx.test;tag=2\r\n\
        Contact: <sip:alice:co,nt;act@10.0.0.5>, <sip:other@h>\r\n\
        Call-ID: c1\r\nCSeq: 1 REGISTER\r\n\r\n";
    let m = parse(text.as_bytes()).unwrap();
    for leak in ["se,", "cret", "co,nt", "act@"] {
        assert!(!m.raw.contains(leak), "{leak} in {}", m.raw);
    }
    assert_eq!(m.from.uri.as_deref(), Some("sip:alice:<masked>@pbx.test"));
    assert_eq!(m.from.tag.as_deref(), Some("1"));
    assert_eq!(m.to.uri.as_deref(), Some("sip:alice:<masked>@pbx.test"));
    assert_eq!(m.to.tag.as_deref(), Some("2"));
    assert_eq!(m.contact.as_deref(), Some("sip:alice:<masked>@10.0.0.5"));
}

const JWT: &str =
    "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2tjLmV4YW1wbGUifQ.c2lnbmF0dXJl";

#[test]
fn bearer_challenge_and_token_are_read_and_masked() {
    let challenge = "SIP/2.0 401 Unauthorized\r\n\
Via: SIP/2.0/WSS df7jal23ls0d.invalid;branch=z9hG4bK56sdasks\r\n\
Call-ID: reg-oauth\r\n\
CSeq: 1 REGISTER\r\n\
WWW-Authenticate: Digest realm=\"pbx\", nonce=\"n0nce-value\"\r\n\
WWW-Authenticate: Bearer realm=\"pbx.example\", scope=\"sip openid\",\r\n \
authz_server=\"https://kc.example/realms/voip\", error=\"invalid_token\", private=\"x-secret\"\r\n\
Content-Length: 0\r\n\r\n";
    let m = parse(challenge.as_bytes()).unwrap();
    assert_eq!(m.challenge_schemes, ["bearer", "digest"]);
    let b = m.bearer_challenge.as_ref().unwrap();
    assert_eq!(b.realm.as_deref(), Some("pbx.example"));
    assert_eq!(b.scope.as_deref(), Some("sip openid"));
    assert_eq!(
        b.authz_server.as_deref(),
        Some("https://kc.example/realms/voip")
    );
    assert_eq!(b.error.as_deref(), Some("invalid_token"));
    assert_eq!(m.challenge_realm.as_deref(), Some("pbx"));
    assert!(
        m.raw.contains(
            "WWW-Authenticate: Bearer realm=\"pbx.example\", scope=\"sip openid\", \
             authz_server=\"https://kc.example/realms/voip\", error=\"invalid_token\", \
             private=<masked>\n"
        ),
        "{}",
        m.raw
    );
    assert!(!m.raw.contains("x-secret") && !m.raw.contains("n0nce-value"));

    let register = format!(
        "REGISTER sip:pbx.example SIP/2.0\r\n\
Via: SIP/2.0/WSS df7jal23ls0d.invalid;branch=z9hG4bK56sdasks\r\n\
Call-ID: reg-oauth\r\n\
CSeq: 2 REGISTER\r\n\
Authorization: Bearer {JWT}\r\n\
Content-Length: 0\r\n\r\n"
    );
    let m = parse(register.as_bytes()).unwrap();
    assert_eq!(m.auth_scheme.as_deref(), Some("bearer"));
    assert!(m.auth.is_none(), "not Digest");
    let bearer = m.bearer.as_ref().unwrap();
    assert_eq!(bearer.token, JWT);
    assert_eq!(bearer.header, AuthHeader::Authorization);
    assert!(!bearer.cut);
    assert!(!m.raw.contains(JWT), "{}", m.raw);
    assert!(m.raw.contains("Authorization: Bearer <masked>\n"));
    let debug = format!("{m:?}");
    assert!(
        !debug.contains("eyJ"),
        "Debug never prints the token: {debug}"
    );
    assert!(debug.contains(&format!("<{} bytes>", JWT.len())));
}

#[test]
fn long_bearer_tokens_are_kept_whole_or_flagged() {
    // A token beyond the 516 bytes of an ordinary header value is read whole.
    let long = "a".repeat(3000);
    let msg = format!(
        "REGISTER sip:pbx SIP/2.0\r\nProxy-Authorization: bearer {long}\r\nContent-Length: 0\r\n\r\n"
    );
    let m = parse(msg.as_bytes()).unwrap();
    let b = m.bearer.as_ref().unwrap();
    assert_eq!(b.token.len(), 3000);
    assert_eq!(b.header, AuthHeader::ProxyAuthorization);
    assert!(!b.cut);
    assert!(!m.raw.contains(&long[..64]));
    // Beyond MAX_BEARER: cut and flagged.
    let huge = "b".repeat(MAX_BEARER + 100);
    let msg = format!("REGISTER sip:pbx SIP/2.0\r\nAuthorization: Bearer {huge}\r\n\r\n");
    let m = parse(msg.as_bytes()).unwrap();
    let b = m.bearer.as_ref().unwrap();
    assert!(b.cut);
    assert!(b.token.len() <= MAX_BEARER);
    // A datagram cut inside the token: flagged too.
    let msg = format!(
        "REGISTER sip:pbx SIP/2.0\r\nAuthorization: Bearer {}",
        &JWT[..40]
    );
    let m = parse(msg.as_bytes()).unwrap();
    assert!(m.bearer.as_ref().unwrap().cut);
    assert!(!m.raw.contains(&JWT[..40]));
}

#[test]
fn hostile_bearer_headers_never_panic_nor_leak() {
    for value in [
        "Bearer",
        "Bearer ",
        "Bearer ,",
        "BEARER \u{e9}\u{e9}\u{e9}secret\u{200b}",
        "Bearer tok\"en",
        "Bearer realm=\"unclosed, authz_server=https://x",
        "Bearer a b c",
        "Bearer\ttab-token",
        "Bear",
    ] {
        let msg = format!(
            "REGISTER sip:p SIP/2.0\r\nAuthorization: {value}\r\nWWW-Authenticate: {value}\r\n\r\n"
        );
        let m = parse(msg.as_bytes()).unwrap();
        for secret in ["secret", "tok\"en", "tab-token"] {
            assert!(!m.raw.contains(secret), "{value}: {}", m.raw);
        }
        if let Some(b) = &m.bearer {
            assert!(!b.token.is_empty() && b.token.len() <= MAX_BEARER);
            assert!(!b.token.contains(char::is_whitespace));
        }
    }
    // An unclosed quote never keeps the parameter.
    let m = parse(
        b"SIP/2.0 401 x\r\nWWW-Authenticate: Bearer authz_server=\"https://kc, realm=r\r\n\r\n",
    )
    .unwrap();
    let b = m.bearer_challenge.unwrap();
    assert_eq!(b.authz_server, None);
    // A refused token: its error and the text for a person.
    let m = parse(
        b"SIP/2.0 401 x\r\nWWW-Authenticate: Bearer error=\"invalid_token\", \
          error_description=\"Token is not active\"\r\n\r\n",
    )
    .unwrap();
    let b = m.bearer_challenge.unwrap();
    assert_eq!(b.error.as_deref(), Some("invalid_token"));
    assert_eq!(b.error_description.as_deref(), Some("Token is not active"));
    // Bounded scheme list.
    let mut msg = String::from("SIP/2.0 401 x\r\n");
    for i in 0..10 {
        let _ = write!(msg, "WWW-Authenticate: S{i} a=b\r\n");
    }
    msg.push_str("\r\n");
    let m = parse(msg.as_bytes()).unwrap();
    assert_eq!(m.challenge_schemes.len(), MAX_CHALLENGE_SCHEMES);
}
