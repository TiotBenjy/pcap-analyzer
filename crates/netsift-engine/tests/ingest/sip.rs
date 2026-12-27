//! SIP: dialogs crossing flows and shards are the same on any shard count and chunking, over
//! UDP, TCP and WebSocket, with bearer tokens and RTP runs.

use std::fmt::Write as _;

use netsift_engine::IngestReport;
use netsift_fixtures::{
    Encoding, Naming, Scenario, SplitBy, SplitOptions, split_to_dir, write_file,
};
use netsift_store::{Catalog, OpenMode};
use tempfile::TempDir;

use crate::support::{options, rows, run, scalar, traffic};

/// SIP messages (without their row ids), dialogs and media with their joined flows.
fn sip_tables(catalog: &Catalog, report: &IngestReport) -> String {
    let session = catalog
        .open_session(&report.session, OpenMode::ReadOnly)
        .unwrap();
    let mut s = String::new();
    for r in rows(
        &session,
        "SELECT ts || ' ' || transport || ' ' || src_ip || ':' || src_port || ' -> ' || dst_ip || \
         ':' || dst_port || ' ' || kind || ' ' || coalesce(method, '-') || ' ' || \
         coalesce(status, '-') || ' ' || coalesce(call_id, '-') || ' ' || coalesce(flow_id, '-') \
         || ' ' || coalesce(scanner, '-') || ' ' || coalesce(media, '-') || ' ' || size || ' ' || \
         coalesce(auth_scheme, '-') || ' ' || coalesce(challenge_schemes, '-') || ' ' || \
         coalesce(bearer, '-') || ' ' || coalesce(bearer_challenge, '-') || ' ' || \
         coalesce(provider, '-') FROM sip_messages ORDER BY ts, src_ip, src_port, raw",
    ) {
        writeln!(s, "message {r}").unwrap();
    }
    for r in rows(
        &session,
        "SELECT id || ' ' || call_id || ' ' || method || ' ' || state || ' ' || \
         coalesce(final_status, '-') || ' ' || coalesce(duration_ns, '-') || ' ' || client_ip || \
         ':' || client_port || ' > ' || server_ip || ':' || server_port || ' ' || first_ts || \
         '..' || last_ts || ' r=' || requests || '/' || responses || ' ' || \
         coalesce(user_agent, '-') || ' ' || coalesce(auth_user, '-') || ' m=' || media_count \
         || ' ' || coalesce(auth_scheme, '-') || ' ' || coalesce(auth_provider, '-') || ' ' || \
         coalesce(auth_info, '-') FROM sip_dialogs ORDER BY id",
    ) {
        writeln!(s, "dialog {r}").unwrap();
    }
    for r in rows(
        &session,
        "SELECT dialog_id || ' ' || media || ' ' || ip || ':' || port || ' ' || codecs || ' ' || \
         offered_by || ' flows=' || flow_count || ' p=' || packets || ' b=' || bytes || ' ' || \
         coalesce(first_flow_id, '-') || ' rtp=' || coalesce(rtp_streams, '-') || '/' || \
         coalesce(rtp_packets, '-') || '/' || coalesce(rtp_bytes, '-') \
         FROM sip_media ORDER BY dialog_id, media, ip, port",
    ) {
        writeln!(s, "media {r}").unwrap();
    }
    for r in rows(
        &session,
        "SELECT flow_id || ' ' || ssrc || ' ' || payload_type || ' ' || first_ts || '..' || \
         last_ts || ' p=' || packets || ' b=' || bytes FROM sip_rtp_runs \
         ORDER BY flow_id, ssrc, first_ts",
    ) {
        writeln!(s, "rtp {r}").unwrap();
    }
    for r in rows(
        &session,
        "SELECT kind || ' ' || coalesce(username, '-') || ' ' || coalesce(domain, '-') || ' ' || \
         secret_state || ' ' || coalesce(details, '-') FROM credentials WHERE protocol = 'sip' \
         ORDER BY first_ts, username",
    ) {
        writeln!(s, "credential {r}").unwrap();
    }
    s
}

/// The messages of one Call-ID cross flows and shards (requests and answers on different flows,
/// a BYE from the other side, RTP on its own flows): dialogs, media and their flows are the same
/// with one file or chunks, and with 1, 4 or 7 shards.
#[test]
fn sip_dialogs_are_the_same_on_any_shard_count_and_chunking() {
    let tmp = TempDir::new().unwrap();
    let catalog = Catalog::open(tmp.path().join("data")).unwrap();
    let mut sc = Scenario::new();
    netsift_fixtures::sip::sip_showcase(&mut sc);
    for round in 0..3 {
        sc.advance(2 * netsift_fixtures::time::NS_PER_SEC);
        netsift_fixtures::sip::sip_round(&mut sc, round);
    }
    // A Basic authorization (never a credential, always masked in the stored raw text).
    let basic = b"OPTIONS sip:pbx SIP/2.0\r\nCall-ID: basic-1\r\nCSeq: 1 OPTIONS\r\n\
        Proxy-Authorization: Basic dXNlcjpzZWNyZXQ=\r\nContent-Length: 0\r\n\r\n";
    sc.udp(
        netsift_fixtures::sip::sip_hosts::bob(),
        netsift_fixtures::sip::sip_hosts::pbx(),
        5060,
        5060,
        basic,
    );
    let mut packets = traffic();
    packets.extend(sc.into_packets());
    packets.sort_by_key(|p| p.ts_ns);

    let single = tmp.path().join("sip.pcapng");
    write_file(&single, &packets, &Encoding::pcapng()).unwrap();
    let reference = run(&catalog, &single, &options(1));
    let want = sip_tables(&catalog, &reference);
    assert!(want.contains(" completed "), "{want}");
    assert!(want.contains(" cancelled "), "{want}");
    assert!(want.contains("flows=1"), "{want}");
    assert!(want.contains("credential sip-digest 201"), "{want}");
    let leaks = scalar(
        &catalog,
        &reference,
        "SELECT count(*) FROM sip_messages WHERE raw LIKE '%response=\"%' \
         OR raw LIKE '%nonce=\"%' OR raw LIKE '%dXNlcjpzZWNyZXQ%'",
    );
    assert_eq!(leaks, 0, "secrets in the stored raw text");
    let masked = scalar(
        &catalog,
        &reference,
        "SELECT count(*) FROM sip_messages WHERE raw LIKE '%Proxy-Authorization: <masked>%'",
    );
    assert_eq!(masked, 1);
    for shards in [1, 4, 7] {
        let again = run(&catalog, &single, &options(shards));
        assert_eq!(
            sip_tables(&catalog, &again),
            want,
            "single file, {shards} shards"
        );
        let dir = tmp.path().join(format!("sip-chunks-{shards}"));
        let opts = SplitOptions::new(SplitBy::Size(16 * 1024), Naming::Dumpcap)
            .with_encoding(Encoding::pcapng());
        let files = split_to_dir(&dir, &packets, &opts).unwrap().1;
        assert!(files.len() > 3, "{} chunks", files.len());
        let chunked = run(&catalog, &dir, &options(shards));
        assert_eq!(
            sip_tables(&catalog, &chunked),
            want,
            "chunks, {shards} shards"
        );
    }
}

/// SIP over WebSocket with bearer tokens, the provider's exchanges and two calls on one RTP flow:
/// the same tables with one file or chunks, and with 1, 4 or 7 shards; no token is stored
/// anywhere but in the secret of its credential.
#[test]
fn sip_websocket_bearer_and_rtp_runs_are_the_same_on_any_shard_count_and_chunking() {
    use netsift_fixtures::sip_oauth as ox;
    let tmp = TempDir::new().unwrap();
    let catalog = Catalog::open(tmp.path().join("data")).unwrap();
    let mut sc = Scenario::new();
    ox::sip_oauth_showcase(&mut sc);
    let mut packets = traffic();
    packets.extend(sc.into_packets());
    packets.sort_by_key(|p| p.ts_ns);

    let single = tmp.path().join("sip-oauth.pcapng");
    write_file(&single, &packets, &Encoding::pcapng()).unwrap();
    let reference = run(&catalog, &single, &options(1));
    let want = sip_tables(&catalog, &reference);
    assert!(want.contains(" ws "), "{want}");
    assert!(
        want.contains("credential sip-bearer dave kc.example.test plaintext"),
        "{want}"
    );
    assert!(
        want.contains(&format!("rtp=2/{}/", 2 * ox::SHARED_FIRST_PACKETS)),
        "{want}"
    );
    assert!(
        want.contains(&format!("rtp=2/{}/", 2 * ox::SHARED_SECOND_PACKETS)),
        "{want}"
    );
    let session = catalog
        .open_session(&reference.session, OpenMode::ReadOnly)
        .unwrap();
    for token in [
        ox::dave_token(),
        ox::erin_token(),
        ox::OPAQUE_TOKEN.to_owned(),
    ] {
        let signature = token.rsplit('.').next().unwrap().to_owned();
        for (table, column) in [
            ("sip_messages", "raw"),
            ("sip_messages", "bearer"),
            ("sip_dialogs", "auth_info"),
            ("credentials", "details"),
        ] {
            let n: i64 = session
                .conn()
                .query_row(
                    &format!("SELECT count(*) FROM {table} WHERE instr({column}, ?1) > 0"),
                    [&signature],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(n, 0, "token in {table}.{column}");
        }
        let secrets: i64 = session
            .conn()
            .query_row(
                "SELECT count(*) FROM credentials WHERE protocol = 'sip' AND secret = ?1",
                [&token],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(secrets, 1, "the token is the secret of one SIP credential");
    }
    drop(session);
    for shards in [1, 4, 7] {
        let again = run(&catalog, &single, &options(shards));
        assert_eq!(
            sip_tables(&catalog, &again),
            want,
            "single file, {shards} shards"
        );
        let dir = tmp.path().join(format!("sip-oauth-chunks-{shards}"));
        let opts = SplitOptions::new(SplitBy::Size(8 * 1024), Naming::Dumpcap)
            .with_encoding(Encoding::pcapng());
        let files = split_to_dir(&dir, &packets, &opts).unwrap().1;
        assert!(files.len() > 3, "{} chunks", files.len());
        let chunked = run(&catalog, &dir, &options(shards));
        assert_eq!(
            sip_tables(&catalog, &chunked),
            want,
            "chunks, {shards} shards"
        );
    }
}
