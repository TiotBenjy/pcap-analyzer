//! Tests of the `telnet` analyzer over synthetic captures (real flow layer).

use std::fmt::Write as _;

use netsift_fixtures::Scenario;
use netsift_fixtures::scenario::TcpOptions;
use netsift_fixtures::telnet::{self as fx, SHOWCASE, telnet_hosts};

use super::{LoginResult, MAX_BYTES, MAX_LINES, Speaker, TelnetAnalyzer, TelnetSession};
use crate::MessagingConfig;
use crate::record::{Credential, MessagingRecord};
use crate::testutil::run;

fn records(sc: &Scenario) -> (Vec<TelnetSession>, Vec<Credential>) {
    let mut analyzer = TelnetAnalyzer::new(&MessagingConfig::default());
    let mut sessions = Vec::new();
    let mut creds = Vec::new();
    for r in run(&mut analyzer, sc.packets()) {
        match r {
            MessagingRecord::Telnet(s) => sessions.push(*s),
            MessagingRecord::Credential(c) => creds.push(c),
            other => panic!("unexpected record {other:?}"),
        }
    }
    sessions.sort_by_key(|s| s.flow_id);
    (sessions, creds)
}

/// Transcript with speaker tags (`{c:...}` client, `{p:...}` secret), secrets included.
fn transcript(s: &TelnetSession) -> String {
    s.transcript
        .iter()
        .map(|r| match r.speaker {
            Speaker::Server => r.text.clone(),
            Speaker::Client => format!("{{c:{}}}", r.text),
            Speaker::Secret => format!("{{p:{}}}", r.text),
        })
        .collect()
}

fn render(sessions: &[TelnetSession], creds: &[Credential]) -> String {
    let opt = |o: &Option<String>| o.clone().unwrap_or_else(|| "-".to_owned());
    let mut out = String::new();
    for s in sessions {
        let _ = writeln!(
            out,
            "== {}:{} -> {}:{} user={} env_user={} login={} attempts={} terminal={} window={} \
             options=[{}] bytes={} lines={} truncated={}",
            s.client.ip,
            s.client.port,
            s.server.ip,
            s.server.port,
            opt(&s.username),
            opt(&s.env_user),
            s.login.map_or("-", LoginResult::as_str),
            s.login_attempts,
            opt(&s.terminal),
            s.window
                .map_or_else(|| "-".to_owned(), |(c, r)| format!("{c}x{r}")),
            s.options.join(","),
            s.transcript_bytes,
            s.transcript_lines,
            s.truncated,
        );
        if s.truncated {
            let text = transcript(s);
            let head: String = text.lines().take(14).collect::<Vec<_>>().join("\n");
            let _ = writeln!(out, "{head}\n[... {} lines]", text.lines().count());
        } else {
            out.push_str(&transcript(s));
            out.push('\n');
        }
    }
    out.push_str("== credentials\n");
    for c in creds {
        let details: Vec<String> = c.details.iter().map(|(k, v)| format!("{k}={v}")).collect();
        let _ = writeln!(
            out,
            "{}/{} {} -> {} user={} secret={} [{}]",
            c.source_protocol,
            c.kind,
            c.client.map_or_else(String::new, |e| e.ip.to_string()),
            c.server
                .map_or_else(String::new, |e| format!("{}:{}", e.ip, e.port)),
            opt(&c.username),
            opt(&c.secret),
            details.join(" "),
        );
    }
    out
}

#[test]
fn showcase_sessions_and_credentials() {
    let mut sc = Scenario::new();
    fx::telnet_showcase(&mut sc);
    let (sessions, creds) = records(&sc);
    assert_eq!(sessions.len() as u64, SHOWCASE.sessions);
    assert_eq!(creds.len() as u64, SHOWCASE.credentials);
    let count =
        |f: &dyn Fn(&TelnetSession) -> bool| sessions.iter().filter(|s| f(s)).count() as u64;
    assert_eq!(count(&|s| s.login_attempts > 0), SHOWCASE.logins);
    assert_eq!(
        count(&|s| s.login == Some(LoginResult::Accepted)),
        SHOWCASE.accepted
    );
    assert_eq!(
        count(&|s| s.login == Some(LoginResult::Rejected)),
        SHOWCASE.rejected
    );
    assert_eq!(count(&|s| s.truncated), SHOWCASE.truncated);
    insta::assert_snapshot!(render(&sessions, &creds));
}

#[test]
fn truncated_session_respects_the_bounds() {
    let mut sc = Scenario::new();
    fx::long_session(
        &mut sc,
        telnet_hosts::laptop(),
        telnet_hosts::camera(),
        "root",
        "cam-fixture",
    );
    let (sessions, creds) = records(&sc);
    let s = &sessions[0];
    assert!(s.truncated);
    assert!(s.transcript_lines <= MAX_LINES);
    assert!(usize::try_from(s.transcript_bytes).unwrap() <= MAX_BYTES);
    let text: usize = s.transcript.iter().map(|r| r.text.len()).sum();
    assert_eq!(text as u64, s.transcript_bytes);
    // The login happened before the bound: still detected.
    assert_eq!(creds.len(), 1);
    assert_eq!(s.login, Some(LoginResult::Accepted));
    assert_eq!(s.server.port, fx::ALT_PORT);
}

#[test]
fn split_iac_sequences_give_the_same_session_as_whole_segments() {
    let mut sc = Scenario::new();
    fx::split_iac(
        &mut sc,
        telnet_hosts::workstation(),
        telnet_hosts::unix_server(),
        "ops",
        "split-fixture",
    );
    let (sessions, creds) = records(&sc);
    let s = &sessions[0];
    assert_eq!(s.terminal.as_deref(), Some("ANSI"));
    assert_eq!(s.username.as_deref(), Some("ops"));
    assert_eq!(creds[0].secret.as_deref(), Some("split-fixture"));
    let text = transcript(s);
    // `IAC EC` erased the mistyped letter; `IAC IAC` gave a data byte (invalid UTF-8 here).
    assert!(text.contains("login: {c:ops\n}"), "{text}");
    assert!(text.contains("banner \u{fffd}\u{fffd}\n$ "), "{text}");
    assert!(!text.contains('\u{1b}'));
}

#[test]
fn connection_picked_up_in_the_middle_is_oriented_by_port() {
    // The capture starts after the handshake: the first packet seen is the server's.
    let mut sc = Scenario::new();
    let mut s = sc.tcp_open(
        telnet_hosts::workstation(),
        telnet_hosts::unix_server(),
        &TcpOptions::new(fx::PORT),
    );
    s.server_send(b"login: ");
    s.client_send(b"bob\r\n");
    s.server_send(b"Password:");
    s.client_send(b"mid-fixture\r\n");
    s.server_send(b"\r\nLogin incorrect\r\n");
    s.close();
    let packets: Vec<_> = sc.packets()[3..].to_vec();
    let mut analyzer = TelnetAnalyzer::new(&MessagingConfig::default());
    let out = run(&mut analyzer, &packets);
    let session = out
        .iter()
        .find_map(|r| match r {
            MessagingRecord::Telnet(s) => Some(s),
            _ => None,
        })
        .unwrap();
    assert_eq!(session.server.port, fx::PORT);
    assert_eq!(session.login, Some(LoginResult::Rejected));
    assert_eq!(session.username.as_deref(), Some("bob"));
}

#[test]
fn other_ports_and_empty_connections_are_ignored() {
    let mut sc = Scenario::new();
    let mut s = sc.tcp_open(
        telnet_hosts::workstation(),
        telnet_hosts::unix_server(),
        &TcpOptions::new(8023),
    );
    s.server_send(b"login: ");
    s.close();
    let s = sc.tcp_open(
        telnet_hosts::workstation(),
        telnet_hosts::unix_server(),
        &TcpOptions::new(fx::PORT),
    );
    s.close();
    let (sessions, creds) = records(&sc);
    assert_eq!((sessions.len(), creds.len()), (0, 0));
}

#[test]
fn debug_output_never_shows_secrets() {
    let mut sc = Scenario::new();
    fx::telnet_showcase(&mut sc);
    let (sessions, creds) = records(&sc);
    let debug = format!("{sessions:?} {creds:?}");
    for secret in [
        "user-fixture",
        "switch-fixture",
        "cam-fixture",
        "split-fixture",
    ] {
        assert!(!debug.contains(secret), "{secret} leaked");
    }
    let runs: Vec<_> = sessions.iter().flat_map(|s| s.transcript.clone()).collect();
    assert!(!format!("{runs:?}").contains("user-fixture"));
}

#[test]
fn shard_budget_truncates_new_transcripts() {
    let mut sc = Scenario::new();
    fx::unix_login(
        &mut sc,
        telnet_hosts::workstation(),
        telnet_hosts::unix_server(),
        "fake",
        "user-fixture",
    );
    let mut config = MessagingConfig::default();
    config.telnet.max_transcript_bytes = 40;
    config.telnet.for_import(1);
    let mut analyzer = TelnetAnalyzer::new(&config);
    let out = run(&mut analyzer, sc.packets());
    let session = out
        .iter()
        .find_map(|r| match r {
            MessagingRecord::Telnet(s) => Some(s),
            _ => None,
        })
        .unwrap();
    assert!(session.truncated);
    assert_eq!(session.transcript_bytes, 40);
    // The budget is given back at the end of the flow.
    assert_eq!(config.telnet.budget.remaining(), 40);
    assert_eq!(analyzer.pool.held(), 0);
}

#[test]
fn the_transcript_budget_is_shared_by_every_shard() {
    let mut sc = Scenario::new();
    fx::unix_login(
        &mut sc,
        telnet_hosts::workstation(),
        telnet_hosts::unix_server(),
        "fake",
        "user-fixture",
    );
    let single = records(&sc).0.remove(0).transcript_bytes;
    // Room for two transcripts and a half: with four shards each holding one session open at
    // once, the sessions in progress never hold more, whatever the number of shards.
    let total = usize::try_from(single).unwrap() * 5 / 2;
    let mut config = MessagingConfig::default();
    config.telnet.max_transcript_bytes = total;
    config.for_import(4);
    let budget = std::sync::Arc::clone(&config.telnet.budget);
    let mut analyzers: Vec<TelnetAnalyzer> = (0..4).map(|_| TelnetAnalyzer::new(&config)).collect();
    let mut shards: Vec<&mut dyn crate::analyzer::Analyzer<MessagingRecord>> = analyzers
        .iter_mut()
        .map(|a| a as &mut dyn crate::analyzer::Analyzer<MessagingRecord>)
        .collect();
    let mut lowest = total;
    let outs = crate::testutil::run_shards(&mut shards, sc.packets(), |_| {
        lowest = lowest.min(budget.remaining());
    });
    assert_eq!(lowest, 0, "the shared budget was used up");
    let sessions: Vec<&TelnetSession> = outs
        .iter()
        .flatten()
        .filter_map(|r| match r {
            MessagingRecord::Telnet(s) => Some(&**s),
            _ => None,
        })
        .collect();
    assert_eq!(sessions.len(), 4);
    let kept: u64 = sessions.iter().map(|s| s.transcript_bytes).sum();
    assert!(kept <= total as u64, "never more than the bound: {kept}");
    assert!(sessions.iter().any(|s| s.truncated));
    // Everything is given back at the end of the flows.
    assert_eq!(budget.remaining(), total);
}

#[test]
fn one_shard_may_use_the_whole_transcript_budget() {
    // A shard is not limited to a share of the bound: alone, it keeps every transcript that fits.
    let mut sc = Scenario::new();
    fx::unix_login(
        &mut sc,
        telnet_hosts::workstation(),
        telnet_hosts::unix_server(),
        "fake",
        "user-fixture",
    );
    let single = records(&sc).0.remove(0).transcript_bytes;
    let mut config = MessagingConfig::default();
    config.telnet.max_transcript_bytes = usize::try_from(single).unwrap();
    config.for_import(16);
    let mut analyzer = TelnetAnalyzer::new(&config);
    let out = run(&mut analyzer, sc.packets());
    let session = out
        .iter()
        .find_map(|r| match r {
            MessagingRecord::Telnet(s) => Some(s),
            _ => None,
        })
        .unwrap();
    assert!(!session.truncated);
    assert_eq!(session.transcript_bytes, single);
}

/// Runs `packets` and returns the session and its credentials.
fn session_of(packets: &[netsift_fixtures::Packet]) -> (TelnetSession, Vec<Credential>) {
    let mut analyzer = TelnetAnalyzer::new(&MessagingConfig::default());
    let mut session = None;
    let mut creds = Vec::new();
    for r in run(&mut analyzer, packets) {
        match r {
            MessagingRecord::Telnet(s) => session = Some(*s),
            MessagingRecord::Credential(c) => creds.push(c),
            other => panic!("unexpected record {other:?}"),
        }
    }
    (session.unwrap(), creds)
}

/// Text of the runs that are not secret.
fn visible(s: &TelnetSession) -> String {
    s.transcript
        .iter()
        .filter(|r| r.speaker != Speaker::Secret)
        .map(|r| r.text.as_str())
        .collect()
}

const IAC_WILL_ECHO: [u8; 3] = [255, 251, 1];

#[test]
fn a_gap_inside_a_password_keeps_the_rest_secret() {
    let mut sc = Scenario::new();
    let mut s = sc.tcp_open(
        telnet_hosts::workstation(),
        telnet_hosts::unix_server(),
        &TcpOptions::new(fx::PORT),
    );
    s.server_send(&IAC_WILL_ECHO);
    s.server_send(b"Password:");
    let mut lost = None;
    for (i, b) in b"hunter2".iter().enumerate() {
        let range = s.client_send(&[*b]);
        if i == 1 {
            lost = Some(range.start);
        }
    }
    s.client_send(b"\r\0");
    s.server_send(b"\r\nLast login: never\r\n$ ");
    s.client_send(b"id\r\0");
    s.server_send(b"id\r\nuid=0(root)\r\n$ ");
    s.close();
    let lost = lost.unwrap();
    let packets: Vec<_> = sc
        .packets()
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != lost)
        .map(|(_, p)| p.clone())
        .collect();
    let (session, creds) = session_of(&packets);
    let text = visible(&session);
    assert!(!text.contains("nter2"), "{text}");
    assert!(!text.contains("hunter"), "{text}");
    let secret: String = session
        .transcript
        .iter()
        .filter(|r| r.speaker == Speaker::Secret)
        .map(|r| r.text.as_str())
        .collect();
    assert_eq!(secret, "hnter2");
    // The value is incomplete: no credential for it.
    assert_eq!(creds.len(), 0);
}

#[test]
fn keys_typed_without_echo_to_an_echoing_server_are_a_password() {
    let mut sc = Scenario::new();
    let mut s = sc.tcp_open(
        telnet_hosts::workstation(),
        telnet_hosts::switch(),
        &TcpOptions::new(fx::PORT),
    );
    s.server_send(&IAC_WILL_ECHO);
    s.server_send(b"Username: ");
    for b in b"ops" {
        s.client_send(&[*b]);
        s.server_send(&[*b]);
    }
    s.client_send(b"\r\0");
    s.server_send(b"\r\n");
    // A prompt no rule knows: the missing echo tells.
    s.server_send(b"Code PIN ");
    for b in b"4321" {
        s.client_send(&[*b]);
    }
    s.client_send(b"\r\0");
    s.server_send(b"\r\nsw>");
    s.client_send(b"exit\r\0");
    s.close();
    let (session, creds) = session_of(sc.packets());
    let text = visible(&session);
    assert!(!text.contains("4321"), "{text}");
    assert!(text.contains("Username: ops\n"), "{text}");
    assert_eq!(creds.len(), 1);
    assert_eq!(creds[0].username.as_deref(), Some("ops"));
    assert_eq!(creds[0].secret.as_deref(), Some("4321"));
    assert!(
        creds[0]
            .details
            .contains(&("detected".to_owned(), "no-echo".to_owned()))
    );
    assert!(
        creds[0]
            .details
            .contains(&("result".to_owned(), "accepted".to_owned()))
    );
}

#[test]
fn piped_input_typed_ahead_is_not_detected() {
    // `(echo user; echo pass) | telnet host`: both lines in one segment before any prompt. The
    // password stays visible in the transcript (documented limit).
    let mut sc = Scenario::new();
    let mut s = sc.tcp_open(
        telnet_hosts::workstation(),
        telnet_hosts::unix_server(),
        &TcpOptions::new(fx::PORT),
    );
    s.client_send(b"user\r\npiped-fixture\r\n");
    s.server_send(b"login: ");
    s.server_send(b"Password:");
    s.server_send(b"\r\n$ ");
    s.close();
    let (session, creds) = session_of(sc.packets());
    assert!(visible(&session).contains("piped-fixture"));
    assert_eq!(creds.len(), 0);
}

#[test]
fn a_gap_taking_the_first_key_of_a_password_keeps_it_secret() {
    // The segment of `h` is lost: the rest waits in the reassembly buffer while the server goes
    // on, then arrives with a gap after the prompt line ended.
    let mut sc = Scenario::new();
    let mut s = sc.tcp_open(
        telnet_hosts::workstation(),
        telnet_hosts::unix_server(),
        &TcpOptions::new(fx::PORT),
    );
    s.server_send(&IAC_WILL_ECHO);
    s.server_send(b"login: ");
    for b in b"ops" {
        s.client_send(&[*b]);
        s.server_send(&[*b]);
    }
    s.client_send(b"\r\0");
    s.server_send(b"\r\nPassword:");
    let mut lost = None;
    for (i, b) in b"hunter2".iter().enumerate() {
        let range = s.client_send(&[*b]);
        if i == 0 {
            lost = Some(range.start);
        }
    }
    s.client_send(b"\r\0");
    s.server_send(b"\r\nLast login: never\r\n$ ");
    s.close();
    let lost = lost.unwrap();
    let packets: Vec<_> = sc
        .packets()
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != lost)
        .map(|(_, p)| p.clone())
        .collect();
    let (session, creds) = session_of(&packets);
    let text = visible(&session);
    assert!(!text.contains("unter2"), "{text}");
    assert!(text.contains("login: ops"), "{text}");
    assert_eq!(creds.len(), 0);
}

#[test]
fn a_command_typed_during_output_is_not_a_password() {
    // (a) Type-ahead: the server prints while `ls` is typed, then echoes it late.
    let mut sc = Scenario::new();
    let mut s = sc.tcp_open(
        telnet_hosts::workstation(),
        telnet_hosts::unix_server(),
        &TcpOptions::new(fx::PORT),
    );
    s.server_send(&IAC_WILL_ECHO);
    s.server_send(b"$ ");
    s.client_send(b"l");
    s.server_send(b"\r\nYou have new mail.\r\n");
    s.client_send(b"s");
    s.client_send(b"\r\0");
    s.server_send(b"ls\r\nnotes.txt\r\n$ ");
    s.close();
    let (session, creds) = session_of(sc.packets());
    assert_eq!(creds.len(), 0);
    assert!(
        session
            .transcript
            .iter()
            .all(|r| r.speaker != Speaker::Secret)
    );
}

#[test]
fn a_command_echoed_after_its_line_end_is_not_a_password() {
    // (b) Slow link: `l`, `s` and Enter leave before the first echo.
    let mut sc = Scenario::new();
    let mut s = sc.tcp_open(
        telnet_hosts::workstation(),
        telnet_hosts::unix_server(),
        &TcpOptions::new(fx::PORT),
    );
    s.server_send(&IAC_WILL_ECHO);
    s.server_send(b"$ ");
    s.client_send(b"l");
    s.client_send(b"s");
    s.client_send(b"\r\0");
    s.server_send(b"ls\r\nnotes.txt\r\n$ ");
    s.close();
    let (session, creds) = session_of(sc.packets());
    assert_eq!(creds.len(), 0);
    assert!(
        session
            .transcript
            .iter()
            .all(|r| r.speaker != Speaker::Secret)
    );
    assert!(
        visible(&session).contains("$ ls\nnotes.txt"),
        "{}",
        visible(&session)
    );
}

/// Feeds stream data straight to the analyzer: `(to_server, gap_before, bytes)` per segment.
fn drive(segments: &[(bool, u64, &[u8])]) -> (TelnetSession, Vec<Credential>) {
    use crate::analyzer::Analyzer as _;
    use netsift_flow::{Direction, Endpoint, FlowId, FlowKey, StreamCtx};
    let key = FlowKey {
        proto: 6,
        client: Endpoint {
            ip: "192.168.1.10".parse().unwrap(),
            port: 49_152,
        },
        server: Endpoint {
            ip: "192.168.1.2".parse().unwrap(),
            port: fx::PORT,
        },
    };
    let mut analyzer = TelnetAnalyzer::new(&MessagingConfig::default());
    let mut out: Vec<MessagingRecord> = Vec::new();
    for (frame, (to_server, gap, data)) in (0u64..).zip(segments) {
        let ctx = StreamCtx {
            ts_ns: 1_000 + i64::try_from(frame).unwrap(),
            chunk_id: 0,
            frame,
            id: FlowId(0),
            key,
            gap_before: *gap,
        };
        let dir = if *to_server {
            Direction::ToServer
        } else {
            Direction::ToClient
        };
        analyzer.on_stream(&ctx, dir, data, &mut out);
    }
    analyzer.finish(&mut out);
    let mut session = None;
    let mut creds = Vec::new();
    for r in out {
        match r {
            MessagingRecord::Telnet(s) => session = Some(*s),
            MessagingRecord::Credential(c) => creds.push(c),
            other => panic!("unexpected record {other:?}"),
        }
    }
    (session.unwrap(), creds)
}

/// A client control character is written on two bytes (`^C`): a segment of one key reserves
/// enough of the budget for it, whatever is left in the budget shared by the shards.
#[test]
fn a_control_key_alone_in_its_segment_is_written_whole() {
    let (alone, _) = drive(&[(false, 0, b"$ "), (true, 0, b"\x03"), (true, 0, b"\r\n")]);
    assert!(!alone.truncated);
    assert_eq!(visible(&alone), "$ ^C\n");
    let (typed, _) = drive(&[
        (false, 0, b"$ "),
        (true, 0, b"l"),
        (true, 0, b"s"),
        (true, 0, b"\x03"),
        (true, 0, b"ls\x03"),
        (true, 0, b"\x03\x03"),
    ]);
    assert!(!typed.truncated);
    assert_eq!(visible(&typed), "$ ls^Cls^C^C^C");
}

#[test]
fn a_server_gap_keeps_the_password_being_typed() {
    let (session, creds) = drive(&[
        (false, 0, b"Password: "),
        (true, 0, b"ab"),
        // Server bytes lost while the password is typed.
        (false, 5, b"\x07"),
        (true, 0, b"cd\r\n"),
        (false, 0, b"\r\nsw>"),
        (true, 0, b"exit\r\n"),
    ]);
    assert!(!visible(&session).contains("abcd"));
    assert_eq!(creds.len(), 1);
    assert_eq!(creds[0].secret.as_deref(), Some("abcd"));
}

#[test]
fn a_client_gap_after_an_unanswered_password_prompt_is_secret() {
    // The first keys are lost and the rest arrives after the server went on.
    let (session, creds) = drive(&[
        (false, 0, b"login: "),
        (true, 0, b"ops\r\n"),
        (false, 0, b"Password:"),
        (false, 0, b"\r\nLast login: never\r\n$ "),
        (true, 1, b"unter2\r\n"),
        (true, 0, b"id\r\n"),
    ]);
    let text = visible(&session);
    assert!(!text.contains("unter2"), "{text}");
    assert!(text.contains("id\n"), "{text}");
    assert_eq!(creds.len(), 0);
}

#[test]
fn two_lines_before_any_echo_judge_the_first_one_only() {
    // Slow link: `ls` then `pwd` typed before the first echo; the late echo dismisses `ls`, and
    // `pwd` is read as typed.
    let (session, creds) = drive(&[
        (false, 0, &[255, 251, 1]),
        (false, 0, b"$ "),
        (true, 0, b"l"),
        (true, 0, b"s"),
        (true, 0, b"\r\0"),
        (true, 0, b"p"),
        (true, 0, b"w"),
        (true, 0, b"d"),
        (true, 0, b"\r\0"),
        (false, 0, b"ls\r\nnotes.txt\r\n$ pwd\r\n/home/ops\r\n$ "),
    ]);
    assert_eq!(creds.len(), 0);
    assert!(
        session
            .transcript
            .iter()
            .all(|r| r.speaker != Speaker::Secret)
    );
}

#[test]
fn a_password_then_a_command_before_the_answer_masks_the_password() {
    // Unknown prompt, then the password and a command typed ahead, before any answer.
    let (session, creds) = drive(&[
        (false, 0, &[255, 251, 1]),
        (false, 0, b"Code PIN "),
        (true, 0, b"4"),
        (true, 0, b"3"),
        (true, 0, b"2"),
        (true, 0, b"1"),
        (true, 0, b"\r\0"),
        (true, 0, b"i"),
        (true, 0, b"d"),
        (true, 0, b"\r\0"),
        (false, 0, b"\r\nsw>id\r\nuid=0\r\nsw>"),
    ]);
    let text = visible(&session);
    assert!(!text.contains("4321"), "{text}");
    assert_eq!(creds.len(), 1);
    assert_eq!(creds[0].secret.as_deref(), Some("4321"));
}

#[test]
fn code_and_foreign_password_prompts_are_secret() {
    // Line mode, no echo negotiated: only the prompt tells that the line is secret (P7.1).
    for (prompt, secret) in [
        ("Verification code: ", "code-fixture-4821"),
        ("Has\u{142}o: ", "haslo-fixture"),
        ("PIN: ", "pin-fixture-0000"),
    ] {
        let mut sc = Scenario::new();
        let mut s = sc.tcp_open(
            telnet_hosts::workstation(),
            telnet_hosts::unix_server(),
            &TcpOptions::new(fx::PORT),
        );
        s.server_send(b"login: ");
        s.client_send(b"ops\r\n");
        s.server_send(prompt.as_bytes());
        s.client_send(format!("{secret}\r\n").as_bytes());
        s.server_send(b"\r\nLast login: never\r\n$ ");
        s.client_send(b"id\r\n");
        s.close();
        let (session, creds) = session_of(sc.packets());
        let text = visible(&session);
        assert!(!text.contains(secret), "{prompt}: {text}");
        assert!(text.contains("id"), "{text}");
        assert_eq!(creds.len(), 1, "{prompt}");
        assert_eq!(creds[0].secret.as_deref(), Some(secret));
        assert_eq!(creds[0].username.as_deref(), Some("ops"));
    }
}
