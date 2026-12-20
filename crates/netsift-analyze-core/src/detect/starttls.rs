//! Upgrade of a text protocol to TLS on the same connection: SMTP `STARTTLS` (RFC 3207), IMAP
//! `STARTTLS` (RFC 9051 6.2.1), POP3 `STLS` (RFC 2595 4) and FTP `AUTH TLS` / `AUTH SSL`
//! (RFC 4217 4). After the server's positive reply to that command, both directions carry TLS:
//! [`Starttls::feed`] then hands back the bytes that follow the reply, and everything after.
//!
//! The tracker reads lines only until the upgrade (at most [`MAX_CLEAR`] client bytes, the
//! command comes right after the greeting in practice); a gap, or that many bytes without the
//! command, ends it for good. The client side of the flow key must be the client of the
//! protocol (the caller orients the flow, see [`super::Verdict`]).

use std::collections::VecDeque;
use std::fmt;

use crate::classify::AppProto;

use super::text::{MAX_LINE, reply_code};

/// Client bytes read in clear before giving up on an upgrade.
pub const MAX_CLEAR: usize = 64 * 1024;

/// POP3 commands awaiting their reply at most (pipelining, RFC 2449 6.8); more ends tracking.
const MAX_QUEUED: usize = 16;

/// What the bytes of one call are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step<'a> {
    /// Still the text protocol.
    Clear,
    /// TLS: the bytes of this call that follow the positive reply (possibly empty), then whole
    /// calls.
    Tls(&'a [u8]),
    /// No upgrade will be seen on this connection.
    Off,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Clear,
    Tls,
    Off,
}

/// The upgrade command was sent; waiting for its reply.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Waiting {
    /// IMAP tag of the command.
    tag: Option<Vec<u8>>,
}

/// Partial line of one direction. `Debug` shows its length only.
#[derive(Default)]
struct Line {
    buf: Vec<u8>,
    /// The line is longer than [`MAX_LINE`]: dropped up to its end.
    skipping: bool,
}

impl fmt::Debug for Line {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Line")
            .field("buffered", &self.buf.len())
            .field("skipping", &self.skipping)
            .finish()
    }
}

impl Line {
    /// Calls `f(line, end)` on every line completed by `data`, `end` being the offset in `data`
    /// just past its `\n`; stops when `f` returns false.
    fn push(&mut self, data: &[u8], mut f: impl FnMut(&[u8], usize) -> bool) {
        let mut start = 0;
        while let Some(i) = data
            .get(start..)
            .and_then(|rest| rest.iter().position(|&b| b == b'\n'))
        {
            let end = start + i;
            let piece = data.get(start..end).unwrap_or_default();
            start = end + 1;
            if !self.skipping && self.buf.len() + piece.len() <= MAX_LINE {
                self.buf.extend_from_slice(piece);
                let whole = std::mem::take(&mut self.buf);
                let line = whole.strip_suffix(b"\r").unwrap_or(&whole);
                if !f(line, start) {
                    return;
                }
            }
            self.buf.clear();
            self.skipping = false;
        }
        let rest = data.get(start..).unwrap_or_default();
        if !self.skipping {
            if self.buf.len() + rest.len() > MAX_LINE {
                self.buf.clear();
                self.skipping = true;
            } else {
                self.buf.extend_from_slice(rest);
            }
        }
    }
}

/// A POP3 command awaiting its reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pop3Command {
    /// One-line reply.
    Plain,
    /// A positive reply is followed by lines up to a lone `.` (`CAPA`, `LIST`, `RETR`...).
    Multi,
    /// `STLS`.
    Upgrade,
}

/// POP3 replies are matched to commands by order (no tags): the reply to `STLS` is the one
/// after the replies to the commands sent before it, and a multi-line reply ends at a lone `.`.
#[derive(Debug, Default)]
struct Pop3 {
    queue: VecDeque<Pop3Command>,
    in_body: bool,
    /// The server sent a SASL challenge (`+ ...`): the next client line is data.
    challenge: bool,
}

/// Follows one connection of FTP, SMTP, POP3 or IMAP until it switches to TLS.
#[derive(Debug)]
pub struct Starttls {
    proto: AppProto,
    client: Line,
    server: Line,
    waiting: Option<Waiting>,
    pop3: Pop3,
    client_bytes: usize,
    state: State,
}

/// Reply of the server to the upgrade command.
enum Reply {
    Accept,
    Refuse,
    /// A reply to an earlier command, or a continuation line.
    Other,
}

impl Starttls {
    /// A tracker for `proto` (`None` for a protocol without such an upgrade).
    pub fn new(proto: AppProto) -> Option<Self> {
        matches!(
            proto,
            AppProto::Ftp | AppProto::Smtp | AppProto::Pop3 | AppProto::Imap
        )
        .then(|| Self {
            proto,
            client: Line::default(),
            server: Line::default(),
            waiting: None,
            pop3: Pop3::default(),
            client_bytes: 0,
            state: State::Clear,
        })
    }

    pub fn proto(&self) -> AppProto {
        self.proto
    }

    /// True once the connection switched to TLS.
    pub fn upgraded(&self) -> bool {
        self.state == State::Tls
    }

    /// Feeds the in-order data of one direction (`gap`: bytes are missing before it).
    pub fn feed<'a>(&mut self, from_server: bool, data: &'a [u8], gap: bool) -> Step<'a> {
        match self.state {
            State::Tls => return Step::Tls(data),
            State::Off => return Step::Off,
            State::Clear => {}
        }
        if gap {
            return self.off();
        }
        if from_server {
            return self.server_data(data);
        }
        self.client_bytes = self.client_bytes.saturating_add(data.len());
        let proto = self.proto;
        let mut command = None;
        let pop3 = &mut self.pop3;
        let mut overflow = false;
        self.client.push(data, |line, _| {
            let upgrade = upgrade_command(proto, line);
            if proto == AppProto::Pop3 {
                if std::mem::take(&mut pop3.challenge) || line.is_empty() {
                    return true;
                }
                pop3.queue.push_back(if upgrade.is_some() {
                    Pop3Command::Upgrade
                } else if pop3_multi_line(line) {
                    Pop3Command::Multi
                } else {
                    Pop3Command::Plain
                });
                overflow |= pop3.queue.len() > MAX_QUEUED;
            }
            if let Some(tag) = upgrade {
                command = Some(Waiting { tag });
            }
            !overflow
        });
        if overflow {
            return self.off();
        }
        if command.is_some() {
            self.waiting = command;
        }
        if self.waiting.is_none() && self.client_bytes > MAX_CLEAR {
            return self.off();
        }
        Step::Clear
    }

    fn server_data<'a>(&mut self, data: &'a [u8]) -> Step<'a> {
        let (proto, waiting) = (self.proto, self.waiting.clone());
        let mut outcome = None;
        let mut refused = false;
        if proto == AppProto::Pop3 {
            let pop3 = &mut self.pop3;
            self.server
                .push(data, |line, end| match pop3_reply(pop3, line) {
                    Reply::Accept => {
                        outcome = Some(end);
                        false
                    }
                    Reply::Refuse => {
                        refused = true;
                        true
                    }
                    Reply::Other => true,
                });
        } else if let Some(waiting) = waiting {
            self.server
                .push(data, |line, end| match reply(proto, &waiting, line) {
                    Reply::Accept => {
                        outcome = Some(end);
                        false
                    }
                    Reply::Refuse => {
                        refused = true;
                        false
                    }
                    Reply::Other => true,
                });
        } else {
            self.server.push(data, |_, _| true);
        }
        if refused {
            // Clear text goes on; another attempt may follow. The rest of the data is replies.
            self.waiting = None;
        }
        match outcome {
            Some(end) => {
                self.state = State::Tls;
                self.client = Line::default();
                self.server = Line::default();
                self.pop3 = Pop3::default();
                Step::Tls(data.get(end..).unwrap_or_default())
            }
            None => Step::Clear,
        }
    }

    fn off<'a>(&mut self) -> Step<'a> {
        self.state = State::Off;
        self.client = Line::default();
        self.server = Line::default();
        self.waiting = None;
        self.pop3 = Pop3::default();
        Step::Off
    }
}

/// The IMAP tag (or `None`) when `line` is the upgrade command of `proto`.
#[allow(clippy::option_option)] // Not a command / command without tag / command with tag.
fn upgrade_command(proto: AppProto, line: &[u8]) -> Option<Option<Vec<u8>>> {
    let text = std::str::from_utf8(line).ok()?.trim_end();
    let words: Vec<&str> = text.split(' ').take(3).collect();
    let upper: Vec<String> = words.iter().map(|w| w.to_ascii_uppercase()).collect();
    let upper: Vec<&str> = upper.iter().map(String::as_str).collect();
    match (proto, upper.as_slice()) {
        (AppProto::Smtp, ["STARTTLS"])
        | (AppProto::Pop3, ["STLS"])
        | (AppProto::Ftp, ["AUTH", "TLS" | "SSL" | "TLS-C" | "TLS-P"]) => Some(None),
        (AppProto::Imap, [tag, "STARTTLS"]) if !tag.is_empty() => {
            Some(words.first().map(|t| t.as_bytes().to_vec()))
        }
        _ => None,
    }
}

/// True when an `+OK` reply to the POP3 command `line` has a multi-line body (RFC 1939, RFC 2449:
/// `CAPA`, `LIST` and `UIDL` without argument, `RETR`, `TOP`). `AUTH` without argument is left
/// out: servers answer it with a list or a single line, and the lines of a list (mechanism
/// names) are never taken for a reply.
fn pop3_multi_line(line: &[u8]) -> bool {
    let mut words = line.split(|&b| b == b' ').filter(|w| !w.is_empty());
    let verb = words.next().unwrap_or_default();
    let has_arg = words.next().is_some();
    let is = |v: &[u8]| verb.eq_ignore_ascii_case(v);
    is(b"CAPA") || is(b"RETR") || is(b"TOP") || ((is(b"LIST") || is(b"UIDL")) && !has_arg)
}

/// Matches a POP3 server line to the oldest command awaiting its reply.
fn pop3_reply(pop3: &mut Pop3, line: &[u8]) -> Reply {
    if pop3.in_body {
        pop3.in_body = line != b".";
        return Reply::Other;
    }
    if line == b"+" || line.starts_with(b"+ ") {
        pop3.challenge = true;
        return Reply::Other;
    }
    let ok = line.starts_with(b"+OK");
    if !ok && !line.starts_with(b"-ERR") {
        return Reply::Other;
    }
    // A reply with no command waiting is the greeting (or unsolicited).
    match pop3.queue.pop_front() {
        Some(Pop3Command::Upgrade) if ok => Reply::Accept,
        Some(Pop3Command::Upgrade) => Reply::Refuse,
        Some(Pop3Command::Multi) => {
            pop3.in_body = ok;
            Reply::Other
        }
        Some(Pop3Command::Plain) | None => Reply::Other,
    }
}

/// Classifies a server line while the upgrade command waits for its reply.
fn reply(proto: AppProto, waiting: &Waiting, line: &[u8]) -> Reply {
    let final_code =
        |code: &[u8]| line.starts_with(code) && matches!(line.get(3), None | Some(b' '));
    match proto {
        AppProto::Smtp | AppProto::Ftp => {
            let accept: &[u8] = if proto == AppProto::Smtp {
                b"220"
            } else {
                b"234"
            };
            if final_code(accept) {
                Reply::Accept
            } else if reply_code(line, b'3'..=b'5') && matches!(line.get(3), None | Some(b' ')) {
                Reply::Refuse
            } else {
                Reply::Other
            }
        }
        AppProto::Imap => {
            let Some(rest) = waiting
                .tag
                .as_deref()
                .and_then(|t| line.strip_prefix(t))
                .and_then(|r| r.strip_prefix(b" "))
            else {
                return Reply::Other;
            };
            let upper = rest.to_ascii_uppercase();
            if upper.starts_with(b"OK") {
                Reply::Accept
            } else if upper.starts_with(b"NO") || upper.starts_with(b"BAD") {
                Reply::Refuse
            } else {
                Reply::Other
            }
        }
        _ => Reply::Other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HELLO: &[u8] = b"\x16\x03\x01\x00\x05hello";

    /// Lines of an exchange: `(from_server, bytes)`.
    type Exchange<'a> = [(bool, &'a [u8])];

    fn run(proto: AppProto, exchange: &Exchange<'_>) -> (Vec<u8>, Vec<u8>) {
        let mut t = Starttls::new(proto).unwrap();
        let (mut client_tls, mut server_tls) = (Vec::new(), Vec::new());
        for (from_server, data) in exchange {
            if let Step::Tls(rest) = t.feed(*from_server, data, false) {
                if *from_server {
                    server_tls.extend_from_slice(rest);
                } else {
                    client_tls.extend_from_slice(rest);
                }
            }
        }
        (client_tls, server_tls)
    }

    #[test]
    fn each_protocol_switches_after_the_positive_reply() {
        let cases: [(AppProto, &Exchange<'_>); 4] = [
            (
                AppProto::Smtp,
                &[
                    (true, b"220 mx ESMTP\r\n"),
                    (false, b"EHLO c\r\n"),
                    (true, b"250-mx\r\n250 STARTTLS\r\n"),
                    (false, b"STARTTLS\r\n"),
                    (true, b"220 2.0.0 Ready\r\n"),
                ],
            ),
            (
                AppProto::Imap,
                &[
                    (true, b"* OK ready\r\n"),
                    (false, b"a1 STARTTLS\r\n"),
                    (true, b"a1 OK Begin TLS\r\n"),
                ],
            ),
            (
                AppProto::Pop3,
                &[
                    (true, b"+OK ready\r\n"),
                    (false, b"STLS\r\n"),
                    (true, b"+OK Begin TLS\r\n"),
                ],
            ),
            (
                AppProto::Ftp,
                &[
                    (true, b"220 ftp\r\n"),
                    (false, b"AUTH TLS\r\n"),
                    (true, b"234 Proceed\r\n"),
                ],
            ),
        ];
        for (proto, exchange) in cases {
            let mut all: Vec<(bool, &[u8])> = exchange.to_vec();
            all.push((false, HELLO));
            all.push((true, HELLO));
            let (c, s) = run(proto, &all);
            assert_eq!((c.as_slice(), s.as_slice()), (HELLO, HELLO), "{proto}");
        }
    }

    /// POP3 has no tags: the `+OK` of a `CAPA` sent with `STLS` (and its list) is not the
    /// answer to `STLS`; neither is the reply to a SASL exchange.
    #[test]
    fn pop3_replies_are_matched_by_order() {
        let (c, s) = run(
            AppProto::Pop3,
            &[
                (true, b"+OK ready\r\n"),
                (false, b"CAPA\r\nSTLS\r\n"),
                (true, b"+OK Capability list follows\r\nSTLS\r\n.\r\n"),
                (false, HELLO),
                (true, b"+OK Begin TLS\r\n"),
                (false, HELLO),
                (true, HELLO),
            ],
        );
        assert_eq!((c.as_slice(), s.as_slice()), (HELLO, HELLO));
        // Everything in one segment: the list, then the accepted upgrade.
        let mut t = Starttls::new(AppProto::Pop3).unwrap();
        t.feed(true, b"+OK ready\r\n", false);
        t.feed(false, b"CAPA\r\nSTLS\r\n", false);
        let reply = b"+OK Capability list follows\r\nSTLS\r\n.\r\n+OK Begin TLS\r\nHELLO";
        assert_eq!(t.feed(true, reply, false), Step::Tls(b"HELLO"));
        // A SASL exchange before: its continuation and data lines are not commands.
        let (c, _) = run(
            AppProto::Pop3,
            &[
                (true, b"+OK ready\r\n"),
                (false, b"AUTH PLAIN\r\n"),
                (true, b"+ \r\n"),
                (false, b"AGFsaWNlAHB3\r\n"),
                (true, b"-ERR no\r\n"),
                (false, b"STLS\r\n"),
                (true, b"+OK go\r\n"),
                (false, HELLO),
            ],
        );
        assert_eq!(c, HELLO);
        // `AUTH` without argument, answered by one line or by a list.
        for reply in [&b"+OK\r\n"[..], b"+OK\r\nPLAIN\r\nLOGIN\r\n.\r\n"] {
            let (c, _) = run(
                AppProto::Pop3,
                &[
                    (true, b"+OK ready\r\n"),
                    (false, b"AUTH\r\n"),
                    (true, reply),
                    (false, b"STLS\r\n"),
                    (true, b"+OK go\r\n"),
                    (false, HELLO),
                ],
            );
            assert_eq!(c, HELLO);
        }
        // Refused, then retried.
        let (c, _) = run(
            AppProto::Pop3,
            &[
                (false, b"STLS\r\n"),
                (true, b"-ERR not now\r\n"),
                (false, b"STLS\r\n"),
                (true, b"+OK go\r\n"),
                (false, HELLO),
            ],
        );
        assert_eq!(c, HELLO);
    }

    #[test]
    fn tls_bytes_in_the_same_segment_as_the_reply() {
        let mut reply = b"220 go ahead\r\n".to_vec();
        reply.extend_from_slice(HELLO);
        let (_, s) = run(AppProto::Smtp, &[(false, b"STARTTLS\r\n"), (true, &reply)]);
        assert_eq!(s, HELLO);
    }

    #[test]
    fn refusals_and_unrelated_replies_keep_clear_text() {
        let (c, s) = run(
            AppProto::Smtp,
            &[
                (false, b"STARTTLS\r\n"),
                (true, b"454 TLS not available\r\n"),
                (false, HELLO),
                (true, b"220 x\r\n"),
            ],
        );
        assert_eq!((c, s), (Vec::new(), Vec::new()));
        // IMAP: another tag's OK is not the answer.
        let (c, _) = run(
            AppProto::Imap,
            &[
                (false, b"a2 STARTTLS\r\n"),
                (true, b"a1 OK done\r\n* OK still\r\n"),
                (false, HELLO),
            ],
        );
        assert_eq!(c, Vec::<u8>::new());
        // FTP: AUTH of another mechanism, and 234 without any request.
        let (c, _) = run(
            AppProto::Ftp,
            &[
                (true, b"234 unsolicited\r\n"),
                (false, b"AUTH GSSAPI\r\n"),
                (true, b"234 x\r\n"),
                (false, HELLO),
            ],
        );
        assert_eq!(c, Vec::<u8>::new());
    }

    #[test]
    fn gap_or_long_clear_text_ends_tracking() {
        let mut t = Starttls::new(AppProto::Pop3).unwrap();
        assert_eq!(t.feed(false, b"STLS\r\n", true), Step::Off);
        assert_eq!(t.feed(true, b"+OK\r\n", false), Step::Off);
        let mut t = Starttls::new(AppProto::Smtp).unwrap();
        let line = vec![b'a'; MAX_CLEAR + 1];
        assert_eq!(t.feed(false, &line, false), Step::Off);
        assert!(Starttls::new(AppProto::Http).is_none());
    }

    #[test]
    fn hostile_bytes_never_panic() {
        for proto in [
            AppProto::Ftp,
            AppProto::Smtp,
            AppProto::Pop3,
            AppProto::Imap,
        ] {
            let mut t = Starttls::new(proto).unwrap();
            for i in 0..200u16 {
                let data: Vec<u8> = (0..(i % 37))
                    .map(|b| u8::try_from((b * 7 + i) % 256).unwrap())
                    .collect();
                let _ = t.feed(i % 3 == 0, &data, false);
            }
            let _ = t.feed(false, &vec![b'x'; 5000], false);
        }
    }
}
