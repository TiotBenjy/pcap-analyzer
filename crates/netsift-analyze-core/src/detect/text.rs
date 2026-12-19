//! Greeting protocols recognized by content: FTP (RFC 959), SMTP (RFC 5321), POP3 (RFC 1939) and
//! IMAP (RFC 9051). The server speaks first; its greeting, the first client command and the
//! server's reply to that command must all fit the same protocol.

use super::Decision;
use crate::classify::AppProto;

/// Longest line accepted while recognizing (greeting, command, reply).
pub(super) const MAX_LINE: usize = 512;
/// Most lines of a multi-line `220-` greeting.
const MAX_GREETING_LINES: usize = 16;

/// Commands that can open an FTP session (before any login), `AUTH` apart.
const FTP_OPENING: &[&str] = &["USER", "FEAT", "SYST", "OPTS", "HOST", "CLNT"];
/// `AUTH` mechanisms of FTP security (RFC 2228, RFC 4217).
const FTP_AUTH: &[&str] = &["TLS", "SSL", "TLS-C", "TLS-P"];
/// Commands that can open a POP3 session (RFC 1939, RFC 2449, RFC 2595, RFC 5034).
const POP3_OPENING: &[&str] = &["USER", "APOP", "CAPA", "STLS", "AUTH"];
/// Commands that can open an IMAP session (RFC 9051, RFC 2971, RFC 5161, RFC 4978).
const IMAP_OPENING: &[&str] = &[
    "CAPABILITY",
    "LOGIN",
    "STARTTLS",
    "AUTHENTICATE",
    "ID",
    "NOOP",
    "ENABLE",
    "COMPRESS",
];

/// Family announced by a greeting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    /// `220`: FTP or SMTP, told apart by the client command.
    Code220,
    Pop3,
    Imap,
}

/// Hint given by the words of a `220` greeting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hint {
    None,
    Ftp,
    Smtp,
}

/// Greeting protocols, when `speaker` (the side that spoke first) starts like a greeting:
/// `None` lets the client-first protocols be tried.
pub(super) fn server_first(speaker: &[u8], other: &[u8]) -> Option<Decision> {
    let Ok(family) = family(speaker)? else {
        return Some(Decision::Pending);
    };
    Some(decide(family, speaker, other))
}

/// `Some(Ok(_))`: a greeting of that family; `Some(Err(()))`: too short to tell, but a prefix of
/// one; `None`: not a greeting.
fn family(data: &[u8]) -> Option<Result<Family, ()>> {
    const PREFIXES: &[(&[u8], Family)] = &[
        (b"220 ", Family::Code220),
        (b"220-", Family::Code220),
        (b"220\r", Family::Code220),
        (b"220\n", Family::Code220),
        (b"+OK ", Family::Pop3),
        (b"+OK\r", Family::Pop3),
        (b"+OK\n", Family::Pop3),
        (b"* OK ", Family::Imap),
        (b"* OK\r", Family::Imap),
        (b"* OK\n", Family::Imap),
        (b"* PREAUTH ", Family::Imap),
    ];
    for (prefix, family) in PREFIXES {
        if data.starts_with(prefix) {
            return Some(Ok(*family));
        }
        if prefix.starts_with(data) {
            return Some(Err(()));
        }
    }
    None
}

fn decide(family: Family, server: &[u8], client: &[u8]) -> Decision {
    let mut server_lines = Lines::new(server);
    let Some(greeting) = greeting(family, &mut server_lines) else {
        return server_lines.pending_or_no();
    };
    let Some(hint) = greeting else {
        return Decision::No;
    };
    let mut client_lines = Lines::new(client);
    let command = match client_lines.next() {
        Some(Some(line)) => line,
        Some(None) => return Decision::No,
        None => return client_lines.pending_or_no(),
    };
    let Some((proto, tag)) = command_of(family, hint, command) else {
        return Decision::No;
    };
    let reply = match server_lines.next() {
        Some(Some(line)) => line,
        Some(None) => return Decision::No,
        None => return server_lines.pending_or_no(),
    };
    if reply_fits(proto, tag, reply) {
        Decision::Yes(proto, true)
    } else {
        Decision::No
    }
}

/// Reads the greeting: `None` when it is not complete yet, `Some(None)` when it is malformed,
/// else the hint of its words.
#[allow(clippy::option_option)] // Three outcomes: more bytes, malformed, hint.
fn greeting(family: Family, lines: &mut Lines<'_>) -> Option<Option<Hint>> {
    let mut hint = Hint::None;
    let mut mixed = false;
    for _ in 0..MAX_GREETING_LINES {
        let Some(line) = lines.next()? else {
            return Some(None);
        };
        let has = |w: &[u8]| line.windows(w.len()).any(|x| x.eq_ignore_ascii_case(w));
        // "SMTP" does not contain "FTP": the two words never overlap.
        for (word, h) in [(&b"SMTP"[..], Hint::Smtp), (&b"FTP"[..], Hint::Ftp)] {
            if has(word) {
                mixed |= hint != Hint::None && hint != h;
                hint = h;
            }
        }
        // RFC 959 4.2 / RFC 5321 4.2.1: the last line of a reply starts with the code and a
        // space; POP3 and IMAP greetings are one line.
        let last = match family {
            Family::Pop3 | Family::Imap => true,
            Family::Code220 => line == b"220" || line.starts_with(b"220 "),
        };
        if last {
            return Some(Some(if mixed { Hint::None } else { hint }));
        }
    }
    Some(None)
}

/// The protocol a first client command opens, with the IMAP tag: `None` when the command does
/// not fit the greeting.
fn command_of(family: Family, hint: Hint, line: &[u8]) -> Option<(AppProto, Option<&[u8]>)> {
    let text = std::str::from_utf8(line).ok()?;
    let (word, arg) = match text.split_once(' ') {
        Some((w, a)) => (w, a.trim()),
        None => (text.trim_end(), ""),
    };
    let in_list = |list: &[&str], w: &str| list.iter().any(|c| c.eq_ignore_ascii_case(w));
    let is = |list: &[&str]| in_list(list, word);
    let verb_is = |v: &str| word.eq_ignore_ascii_case(v);
    match family {
        Family::Code220 => {
            let ftp = (is(FTP_OPENING) && ((verb_is("FEAT") || verb_is("SYST")) == arg.is_empty()))
                || (verb_is("AUTH") && in_list(FTP_AUTH, arg));
            let smtp = (verb_is("EHLO") || verb_is("HELO")) && !arg.is_empty();
            match (ftp, smtp, hint) {
                (true, _, Hint::None | Hint::Ftp) => Some((AppProto::Ftp, None)),
                (_, true, Hint::None | Hint::Smtp) => Some((AppProto::Smtp, None)),
                _ => None,
            }
        }
        Family::Pop3 => {
            let fits = if verb_is("USER") || verb_is("APOP") {
                !arg.is_empty()
            } else if verb_is("CAPA") || verb_is("STLS") {
                arg.is_empty()
            } else {
                verb_is("AUTH")
            };
            (is(POP3_OPENING) && fits).then_some((AppProto::Pop3, None))
        }
        Family::Imap => {
            let (command, _) = arg.split_once(' ').unwrap_or((arg, ""));
            (imap_tag(word.as_bytes()) && in_list(IMAP_OPENING, command))
                .then_some((AppProto::Imap, Some(word.as_bytes())))
        }
    }
}

/// An IMAP tag: 1 to 32 `ASTRING-CHAR`s other than `+` (RFC 9051 9).
fn imap_tag(tag: &[u8]) -> bool {
    (1..=32).contains(&tag.len())
        && tag
            .iter()
            .all(|&b| b.is_ascii_graphic() && !b"(){%*\"\\+".contains(&b))
}

/// True when `line` is a reply of `proto` (to the first command, of IMAP tag `tag`).
fn reply_fits(proto: AppProto, tag: Option<&[u8]>, line: &[u8]) -> bool {
    match proto {
        AppProto::Ftp => reply_code(line, b'1'..=b'5'),
        AppProto::Smtp => reply_code(line, b'2'..=b'5'),
        AppProto::Pop3 => {
            ["+OK", "-ERR"].iter().any(|s| word_is(line, s.as_bytes())) || word_is(line, b"+")
        }
        AppProto::Imap => {
            if line.starts_with(b"* ") || word_is(line, b"+") {
                return true;
            }
            let Some(rest) = tag.and_then(|t| line.strip_prefix(t)) else {
                return false;
            };
            let Some(rest) = rest.strip_prefix(b" ") else {
                return false;
            };
            ["OK", "NO", "BAD"].iter().any(|s| {
                rest.get(..s.len())
                    .is_some_and(|w| w.eq_ignore_ascii_case(s.as_bytes()))
                    && matches!(rest.get(s.len()), None | Some(b' '))
            })
        }
        _ => false,
    }
}

/// A reply code: three digits, the first in `first`, then a space, a hyphen or the end.
pub(super) fn reply_code(line: &[u8], first: std::ops::RangeInclusive<u8>) -> bool {
    match line {
        [a, b, c, rest @ ..] => {
            first.contains(a)
                && b.is_ascii_digit()
                && c.is_ascii_digit()
                && matches!(rest.first(), None | Some(b' ' | b'-'))
        }
        _ => false,
    }
}

/// `line` starts with the word `w`, followed by a space or the end.
fn word_is(line: &[u8], w: &[u8]) -> bool {
    line.strip_prefix(w)
        .is_some_and(|rest| matches!(rest.first(), None | Some(b' ')))
}

/// True for a line of text: no control character but tab (the line end is already removed).
pub(super) fn is_text(line: &[u8]) -> bool {
    line.iter().all(|&b| b == b'\t' || (b >= 0x20 && b != 0x7f))
}

/// Complete lines of a buffer, in order.
struct Lines<'a> {
    rest: &'a [u8],
}

impl<'a> Lines<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { rest: data }
    }

    /// The next complete line: `None` when it is not complete, `Some(None)` when it is too long
    /// or not text.
    #[allow(clippy::option_option)] // Three outcomes: more bytes, malformed, line.
    fn next(&mut self) -> Option<Option<&'a [u8]>> {
        let Some(end) = self.rest.iter().position(|&b| b == b'\n') else {
            return (self.rest.len() > MAX_LINE).then_some(None);
        };
        let line = self.rest.get(..end).unwrap_or_default();
        self.rest = self.rest.get(end + 1..).unwrap_or_default();
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        Some((line.len() <= MAX_LINE && is_text(line)).then_some(line))
    }

    /// After [`Self::next`] returned `None`: the line is still short enough to wait for its end.
    #[allow(clippy::unused_self)] // Reads as a step of the line reader.
    fn pending_or_no(&self) -> Decision {
        Decision::Pending
    }
}
