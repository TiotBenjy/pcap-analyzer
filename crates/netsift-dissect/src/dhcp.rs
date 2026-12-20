//! DHCP / BOOTP message parser (RFC 951, RFC 2131; options of RFC 2132).
//!
//! Only the fixed header and the options the Servers view uses are decoded: message type (53),
//! server identifier (54), requested address (50), subnet mask (1), routers (3), DNS servers (6),
//! lease time (51) and host name (12). Captures are hostile input, so the parser is bounded:
//! - the options are walked once, each one consuming at least one byte, and the walk stops at
//!   the end option, at the end of the buffer, or after [`MAX_OPTIONS`] options;
//! - at most [`MAX_ADDRESSES`] addresses are kept per list option;
//! - the host name is cut at [`MAX_HOSTNAME_LEN`] bytes and keeps printable ASCII only;
//! - the option overload (option 52, RFC 2131 4.1) is followed: options carried by the `file`
//!   field, then by the `sname` field, after those of the options field;
//! - an option split into several instances (RFC 3396) is decoded from their concatenation, at
//!   most [`MAX_OPTION_LEN`] bytes; a fixed-size option whose concatenation has the wrong size is
//!   decoded from its first instance (a client repeating it, not splitting it).
//!
//! A message whose fixed header is complete is always returned; [`Message::malformed`] tells
//! that the options were cut or missing their magic cookie.

use std::net::Ipv4Addr;

use crate::bytes::{array, be32, u8_at};

/// Fixed BOOTP header length (before the magic cookie).
pub const FIXED_LEN: usize = 236;
/// Magic cookie that starts the options (RFC 2131 3).
pub const MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];
/// Options walked per message.
pub const MAX_OPTIONS: usize = 255;
/// Addresses kept per list option (routers, DNS servers).
pub const MAX_ADDRESSES: usize = 8;
/// Longest host name kept, in bytes.
pub const MAX_HOSTNAME_LEN: usize = 64;
/// Longest concatenation of the instances of one option (RFC 3396), in bytes.
pub const MAX_OPTION_LEN: usize = 1024;
/// Offset and length of the `sname` and `file` fields (RFC 2131 2).
const SNAME: (usize, usize) = (44, 64);
const FILE: (usize, usize) = (108, 128);
/// Option overload (RFC 2131 4.1, RFC 2132 9.3).
const OVERLOAD: u8 = 52;
/// Options decoded, in the order of [`Collected`].
const DECODED: [u8; 8] = [53, 54, 50, 1, 3, 6, 51, 12];

/// BOOTP operation code.
pub const BOOTREQUEST: u8 = 1;
pub const BOOTREPLY: u8 = 2;

/// DHCP message type (option 53).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MessageType {
    Discover,
    Offer,
    Request,
    Decline,
    Ack,
    Nak,
    Release,
    Inform,
    /// Any other value (lease queries, RFC 3203 FORCERENEW...).
    Other(u8),
}

impl MessageType {
    pub fn from_code(code: u8) -> Self {
        match code {
            1 => Self::Discover,
            2 => Self::Offer,
            3 => Self::Request,
            4 => Self::Decline,
            5 => Self::Ack,
            6 => Self::Nak,
            7 => Self::Release,
            8 => Self::Inform,
            other => Self::Other(other),
        }
    }

    /// Stable lower-case label (`other` for unknown values).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Discover => "discover",
            Self::Offer => "offer",
            Self::Request => "request",
            Self::Decline => "decline",
            Self::Ack => "ack",
            Self::Nak => "nak",
            Self::Release => "release",
            Self::Inform => "inform",
            Self::Other(_) => "other",
        }
    }
}

/// A decoded DHCP or plain BOOTP message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// [`BOOTREQUEST`] or [`BOOTREPLY`].
    pub op: u8,
    pub htype: u8,
    pub hlen: u8,
    pub xid: u32,
    pub ciaddr: Ipv4Addr,
    pub yiaddr: Ipv4Addr,
    pub siaddr: Ipv4Addr,
    pub giaddr: Ipv4Addr,
    /// Raw client hardware address field.
    pub chaddr: [u8; 16],
    /// `None` for plain BOOTP (no option 53).
    pub message_type: Option<MessageType>,
    pub server_id: Option<Ipv4Addr>,
    pub requested_ip: Option<Ipv4Addr>,
    pub subnet_mask: Option<Ipv4Addr>,
    pub routers: Vec<Ipv4Addr>,
    pub dns_servers: Vec<Ipv4Addr>,
    /// Lease time in seconds (`0xffffffff`: infinite).
    pub lease_time: Option<u32>,
    pub hostname: Option<String>,
    /// Option overload (52): 1 the `file` field carries options, 2 `sname`, 3 both.
    pub overload: Option<u8>,
    /// The options are truncated, cut by the option limit, or lack the magic cookie.
    pub malformed: bool,
}

impl Message {
    /// Ethernet client address, when the hardware type is Ethernet (1) with a 6-byte address.
    pub fn client_mac(&self) -> Option<[u8; 6]> {
        if self.htype == 1 && self.hlen == 6 {
            array(&self.chaddr, 0)
        } else {
            None
        }
    }
}

fn ipv4(data: &[u8], off: usize) -> Option<Ipv4Addr> {
    array::<4>(data, off).map(Ipv4Addr::from)
}

/// Parses one UDP payload. `None` when it is shorter than the fixed header or its operation
/// code is neither request nor reply.
pub fn parse(data: &[u8]) -> Option<Message> {
    let op = u8_at(data, 0)?;
    if (op != BOOTREQUEST && op != BOOTREPLY) || data.len() < FIXED_LEN {
        return None;
    }
    let mut msg = Message {
        op,
        htype: u8_at(data, 1)?,
        hlen: u8_at(data, 2)?,
        xid: be32(data, 4)?,
        ciaddr: ipv4(data, 12)?,
        yiaddr: ipv4(data, 16)?,
        siaddr: ipv4(data, 20)?,
        giaddr: ipv4(data, 24)?,
        chaddr: array(data, 28)?,
        message_type: None,
        server_id: None,
        requested_ip: None,
        subnet_mask: None,
        routers: Vec::new(),
        dns_servers: Vec::new(),
        lease_time: None,
        hostname: None,
        overload: None,
        malformed: false,
    };
    match array::<4>(data, FIXED_LEN) {
        Some(MAGIC_COOKIE) => {}
        // Plain BOOTP without vendor extensions.
        None if data.len() == FIXED_LEN => return Some(msg),
        _ => {
            msg.malformed = true;
            return Some(msg);
        }
    }
    let options = data.get(FIXED_LEN.saturating_add(4)..).unwrap_or_default();
    let mut collected = Collected::default();
    let mut budget = MAX_OPTIONS;
    walk(
        options,
        &mut collected,
        &mut budget,
        &mut msg.malformed,
        true,
    );
    if let Some(value) = collected.overload {
        msg.overload = Some(value);
        // RFC 2131 4.1: the options field, then `file`, then `sname`.
        for (flag, (at, len)) in [(1u8, FILE), (2u8, SNAME)] {
            if value & flag != 0
                && let Some(field) = data.get(at..at.saturating_add(len))
            {
                walk(
                    field,
                    &mut collected,
                    &mut budget,
                    &mut msg.malformed,
                    false,
                );
            }
        }
    }
    collected.apply(&mut msg);
    Some(msg)
}

/// Instances of the decoded options, in order of appearance.
#[derive(Debug, Default)]
struct Collected<'a> {
    /// First instance of each option of [`DECODED`].
    first: [Option<&'a [u8]>; DECODED.len()],
    /// Concatenation of the instances (RFC 3396), at most [`MAX_OPTION_LEN`] bytes each.
    all: [Vec<u8>; DECODED.len()],
    /// Option 52, from the options field only.
    overload: Option<u8>,
}

impl<'a> Collected<'a> {
    fn add(&mut self, code: u8, value: &'a [u8], main: bool) {
        if code == OVERLOAD {
            if main
                && self.overload.is_none()
                && let [v] = value
            {
                self.overload = Some(*v);
            }
            return;
        }
        let Some(i) = DECODED.iter().position(|c| *c == code) else {
            return;
        };
        if let Some(slot) = self.first.get_mut(i)
            && slot.is_none()
        {
            *slot = Some(value);
        }
        if let Some(all) = self.all.get_mut(i) {
            let room = MAX_OPTION_LEN.saturating_sub(all.len());
            all.extend_from_slice(value.get(..room.min(value.len())).unwrap_or_default());
        }
    }

    /// Value of `code`: the concatenation when `ok` accepts it, else the first instance.
    fn value(&self, code: u8, ok: impl Fn(&[u8]) -> bool) -> Option<&[u8]> {
        let i = DECODED.iter().position(|c| *c == code)?;
        let all = self.all.get(i)?;
        let first = (*self.first.get(i)?)?;
        Some(if ok(all) { all.as_slice() } else { first })
    }

    fn apply(&self, msg: &mut Message) {
        let four = |v: &[u8]| v.len() == 4;
        if let Some(v) = self.value(53, |v| v.len() == 1)
            && let [t] = v
        {
            msg.message_type = Some(MessageType::from_code(*t));
        }
        msg.server_id = self.value(54, four).and_then(single_ip);
        msg.requested_ip = self.value(50, four).and_then(single_ip);
        msg.subnet_mask = self.value(1, four).and_then(single_ip);
        let list = |v: &[u8]| !v.is_empty() && v.len().is_multiple_of(4);
        msg.routers = self.value(3, list).map(ip_list).unwrap_or_default();
        msg.dns_servers = self.value(6, list).map(ip_list).unwrap_or_default();
        msg.lease_time = self
            .value(51, four)
            .and_then(|v| (v.len() == 4).then(|| be32(v, 0)).flatten());
        msg.hostname = self.value(12, |_| true).and_then(hostname);
    }
}

/// Walks one options area (the options field, or an overloaded `sname` / `file` field), up to
/// its end option. `main`: the options field (where option 52 is read).
fn walk<'a>(
    mut rest: &'a [u8],
    collected: &mut Collected<'a>,
    budget: &mut usize,
    malformed: &mut bool,
    main: bool,
) {
    while *budget > 0 {
        let Some((&code, tail)) = rest.split_first() else {
            // Ran out of bytes without an end option: tolerated (padding may be stripped).
            return;
        };
        match code {
            0 => {
                rest = tail;
                continue;
            }
            255 => return,
            _ => {}
        }
        *budget = budget.saturating_sub(1);
        let Some((&len, tail)) = tail.split_first() else {
            *malformed = true;
            return;
        };
        let Some((value, tail)) = tail.split_at_checked(usize::from(len)) else {
            *malformed = true;
            return;
        };
        collected.add(code, value, main);
        rest = tail;
    }
    // Option limit reached before the end option.
    if !rest.is_empty() && rest.first() != Some(&255) {
        *malformed = true;
    }
}

fn single_ip(value: &[u8]) -> Option<Ipv4Addr> {
    (value.len() == 4).then(|| ipv4(value, 0)).flatten()
}

fn ip_list(value: &[u8]) -> Vec<Ipv4Addr> {
    value
        .as_chunks::<4>()
        .0
        .iter()
        .take(MAX_ADDRESSES)
        .map(|c| Ipv4Addr::from(*c))
        .collect()
}

/// Printable ASCII of a host name option, cut at [`MAX_HOSTNAME_LEN`]; trailing NULs (sent by
/// some clients) are dropped. `None` when nothing printable is left.
fn hostname(value: &[u8]) -> Option<String> {
    let name: String = value
        .iter()
        .take(MAX_HOSTNAME_LEN)
        .take_while(|b| **b != 0)
        .filter(|b| b.is_ascii_graphic())
        .map(|b| char::from(*b))
        .collect();
    (!name.is_empty()).then_some(name)
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    fn message(options: &[u8], sname: &[u8], file: &[u8]) -> Vec<u8> {
        let mut m = vec![0u8; FIXED_LEN];
        m[0] = BOOTREPLY;
        m[1] = 1;
        m[2] = 6;
        m[4..8].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        m[28..34].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
        m[SNAME.0..SNAME.0 + sname.len()].copy_from_slice(sname);
        m[FILE.0..FILE.0 + file.len()].copy_from_slice(file);
        m.extend_from_slice(&MAGIC_COOKIE);
        m.extend_from_slice(options);
        m
    }

    #[test]
    fn option_overload_reads_file_then_sname() {
        let options = [53, 1, 5, 52, 1, 3, 255];
        let file = [54, 4, 192, 168, 1, 1, 6, 4, 9, 9, 9, 9, 255];
        let sname = [12, 3, b'a', b'b', b'c', 6, 4, 8, 8, 8, 8, 255];
        let m = parse(&message(&options, &sname, &file)).unwrap();
        assert_eq!(m.overload, Some(3));
        assert_eq!(m.message_type, Some(MessageType::Ack));
        assert_eq!(m.server_id, Some(Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(m.hostname.as_deref(), Some("abc"));
        // Option 6 split between `file` and `sname`: concatenated in that order.
        assert_eq!(
            m.dns_servers,
            vec![Ipv4Addr::new(9, 9, 9, 9), Ipv4Addr::new(8, 8, 8, 8)]
        );
        assert!(!m.malformed);
        // Without option 52 the fields are names, not options.
        let m = parse(&message(&[53, 1, 5, 255], &sname, &file)).unwrap();
        assert_eq!((m.overload, m.server_id, m.hostname), (None, None, None));
        // Overload 1: `file` only.
        let m = parse(&message(&[52, 1, 1, 255], &sname, &file)).unwrap();
        assert!(m.server_id.is_some() && m.hostname.is_none());
        // Option 52 inside an overloaded field is ignored.
        let m = parse(&message(&[52, 1, 1, 255], &[], &[52, 1, 2, 255])).unwrap();
        assert_eq!(m.overload, Some(1));
    }

    #[test]
    fn long_options_are_concatenated() {
        let options = [
            12, 4, b'h', b'o', b's', b't', 3, 4, 10, 0, 0, 1, 53, 1, 3, 12, 4, b'-', b'p', b'c',
            b'1', 3, 4, 10, 0, 0, 2, 53, 1, 1, 51, 2, 0, 0, 51, 2, 14, 16, 255,
        ];
        let m = parse(&message(&options, &[], &[])).unwrap();
        assert_eq!(m.hostname.as_deref(), Some("host-pc1"));
        assert_eq!(
            m.routers,
            vec![Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2)]
        );
        // A repeated single-byte option: the first instance.
        assert_eq!(m.message_type, Some(MessageType::Request));
        // A four-byte value split in two halves.
        assert_eq!(m.lease_time, Some(3600));
    }

    #[test]
    fn hostile_options_stay_bounded() {
        // 600 instances of option 12: cut by the option count, concatenation bounded.
        let mut options = Vec::new();
        for _ in 0..600 {
            options.extend_from_slice(&[12, 4, b'a', b'b', b'c', b'd']);
        }
        let m = parse(&message(&options, &[], &[])).unwrap();
        assert!(m.malformed);
        assert_eq!(m.hostname.map(|h| h.len()), Some(MAX_HOSTNAME_LEN));
        // Overload with truncated fields and no end option.
        let m = parse(&message(&[52, 1, 3], &[6, 200], &[1, 200, 255, 255])).unwrap();
        assert!(m.malformed);
        assert_eq!(m.subnet_mask, None);
    }
}
