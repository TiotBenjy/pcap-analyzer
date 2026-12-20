//! DHCPv6 message parser (RFC 8415; DNS servers of RFC 3646, client FQDN of RFC 4704).
//!
//! Decoded: the message type and transaction id, the client and server DUIDs (option 1 and 2,
//! with the link-layer address of a DUID-LLT or DUID-LL), the addresses of the `IA_NA` options
//! (option 3 with its IA Address options 5) and their valid lifetime, the delegated prefixes of the
//! `IA_PD` options (25, with IA Prefix options 26), the DNS servers (23), the client FQDN (39), the
//! server preference (7), the rapid commit option (14) and the status code (13).
//!
//! A relay message (`RELAY-FORW`, `RELAY-REPL`) is unwrapped: its Relay Message option (9) holds
//! the message of the client or of the server, itself possibly relayed (at most
//! [`MAX_RELAY_DEPTH`] levels); the link address of the outermost relay is kept.
//!
//! Captures are hostile input: every list is bounded ([`MAX_ADDRESSES`], [`MAX_DUID_LEN`],
//! [`MAX_OPTIONS`] options walked per level), names are cut and sanitized, and nothing panics.

use std::net::Ipv6Addr;

use crate::bytes::{array, be16, be32, u8_at};

/// Client (546) and server / relay agent (547) ports (RFC 8415 7.2).
pub const CLIENT_PORT: u16 = 546;
pub const SERVER_PORT: u16 = 547;
/// Options walked per message level.
pub const MAX_OPTIONS: usize = 128;
/// Addresses, prefixes and DNS servers kept per message.
pub const MAX_ADDRESSES: usize = 8;
/// Longest DUID kept (RFC 8415 11.1: 128 bytes after the type).
pub const MAX_DUID_LEN: usize = 130;
/// Relay levels unwrapped.
pub const MAX_RELAY_DEPTH: usize = 8;
/// Longest FQDN kept, in bytes.
pub const MAX_FQDN_LEN: usize = 255;

/// Message type (RFC 8415 7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MessageType {
    Solicit,
    Advertise,
    Request,
    Confirm,
    Renew,
    Rebind,
    Reply,
    Release,
    Decline,
    Reconfigure,
    InformationRequest,
    RelayForw,
    RelayRepl,
    Other(u8),
}

impl MessageType {
    pub fn from_code(code: u8) -> Self {
        match code {
            1 => Self::Solicit,
            2 => Self::Advertise,
            3 => Self::Request,
            4 => Self::Confirm,
            5 => Self::Renew,
            6 => Self::Rebind,
            7 => Self::Reply,
            8 => Self::Release,
            9 => Self::Decline,
            10 => Self::Reconfigure,
            11 => Self::InformationRequest,
            12 => Self::RelayForw,
            13 => Self::RelayRepl,
            other => Self::Other(other),
        }
    }

    /// Stable lower-case label (`other` for unknown values).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Solicit => "solicit",
            Self::Advertise => "advertise",
            Self::Request => "request",
            Self::Confirm => "confirm",
            Self::Renew => "renew",
            Self::Rebind => "rebind",
            Self::Reply => "reply",
            Self::Release => "release",
            Self::Decline => "decline",
            Self::Reconfigure => "reconfigure",
            Self::InformationRequest => "information-request",
            Self::RelayForw => "relay-forw",
            Self::RelayRepl => "relay-repl",
            Self::Other(_) => "other",
        }
    }

    /// Sent by a server (or relayed towards the client).
    pub const fn from_server(self) -> bool {
        matches!(
            self,
            Self::Advertise | Self::Reply | Self::Reconfigure | Self::RelayRepl
        )
    }
}

/// A delegated prefix (`IA_PD`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Prefix {
    pub prefix: Ipv6Addr,
    pub len: u8,
    pub valid_s: u32,
}

/// A decoded DHCPv6 message (the innermost one of a relayed message).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub message_type: MessageType,
    /// 24-bit transaction id.
    pub transaction_id: u32,
    pub client_duid: Option<Vec<u8>>,
    pub server_duid: Option<Vec<u8>>,
    /// Addresses of the `IA_NA` options, in order.
    pub addresses: Vec<Ipv6Addr>,
    /// Valid lifetime of the first address, in seconds.
    pub valid_s: Option<u32>,
    pub prefixes: Vec<Prefix>,
    pub dns_servers: Vec<Ipv6Addr>,
    /// Client FQDN (option 39), dotted, printable ASCII.
    pub fqdn: Option<String>,
    pub preference: Option<u8>,
    pub rapid_commit: bool,
    /// Status code of the message (option 13 at the top level).
    pub status: Option<u16>,
    /// Link address of the outermost relay, when the message was relayed.
    pub relay_link: Option<Ipv6Addr>,
    /// Relay levels unwrapped.
    pub relay_depth: u8,
    /// An option was truncated, or the walk hit a bound.
    pub malformed: bool,
}

impl Message {
    fn new(message_type: MessageType, transaction_id: u32) -> Self {
        Self {
            message_type,
            transaction_id,
            client_duid: None,
            server_duid: None,
            addresses: Vec::new(),
            valid_s: None,
            prefixes: Vec::new(),
            dns_servers: Vec::new(),
            fqdn: None,
            preference: None,
            rapid_commit: false,
            status: None,
            relay_link: None,
            relay_depth: 0,
            malformed: false,
        }
    }

    /// Link-layer address of the client DUID, when it is a DUID-LLT or DUID-LL of an Ethernet
    /// interface (hardware type 1, 6 bytes).
    pub fn client_mac(&self) -> Option<[u8; 6]> {
        duid_mac(self.client_duid.as_deref()?)
    }
}

/// Ethernet address of a DUID-LLT (type 1) or DUID-LL (type 3).
pub fn duid_mac(duid: &[u8]) -> Option<[u8; 6]> {
    let kind = be16(duid, 0)?;
    let hw = be16(duid, 2)?;
    let at: usize = match kind {
        1 => 8,
        3 => 4,
        _ => return None,
    };
    if hw != 1 || duid.len() != at.checked_add(6)? {
        return None;
    }
    array(duid, at)
}

/// `(code, value)` of each option of `data`, at most [`MAX_OPTIONS`]; `false` when an option is
/// truncated or the bound is hit.
fn options(data: &[u8]) -> (Vec<(u16, &[u8])>, bool) {
    let mut out = Vec::new();
    let mut rest = data;
    while !rest.is_empty() {
        if out.len() >= MAX_OPTIONS {
            return (out, false);
        }
        let (Some(code), Some(len)) = (be16(rest, 0), be16(rest, 2)) else {
            return (out, false);
        };
        let Some(value) = rest.get(4..4usize.saturating_add(usize::from(len))) else {
            return (out, false);
        };
        out.push((code, value));
        rest = rest
            .get(4usize.saturating_add(usize::from(len))..)
            .unwrap_or_default();
    }
    (out, true)
}

fn ipv6(data: &[u8], off: usize) -> Option<Ipv6Addr> {
    array::<16>(data, off).map(Ipv6Addr::from)
}

/// Domain name in DNS wire format without compression (RFC 8415 10), dotted, printable ASCII.
fn wire_name(data: &[u8]) -> Option<String> {
    let mut out = String::new();
    let mut rest = data;
    while let Some((&len, tail)) = rest.split_first() {
        if len == 0 {
            break;
        }
        let label = tail.get(..usize::from(len))?;
        rest = tail.get(usize::from(len)..).unwrap_or_default();
        if !out.is_empty() {
            out.push('.');
        }
        out.extend(
            label
                .iter()
                .filter(|b| b.is_ascii_graphic())
                .map(|b| char::from(*b)),
        );
        if out.len() >= MAX_FQDN_LEN {
            out.truncate(MAX_FQDN_LEN);
            break;
        }
    }
    (!out.is_empty()).then_some(out)
}

fn duid(value: &[u8]) -> Option<Vec<u8>> {
    (!value.is_empty()).then(|| value.get(..MAX_DUID_LEN).unwrap_or(value).to_vec())
}

/// Decodes the options of a client / server message into `msg`.
fn apply_options(data: &[u8], msg: &mut Message) {
    let (opts, ok) = options(data);
    msg.malformed |= !ok;
    for (code, value) in opts {
        match code {
            1 if msg.client_duid.is_none() => msg.client_duid = duid(value),
            2 if msg.server_duid.is_none() => msg.server_duid = duid(value),
            // `IA_NA`: IAID, T1, T2, then IA Address options (address, preferred, valid).
            3 => {
                let (inner, ok) = options(value.get(12..).unwrap_or_default());
                msg.malformed |= !ok || value.len() < 12;
                for (c, v) in inner {
                    if c == 5
                        && msg.addresses.len() < MAX_ADDRESSES
                        && let Some(addr) = ipv6(v, 0)
                    {
                        if msg.addresses.is_empty() {
                            msg.valid_s = be32(v, 20);
                        }
                        msg.addresses.push(addr);
                    }
                }
            }
            // `IA_PD`: IAID, T1, T2, then IA Prefix options (preferred, valid, length, prefix).
            25 => {
                let (inner, ok) = options(value.get(12..).unwrap_or_default());
                msg.malformed |= !ok || value.len() < 12;
                for (c, v) in inner {
                    if c == 26
                        && msg.prefixes.len() < MAX_ADDRESSES
                        && let (Some(valid_s), Some(len), Some(prefix)) =
                            (be32(v, 4), u8_at(v, 8), ipv6(v, 9))
                    {
                        msg.prefixes.push(Prefix {
                            prefix,
                            len,
                            valid_s,
                        });
                    }
                }
            }
            7 => msg.preference = u8_at(value, 0),
            13 if msg.status.is_none() => msg.status = be16(value, 0),
            14 => msg.rapid_commit = true,
            23 if msg.dns_servers.is_empty() => {
                msg.dns_servers = value
                    .as_chunks::<16>()
                    .0
                    .iter()
                    .take(MAX_ADDRESSES)
                    .map(|c| Ipv6Addr::from(*c))
                    .collect();
            }
            // Client FQDN: flags, then the name in wire format.
            39 if msg.fqdn.is_none() => {
                msg.fqdn = value.get(1..).and_then(wire_name);
            }
            _ => {}
        }
    }
}

/// Parses one UDP payload. `None` when it is too short for its header (4 bytes, 34 for a relay
/// message) or is a relay message without a relayed message.
pub fn parse(data: &[u8]) -> Option<Message> {
    let mut data = data;
    let mut relay_link = None;
    let mut depth = 0u8;
    let mut malformed = false;
    loop {
        let code = u8_at(data, 0)?;
        let kind = MessageType::from_code(code);
        if !matches!(kind, MessageType::RelayForw | MessageType::RelayRepl) {
            let xid = be32(data, 0)? & 0x00ff_ffff;
            let mut msg = Message::new(kind, xid);
            apply_options(data.get(4..).unwrap_or_default(), &mut msg);
            msg.relay_link = relay_link;
            msg.relay_depth = depth;
            msg.malformed |= malformed;
            return Some(msg);
        }
        // Relay: msg-type, hop-count, link-address, peer-address, options.
        if usize::from(depth) >= MAX_RELAY_DEPTH {
            return None;
        }
        let link = ipv6(data, 2)?;
        if relay_link.is_none() && !link.is_unspecified() {
            relay_link = Some(link);
        }
        let (opts, ok) = options(data.get(34..)?);
        malformed |= !ok;
        data = opts.into_iter().find(|(c, _)| *c == 9).map(|(_, v)| v)?;
        depth = depth.saturating_add(1);
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    fn opt(code: u16, value: &[u8]) -> Vec<u8> {
        let mut out = code.to_be_bytes().to_vec();
        out.extend_from_slice(&u16::try_from(value.len()).unwrap().to_be_bytes());
        out.extend_from_slice(value);
        out
    }

    fn duid_ll(mac: [u8; 6]) -> Vec<u8> {
        [&[0, 3, 0, 1][..], &mac].concat()
    }

    fn reply() -> Vec<u8> {
        let addr: Ipv6Addr = "2001:db8:1::42".parse().unwrap();
        let mut iaaddr = addr.octets().to_vec();
        iaaddr.extend_from_slice(&3600u32.to_be_bytes());
        iaaddr.extend_from_slice(&7200u32.to_be_bytes());
        let ia_na = [&[0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0][..], &opt(5, &iaaddr)].concat();
        let prefix: Ipv6Addr = "2001:db8:ff00::".parse().unwrap();
        let mut iaprefix = 3600u32.to_be_bytes().to_vec();
        iaprefix.extend_from_slice(&86400u32.to_be_bytes());
        iaprefix.push(56);
        iaprefix.extend_from_slice(&prefix.octets());
        let ia_pd = [
            &[0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0][..],
            &opt(26, &iaprefix),
        ]
        .concat();
        let dns: Ipv6Addr = "2001:db8:1::53".parse().unwrap();
        let mut out = vec![7, 0xab, 0xcd, 0xef];
        for o in [
            opt(1, &duid_ll([2, 0, 0, 0, 0, 0x10])),
            opt(2, &[0, 1, 0, 1, 0x2a, 0x2b, 0x2c, 0x2d, 2, 0, 0, 0, 0, 1]),
            opt(3, &ia_na),
            opt(25, &ia_pd),
            opt(23, &dns.octets()),
            opt(
                39,
                &[
                    1, 2, b'p', b'c', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0,
                ],
            ),
            opt(7, &[255]),
            opt(13, &[0, 0]),
        ] {
            out.extend(o);
        }
        out
    }

    #[test]
    fn reply_with_addresses_prefixes_and_names() {
        let m = parse(&reply()).unwrap();
        assert_eq!(m.message_type, MessageType::Reply);
        assert!(m.message_type.from_server());
        assert_eq!(m.transaction_id, 0x00ab_cdef);
        assert_eq!(m.client_mac(), Some([2, 0, 0, 0, 0, 0x10]));
        assert_eq!(
            m.server_duid.as_deref().map(duid_mac),
            Some(Some([2, 0, 0, 0, 0, 1]))
        );
        assert_eq!(
            m.addresses,
            vec!["2001:db8:1::42".parse::<Ipv6Addr>().unwrap()]
        );
        assert_eq!(m.valid_s, Some(7200));
        assert_eq!(m.prefixes.len(), 1);
        assert_eq!(m.prefixes[0].len, 56);
        assert_eq!(m.dns_servers.len(), 1);
        assert_eq!(m.fqdn.as_deref(), Some("pc.example"));
        assert_eq!((m.preference, m.status), (Some(255), Some(0)));
        assert!(!m.malformed);
    }

    #[test]
    fn relayed_messages_are_unwrapped() {
        let link: Ipv6Addr = "2001:db8:1::1".parse().unwrap();
        let mut relay = vec![13, 0];
        relay.extend_from_slice(&link.octets());
        relay.extend_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10]);
        relay.extend(opt(18, b"eth0"));
        relay.extend(opt(9, &reply()));
        let m = parse(&relay).unwrap();
        assert_eq!(m.message_type, MessageType::Reply);
        assert_eq!(m.relay_link, Some(link));
        assert_eq!(m.relay_depth, 1);
        // Too deep, or without a relayed message.
        let mut deep = reply();
        for _ in 0..=MAX_RELAY_DEPTH {
            let mut r = vec![12, 0];
            r.extend_from_slice(&[0; 32]);
            r.extend(opt(9, &deep));
            deep = r;
        }
        assert_eq!(parse(&deep), None);
        assert_eq!(parse(&relay[..40]), None);
    }

    #[test]
    fn hostile_input() {
        assert_eq!(parse(&[]), None);
        assert_eq!(parse(&[1, 2]), None);
        // Truncated option, oversized DUID, too many options.
        let m = parse(&[1, 0, 0, 1, 0, 1, 0, 200, 1]).unwrap();
        assert!(m.malformed && m.client_duid.is_none());
        let mut big = vec![1, 0, 0, 1];
        big.extend(opt(1, &[7; 400]));
        assert_eq!(
            parse(&big).unwrap().client_duid.unwrap().len(),
            MAX_DUID_LEN
        );
        let mut many = vec![11, 0, 0, 1];
        for _ in 0..300 {
            many.extend(opt(8, &[0, 0]));
        }
        assert!(parse(&many).unwrap().malformed);
        assert_eq!(duid_mac(&[0, 3, 0, 6, 1, 2, 3, 4, 5, 6]), None);
        assert_eq!(wire_name(&[5, b'a']), None);
    }
}
