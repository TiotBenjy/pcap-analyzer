//! DHCPv6 message encoder (RFC 8415): client and server messages with the options decoded by
//! `netsift_dissect::dhcpv6`, and relay messages.

use std::net::Ipv6Addr;

/// Message types used by the scenarios (RFC 8415 7.3).
pub const SOLICIT: u8 = 1;
pub const ADVERTISE: u8 = 2;
pub const REQUEST: u8 = 3;
pub const REPLY: u8 = 7;
pub const RELAY_FORW: u8 = 12;
pub const RELAY_REPL: u8 = 13;

/// One option: code, length, value.
pub fn option(code: u16, value: &[u8]) -> Vec<u8> {
    let mut out = code.to_be_bytes().to_vec();
    out.extend_from_slice(
        &u16::try_from(value.len())
            .expect("short option")
            .to_be_bytes(),
    );
    out.extend_from_slice(value);
    out
}

/// DUID-LL of an Ethernet interface (type 3, hardware type 1).
pub fn duid_ll(mac: [u8; 6]) -> Vec<u8> {
    [&[0, 3, 0, 1][..], &mac].concat()
}

/// DUID-LLT of an Ethernet interface (type 1, hardware type 1, time).
pub fn duid_llt(mac: [u8; 6], time: u32) -> Vec<u8> {
    [&[0, 1, 0, 1][..], &time.to_be_bytes(), &mac].concat()
}

/// A client or server message.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Dhcpv6Message {
    pub kind: u8,
    /// 24-bit transaction id.
    pub xid: u32,
    pub client_duid: Option<Vec<u8>>,
    pub server_duid: Option<Vec<u8>>,
    /// `IA_NA` address and its valid lifetime.
    pub address: Option<(Ipv6Addr, u32)>,
    /// `IA_PD` prefix, length and valid lifetime.
    pub prefix: Option<(Ipv6Addr, u8, u32)>,
    pub dns_servers: Vec<Ipv6Addr>,
    /// Client FQDN (option 39), dotted.
    pub fqdn: Option<String>,
}

impl Dhcpv6Message {
    pub fn new(kind: u8, xid: u32) -> Self {
        Self {
            kind,
            xid,
            ..Self::default()
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![self.kind];
        out.extend_from_slice(&self.xid.to_be_bytes()[1..]);
        if let Some(duid) = &self.client_duid {
            out.extend(option(1, duid));
        }
        if let Some(duid) = &self.server_duid {
            out.extend(option(2, duid));
        }
        if let Some((addr, valid)) = self.address {
            let mut ia_addr = addr.octets().to_vec();
            ia_addr.extend_from_slice(&(valid / 2).to_be_bytes());
            ia_addr.extend_from_slice(&valid.to_be_bytes());
            let mut ia_na = vec![0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
            ia_na.extend(option(5, &ia_addr));
            out.extend(option(3, &ia_na));
        }
        if let Some((prefix, len, valid)) = self.prefix {
            let mut ia_prefix = (valid / 2).to_be_bytes().to_vec();
            ia_prefix.extend_from_slice(&valid.to_be_bytes());
            ia_prefix.push(len);
            ia_prefix.extend_from_slice(&prefix.octets());
            let mut ia_pd = vec![0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0];
            ia_pd.extend(option(26, &ia_prefix));
            out.extend(option(25, &ia_pd));
        }
        if !self.dns_servers.is_empty() {
            let servers: Vec<u8> = self.dns_servers.iter().flat_map(Ipv6Addr::octets).collect();
            out.extend(option(23, &servers));
        }
        if let Some(name) = &self.fqdn {
            let mut value = vec![0];
            for label in name.split('.') {
                value.push(u8::try_from(label.len()).expect("short label"));
                value.extend_from_slice(label.as_bytes());
            }
            value.push(0);
            out.extend(option(39, &value));
        }
        out
    }
}

/// A relay message (`RELAY-FORW` or `RELAY-REPL`) around `inner`.
pub fn relay(kind: u8, link: Ipv6Addr, peer: Ipv6Addr, inner: &[u8]) -> Vec<u8> {
    let mut out = vec![kind, 0];
    out.extend_from_slice(&link.octets());
    out.extend_from_slice(&peer.octets());
    out.extend(option(18, b"port1"));
    out.extend(option(9, inner));
    out
}
