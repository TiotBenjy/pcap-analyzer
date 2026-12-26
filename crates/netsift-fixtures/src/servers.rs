//! Infrastructure exchanges for the Servers view: DHCP (DISCOVER, OFFER, REQUEST, ACK), NTP,
//! Kerberos over UDP and TCP, DNS SRV lookups of a domain controller and an LDAP connection, and
//! a rogue DHCP server next to the legitimate one; DHCPv6 (direct and relayed) and NTP broadcasts
//! in [`dhcpv6_and_ntp_broadcast`].

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::packet::Host;
use crate::proto::dhcp::{DhcpMessage, DhcpType};
use crate::proto::dhcpv6::{self, Dhcpv6Message};
use crate::proto::dns::{DnsAnswer, DnsData, DnsType};
use crate::proto::{kerberos, ntp};
use crate::scenario::{DnsExchange, Scenario, TcpOptions};
use crate::scenarios::hosts;

/// Transaction of the lease answered by both servers in [`rogue_dhcp`].
pub const ROGUE_SHARED_XID: u32 = 0x5eed_0001;
/// Transaction of the ACK sent by the rogue server with the router identifier in [`rogue_dhcp`].
pub const ROGUE_SPOOFED_XID: u32 = 0x5eed_0002;

/// Hosts of the infrastructure exchanges (documentation ranges only).
pub mod servers_hosts {
    use super::{Host, hosts};

    /// Domain controller (DNS name `dc.corp.example`, LDAP, Kerberos), 192.168.1.5.
    pub fn domain_controller() -> Host {
        Host::v4([0x02, 0x00, 0x5e, 0x10, 0x00, 0x05], [192, 168, 1, 5])
    }

    /// Public NTP server 203.0.113.123, reached through the router MAC.
    pub fn ntp_server() -> Host {
        Host::v4(hosts::router().mac, [203, 0, 113, 123])
    }

    /// MAC address of the laptop that obtains a lease in [`super::servers_showcase`].
    pub const LAPTOP_MAC: [u8; 6] = [0x02, 0x00, 0x5e, 0x10, 0x00, 0x30];

    /// Rogue DHCP server of [`super::rogue_dhcp`], 192.168.1.66.
    pub fn rogue_dhcp() -> Host {
        Host::v4([0x02, 0x00, 0x5e, 0x10, 0x00, 0x66], [192, 168, 1, 66])
    }

    /// MAC address of the phone leased by the router in [`super::rogue_dhcp`].
    pub const PHONE_MAC: [u8; 6] = [0x02, 0x00, 0x5e, 0x10, 0x00, 0x31];
    /// MAC address of the client acknowledged by the rogue server in [`super::rogue_dhcp`].
    pub const PRINTER_MAC: [u8; 6] = [0x02, 0x00, 0x5e, 0x10, 0x00, 0x32];
}

/// Kerberos realm of the showcase.
pub const REALM: &str = "CORP.EXAMPLE";
/// DNS name of the domain controller.
pub const DC_NAME: &str = "dc.corp.example";

/// A DHCP lease handed out by a server (see [`Scenario::dhcp_dora`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpLease {
    pub xid: u32,
    pub client_mac: [u8; 6],
    /// Address offered and acknowledged.
    pub address: Ipv4Addr,
    /// Host name sent by the client in its REQUEST (option 12).
    pub hostname: Option<String>,
    pub lease_time: u32,
    pub router: Ipv4Addr,
    pub dns: Vec<Ipv4Addr>,
}

/// Packet indices of a DHCP exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DhcpIndices {
    pub discover: usize,
    pub offer: usize,
    pub request: usize,
    pub ack: usize,
}

impl Scenario {
    /// DHCP DISCOVER, OFFER, REQUEST and ACK between a new client (`0.0.0.0`, broadcast) and
    /// `server` (replies broadcast too, as for a client that cannot receive unicast yet).
    pub fn dhcp_dora(&mut self, server: Host, lease: &DhcpLease) -> DhcpIndices {
        let client = Host::v4(lease.client_mac, [0, 0, 0, 0]);
        let everyone = Host::broadcast_v4([255, 255, 255, 255]);
        let server_ip = server.ipv4().expect("DHCP requires IPv4");
        let reply = |kind| {
            let mut m = DhcpMessage::new(kind, lease.xid, lease.client_mac);
            m.yiaddr = lease.address;
            m.server_id = Some(server_ip);
            m.subnet_mask = Some(Ipv4Addr::new(255, 255, 255, 0));
            m.routers = vec![lease.router];
            m.dns_servers.clone_from(&lease.dns);
            m.lease_time = Some(lease.lease_time);
            m
        };
        let mut discover = DhcpMessage::new(DhcpType::Discover, lease.xid, lease.client_mac);
        discover.hostname.clone_from(&lease.hostname);
        let discover = self.udp(client, everyone, 68, 67, &discover.encode());
        let offer = self.udp(server, everyone, 67, 68, &reply(DhcpType::Offer).encode());
        let mut request = DhcpMessage::new(DhcpType::Request, lease.xid, lease.client_mac);
        request.requested_ip = Some(lease.address);
        request.server_id = Some(server_ip);
        request.hostname.clone_from(&lease.hostname);
        let request = self.udp(client, everyone, 68, 67, &request.encode());
        let ack = self.udp(server, everyone, 67, 68, &reply(DhcpType::Ack).encode());
        DhcpIndices {
            discover,
            offer,
            request,
            ack,
        }
    }

    /// NTP request (mode 3) from `client` and the response (mode 4) of `server`.
    pub fn ntp_query(
        &mut self,
        client: Host,
        server: Host,
        stratum: u8,
        reference_id: [u8; 4],
    ) -> (usize, usize) {
        let port = self.ephemeral_port();
        let request = self.udp(client, server, port, 123, &ntp::request(1));
        let response = self.udp(
            server,
            client,
            123,
            port,
            &ntp::response(stratum, reference_id, 2),
        );
        (request, response)
    }

    /// Kerberos AS exchange over UDP 88: AS-REQ, KRB-ERROR (pre-authentication required),
    /// AS-REQ again, AS-REP.
    pub fn kerberos_as_udp(&mut self, client: Host, kdc: Host, realm: &str, user: &str) {
        let port = self.ephemeral_port();
        let req = kerberos::kdc_req(false, realm, user);
        self.udp(client, kdc, port, 88, &req);
        let error = kerberos::krb_error(kerberos::ERR_PREAUTH_REQUIRED, realm);
        self.udp(kdc, client, 88, port, &error);
        self.udp(client, kdc, port, 88, &req);
        self.udp(
            kdc,
            client,
            88,
            port,
            &kerberos::kdc_rep(false, realm, user),
        );
    }

    /// Kerberos TGS exchange over TCP 88 (length-prefixed records, segmented by the MSS).
    pub fn kerberos_tgs_tcp(&mut self, client: Host, kdc: Host, realm: &str, user: &str) {
        let mut s = self.tcp_open(client, kdc, &TcpOptions::new(88));
        s.client_send(&kerberos::tcp_record(&kerberos::kdc_req(true, realm, user)));
        s.server_send(&kerberos::tcp_record(&kerberos::kdc_rep(true, realm, user)));
        s.close();
    }

    /// LDAP connection to `server:389`: handshake, a few bytes each way, close.
    pub fn ldap_connection(&mut self, client: Host, server: Host) {
        let mut s = self.tcp_open(client, server, &TcpOptions::new(389));
        // Anonymous bind request and its success response (LDAPv3).
        s.client_send(&[
            0x30, 0x0c, 0x02, 0x01, 0x01, 0x60, 0x07, 0x02, 0x01, 0x03, 0x04, 0x00, 0x80, 0x00,
        ]);
        s.server_send(&[
            0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00,
        ]);
        s.close();
    }
}

/// Every infrastructure exchange, once: the router (192.168.1.1) leases 192.168.1.30 to
/// `laptop-30` and answers the SRV lookup of the domain controller, which then serves LDAP and
/// Kerberos (UDP and TCP); the laptop asks the public NTP server for the time.
pub fn servers_showcase(sc: &mut Scenario) {
    use servers_hosts::{LAPTOP_MAC, domain_controller, ntp_server};
    let router = hosts::router();
    let dc = domain_controller();
    let lease = DhcpLease {
        xid: 0x3903_f326,
        client_mac: LAPTOP_MAC,
        address: Ipv4Addr::new(192, 168, 1, 30),
        hostname: Some("laptop-30".to_owned()),
        lease_time: 86_400,
        router: Ipv4Addr::new(192, 168, 1, 1),
        dns: vec![Ipv4Addr::new(192, 168, 1, 1)],
    };
    sc.dhcp_dora(router, &lease);
    let laptop = Host::v4(LAPTOP_MAC, [192, 168, 1, 30]);
    sc.ntp_query(laptop, ntp_server(), 2, [192, 0, 2, 1]);

    let mut srv = DnsExchange::new("_ldap._tcp.dc._msdcs.corp.example", DnsType::Srv);
    srv.answers.push(DnsAnswer::new(
        srv.name.clone(),
        600,
        DnsData::Srv {
            priority: 0,
            weight: 100,
            port: 389,
            target: DC_NAME.to_owned(),
        },
    ));
    sc.dns(laptop, router, &srv);
    let mut kdc = DnsExchange::new("_kerberos._tcp.corp.example", DnsType::Srv);
    kdc.answers.push(DnsAnswer::new(
        kdc.name.clone(),
        600,
        DnsData::Srv {
            priority: 0,
            weight: 100,
            port: 88,
            target: DC_NAME.to_owned(),
        },
    ));
    sc.dns(laptop, router, &kdc);
    let ip = dc.ipv4().expect("IPv4 domain controller").octets();
    sc.dns(laptop, router, &DnsExchange::a(DC_NAME, ip));

    sc.ldap_connection(laptop, dc);
    sc.kerberos_as_udp(laptop, dc, REALM, "jdoe");
    sc.kerberos_tgs_tcp(laptop, dc, REALM, "jdoe");
}

/// A rogue DHCP server ([`servers_hosts::rogue_dhcp`]) next to the router (192.168.1.1): the
/// router leases 192.168.1.31 to a phone and the rogue server answers the same DISCOVER with its
/// own OFFER (two servers answer one transaction), then acknowledges another client with the
/// server identifier (option 54) of the router (identifier and sender differ). Its replies
/// announce itself as gateway and DNS server.
pub fn rogue_dhcp(sc: &mut Scenario) {
    use servers_hosts::{PHONE_MAC, PRINTER_MAC, rogue_dhcp};
    let router = hosts::router();
    let rogue = rogue_dhcp();
    let rogue_ip = rogue.ipv4().expect("IPv4 rogue server");
    let router_ip = router.ipv4().expect("IPv4 router");
    let everyone = Host::broadcast_v4([255, 255, 255, 255]);
    let lease = DhcpLease {
        xid: ROGUE_SHARED_XID,
        client_mac: PHONE_MAC,
        address: Ipv4Addr::new(192, 168, 1, 31),
        hostname: Some("phone-31".to_owned()),
        lease_time: 86_400,
        router: router_ip,
        dns: vec![router_ip],
    };
    sc.dhcp_dora(router, &lease);
    let rogue_reply = |kind, xid, mac, address, server_id| {
        let mut m = DhcpMessage::new(kind, xid, mac);
        m.yiaddr = address;
        m.server_id = Some(server_id);
        m.subnet_mask = Some(Ipv4Addr::new(255, 255, 255, 0));
        m.routers = vec![rogue_ip];
        m.dns_servers = vec![rogue_ip];
        m.lease_time = Some(600);
        m.encode()
    };
    let offer = rogue_reply(
        DhcpType::Offer,
        ROGUE_SHARED_XID,
        PHONE_MAC,
        Ipv4Addr::new(192, 168, 1, 231),
        rogue_ip,
    );
    sc.udp(rogue, everyone, 67, 68, &offer);
    let client = Host::v4(PRINTER_MAC, [0, 0, 0, 0]);
    let mut discover = DhcpMessage::new(DhcpType::Discover, ROGUE_SPOOFED_XID, PRINTER_MAC);
    discover.hostname = Some("printer-32".to_owned());
    sc.udp(client, everyone, 68, 67, &discover.encode());
    let ack = rogue_reply(
        DhcpType::Ack,
        ROGUE_SPOOFED_XID,
        PRINTER_MAC,
        Ipv4Addr::new(192, 168, 1, 232),
        router_ip,
    );
    sc.udp(rogue, everyone, 67, 68, &ack);
}

/// Transactions of [`dhcpv6_and_ntp_broadcast`]: direct, then relayed.
pub const DHCPV6_XID: u32 = 0x00_6a_01;
pub const DHCPV6_RELAYED_XID: u32 = 0x00_6a_02;
/// MAC address of the DHCPv6 clients of [`dhcpv6_and_ntp_broadcast`] (direct, relayed).
pub const DHCPV6_CLIENT_MAC: [u8; 6] = [0x02, 0x00, 0x5e, 0x10, 0x00, 0x60];
pub const DHCPV6_RELAYED_MAC: [u8; 6] = [0x02, 0x00, 0x5e, 0x10, 0x00, 0x61];

fn v6(s: &str) -> Ipv6Addr {
    s.parse().expect("IPv6 literal")
}

/// DHCPv6 and NTP broadcasts: the router (`fe80::1`) answers a SOLICIT / ADVERTISE / REQUEST /
/// REPLY exchange of a client (DUID-LL) with `2001:db8:1::60` and the delegated prefix
/// `2001:db8:ff00::/56`; a server (`2001:db8:ffff::547`) leases `2001:db8:2::61` to a client
/// (DUID-LLT) behind a relay (link `2001:db8:2::1`); the router broadcasts the time (NTP mode 5)
/// to 192.168.1.255 twice.
pub fn dhcpv6_and_ntp_broadcast(sc: &mut Scenario) {
    let router_mac = hosts::router().mac;
    let router = Host::v6(router_mac, v6("fe80::1"));
    let client = Host::v6(DHCPV6_CLIENT_MAC, v6("fe80::60"));
    let servers = Host::v6([0x33, 0x33, 0, 1, 0, 2], v6("ff02::1:2"));
    let server_duid = dhcpv6::duid_ll(router_mac);
    let message = |kind, server: bool| {
        let mut m = Dhcpv6Message::new(kind, DHCPV6_XID);
        m.client_duid = Some(dhcpv6::duid_ll(DHCPV6_CLIENT_MAC));
        m.fqdn = Some("desk-60.corp.example".to_owned());
        if server || kind == dhcpv6::REQUEST {
            m.server_duid = Some(server_duid.clone());
        }
        if server {
            m.address = Some((v6("2001:db8:1::60"), 7200));
            m.prefix = Some((v6("2001:db8:ff00::"), 56, 86_400));
            m.dns_servers = vec![v6("2001:db8:1::53")];
        }
        m.encode()
    };
    sc.udp(client, servers, 546, 547, &message(dhcpv6::SOLICIT, false));
    sc.udp(router, client, 547, 546, &message(dhcpv6::ADVERTISE, true));
    sc.udp(client, servers, 546, 547, &message(dhcpv6::REQUEST, false));
    sc.udp(router, client, 547, 546, &message(dhcpv6::REPLY, true));

    // Relayed: client -> relay -> server and back.
    let relay_link = v6("2001:db8:2::1");
    let relay = Host::v6(router_mac, relay_link);
    let relay_local = Host::v6(router_mac, v6("fe80::2"));
    let server = Host::v6(router_mac, v6("2001:db8:ffff::547"));
    let peer = Host::v6(DHCPV6_RELAYED_MAC, v6("fe80::61"));
    let mut request = Dhcpv6Message::new(dhcpv6::REQUEST, DHCPV6_RELAYED_XID);
    request.client_duid = Some(dhcpv6::duid_llt(DHCPV6_RELAYED_MAC, 0x2a2b_2c2d));
    let mut reply = request.clone();
    reply.kind = dhcpv6::REPLY;
    reply.server_duid = Some(dhcpv6::duid_llt([0x02, 0, 0x5e, 0x10, 0x05, 0x47], 1));
    reply.address = Some((v6("2001:db8:2::61"), 3600));
    let (request, reply) = (request.encode(), reply.encode());
    sc.udp(peer, servers, 546, 547, &request);
    let forw = dhcpv6::relay(dhcpv6::RELAY_FORW, relay_link, v6("fe80::61"), &request);
    sc.udp(relay, server, 547, 547, &forw);
    let repl = dhcpv6::relay(dhcpv6::RELAY_REPL, relay_link, v6("fe80::61"), &reply);
    sc.udp(server, relay, 547, 547, &repl);
    sc.udp(relay_local, peer, 547, 546, &reply);

    let everyone = Host::broadcast_v4([192, 168, 1, 255]);
    for t in [10, 74] {
        sc.udp(
            hosts::router(),
            everyone,
            123,
            123,
            &ntp::broadcast(3, [203, 0, 113, 123], t),
        );
    }
}
