//! Servers showcase: DHCP, NTP, DNS SRV, LDAP and Kerberos exchanges; DHCPv6 (direct and
//! relayed) and NTP broadcasts.

use netsift_fixtures::servers;

use super::{Seeds, scenario};

pub const SEEDS: Seeds = Seeds {
    sources: || {
        vec![
            scenario("servers", &servers::servers_showcase),
            scenario("servers6", &servers::dhcpv6_and_ntp_broadcast),
        ]
    },
    ..Seeds::NONE
};
