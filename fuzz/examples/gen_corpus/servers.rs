//! Servers showcase: DHCP, NTP, DNS SRV, LDAP and Kerberos exchanges.

use netsift_fixtures::servers;

use super::{Seeds, scenario};

pub const SEEDS: Seeds = Seeds {
    sources: || vec![scenario("servers", &servers::servers_showcase)],
    ..Seeds::NONE
};
