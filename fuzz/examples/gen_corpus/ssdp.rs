//! SSDP showcase (its datagrams feed `udp_services`).

use netsift_fixtures::scenario::Scenario;
use netsift_fixtures::ssdp;

use super::{Seeds, scenario};

pub const SEEDS: Seeds = Seeds {
    sources: || {
        vec![scenario("ssdp", &|sc: &mut Scenario| {
            ssdp::ssdp_showcase(sc);
        })]
    },
    ..Seeds::NONE
};
