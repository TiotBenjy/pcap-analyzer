//! SIP showcase (its datagrams and streams feed `udp_services`).

use netsift_fixtures::scenario::Scenario;
use netsift_fixtures::sip;

use super::{Seeds, scenario};

pub const SEEDS: Seeds = Seeds {
    sources: || {
        vec![scenario("sip", &|sc: &mut Scenario| {
            sip::sip_showcase(sc);
        })]
    },
    ..Seeds::NONE
};
