//! SIP showcases (their datagrams and streams feed `udp_services`): the classic one, and SIP over
//! WebSocket with bearer tokens and RTP runs (`sip_oauth`).

use netsift_fixtures::scenario::Scenario;
use netsift_fixtures::{sip, sip_oauth};

use super::{Seeds, scenario};

pub const SEEDS: Seeds = Seeds {
    sources: || {
        vec![
            scenario("sip", &|sc: &mut Scenario| {
                sip::sip_showcase(sc);
            }),
            scenario("sip_oauth", &sip_oauth::sip_oauth_showcase),
        ]
    },
    ..Seeds::NONE
};
