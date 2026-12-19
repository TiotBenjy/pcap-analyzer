//! `wifi`: IEEE 802.11 management frame bodies (beacon, probe response, probe request) of every
//! announced encryption, prefixed with their subtype as the `wifi` target reads them.

use netsift_fixtures::wifi::{self, Security, macs};

use super::{Out, Result, Seeds};

pub const SEEDS: Seeds = Seeds {
    handmade,
    ..Seeds::NONE
};

/// One seed: the management subtype byte, then the body after the 24-byte MAC header.
fn seed(out: &mut Out, name: &str, subtype: u8, frame: &[u8]) -> Result {
    let body = frame.get(24..).unwrap_or_default();
    let mut data = vec![subtype];
    data.extend_from_slice(body);
    out.put("wifi", name, &data)
}

fn handmade(out: &mut Out) -> Result {
    seed(out, "beacon-wpa3", 8, &wifi::beacon(macs::AP_CISCO, b"Corp-Secure", 36, Security::Wpa3))?;
    seed(out, "beacon-wpa2", 8, &wifi::beacon(macs::AP_INTEL, b"HomeNet", 6, Security::Wpa2))?;
    seed(out, "beacon-open", 8, &wifi::beacon(macs::AP_RASPBERRY, b"Cafe-Guest", 11, Security::Open))?;
    seed(out, "beacon-wep", 8, &wifi::beacon(macs::AP_VBOX, b"OldRouter", 1, Security::Wep))?;
    seed(
        out,
        "probe-resp",
        5,
        &wifi::probe_response(macs::AP_CISCO, macs::STA_LAPTOP, b"Corp-Secure", 36, Security::Wpa3),
    )?;
    seed(out, "probe-req", 4, &wifi::probe_request(macs::STA_PHONE, b"HomeNet"))?;
    seed(out, "probe-wildcard", 4, &wifi::probe_request(macs::STA_PHONE, b""))?;
    Ok(())
}
