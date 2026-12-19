//! `wifi`: IEEE 802.11 management frame bodies (beacon, probe response, probe request) of every
//! announced encryption, prefixed with their subtype as the `wifi` target reads them; and the Wi-Fi
//! showcase behind radiotap headers as a source of every frame and file target.

use netsift_fixtures::wifi::{self, Security, WifiLink, macs};

use super::{Out, Result, Seeds, scenario};

pub const SEEDS: Seeds = Seeds {
    sources: || {
        vec![scenario("wifi", &|sc| {
            wifi::wifi_showcase_on(sc, WifiLink::Radiotap);
        })]
    },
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
    let beacons: [(&str, [u8; 6], &[u8], u8, Security); 5] = [
        ("beacon-wpa3", macs::AP_CISCO, b"Corp-Secure", 36, Security::Wpa3),
        ("beacon-wpa2", macs::AP_INTEL, b"HomeNet", 6, Security::Wpa2),
        ("beacon-wpa", macs::AP_UBIQUITI, b"Warehouse", 11, Security::Wpa),
        ("beacon-open", macs::AP_RASPBERRY, b"Cafe-Guest", 11, Security::Open),
        ("beacon-wep", macs::AP_VBOX, b"OldRouter", 1, Security::Wep),
    ];
    for (name, bssid, ssid, channel, security) in beacons {
        seed(out, name, 8, &wifi::beacon(bssid, ssid, channel, security))?;
    }
    let response =
        wifi::probe_response(macs::AP_HIDDEN, macs::STA_LAPTOP, b"Lab", 44, Security::Wpa2);
    seed(out, "probe-resp", 5, &response)?;
    seed(out, "probe-req", 4, &wifi::probe_request(macs::STA_PHONE, b"HomeNet"))?;
    seed(out, "probe-wildcard", 4, &wifi::probe_request(macs::STA_PHONE, b""))?;
    Ok(())
}
