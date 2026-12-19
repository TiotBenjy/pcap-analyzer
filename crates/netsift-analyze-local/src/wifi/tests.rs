use std::collections::BTreeMap;
use std::fmt::Write as _;

use netsift_dissect::mgmt::Encryption;
use netsift_fixtures::Scenario;
use netsift_fixtures::wifi::{self, Security, WifiLink, macs, wifi_showcase};

use super::*;
use crate::testutil::run;

/// Merges the emitted deltas the way the store does (sums, min/max times, strongest security).
#[derive(Default)]
struct Merged {
    aps: BTreeMap<[u8; 6], ApDelta>,
    probes: BTreeMap<([u8; 6], Vec<u8>), ProbeDelta>,
    broadcast: BTreeMap<[u8; 6], BroadcastDelta>,
    links: BTreeMap<([u8; 6], [u8; 6]), LinkDelta>,
}

fn merge(records: &[LocalRecord]) -> Merged {
    let mut m = Merged::default();
    for record in records {
        let LocalRecord::Wifi(record) = record else {
            continue;
        };
        match record.as_ref() {
            WifiRecord::AccessPoint(d) => {
                let e = m.aps.entry(d.bssid).or_insert_with(|| ApDelta {
                    beacons: 0,
                    probe_responses: 0,
                    ssid: None,
                    channel: None,
                    encryption: 0,
                    ..d.clone()
                });
                e.beacons += d.beacons;
                e.probe_responses += d.probe_responses;
                e.first_ts = e.first_ts.min(d.first_ts);
                e.last_ts = e.last_ts.max(d.last_ts);
                e.encryption = e.encryption.max(d.encryption);
                if d.ssid.is_some() {
                    e.ssid = d.ssid.clone();
                }
                if d.channel.is_some() {
                    e.channel = d.channel;
                }
            }
            WifiRecord::ProbeRequest(d) => {
                let e = m
                    .probes
                    .entry((d.station, d.ssid.clone()))
                    .or_insert_with(|| ProbeDelta {
                        count: 0,
                        ..d.clone()
                    });
                e.count += d.count;
                e.first_ts = e.first_ts.min(d.first_ts);
                e.last_ts = e.last_ts.max(d.last_ts);
            }
            WifiRecord::Broadcast(d) => {
                let e = m.broadcast.entry(d.mac).or_insert_with(|| BroadcastDelta {
                    frames: 0,
                    ..d.clone()
                });
                e.frames += d.frames;
                e.first_ts = e.first_ts.min(d.first_ts);
                e.last_ts = e.last_ts.max(d.last_ts);
            }
            WifiRecord::ClientLink(d) => {
                let e = m.links.entry((d.src, d.dst)).or_insert_with(|| LinkDelta {
                    frames: 0,
                    ..d.clone()
                });
                e.frames += d.frames;
                e.first_ts = e.first_ts.min(d.first_ts);
                e.last_ts = e.last_ts.max(d.last_ts);
            }
        }
    }
    m
}

fn run_showcase() -> (Merged, wifi::WifiShowcaseCounts) {
    let mut sc = Scenario::new();
    let counts = wifi_showcase(&mut sc);
    let mut analyzer = WifiAnalyzer::new(&crate::LocalConfig::default());
    let records = run(&mut analyzer, sc.packets());
    (merge(&records), counts)
}

#[test]
fn showcase_row_counts_match() {
    let (m, counts) = run_showcase();
    assert_eq!(m.aps.len() as u64, counts.access_points);
    assert_eq!(m.probes.len() as u64, counts.probe_requests);
    assert_eq!(m.broadcast.len() as u64, counts.broadcast);
    assert_eq!(m.links.len() as u64, counts.client_links);
}

#[test]
fn access_point_keeps_ssid_channel_and_encryption() {
    let (m, _) = run_showcase();
    let cisco = &m.aps[&macs::AP_CISCO];
    assert_eq!(cisco.ssid.as_deref(), Some(&b"Corp-Secure"[..]));
    assert_eq!(cisco.channel, Some(36));
    assert_eq!(Encryption::from_rank(cisco.encryption), Encryption::Wpa3);
    // Three beacons and one probe response.
    assert_eq!(cisco.beacons, 3);
    assert_eq!(cisco.probe_responses, 1);
    assert!(
        cisco.vendor.is_some_and(|v| v.contains("Cisco")),
        "vendor was {:?}",
        cisco.vendor
    );

    let vbox = &m.aps[&macs::AP_VBOX];
    assert_eq!(Encryption::from_rank(vbox.encryption), Encryption::Wep);
    let cafe = &m.aps[&macs::AP_RASPBERRY];
    assert_eq!(Encryption::from_rank(cafe.encryption), Encryption::Open);
}

#[test]
fn probe_requests_group_by_station_and_ssid() {
    let (m, _) = run_showcase();
    let home = &m.probes[&(macs::STA_PHONE, b"HomeNet".to_vec())];
    assert_eq!(home.count, 2); // probed twice
    let wildcard = &m.probes[&(macs::STA_PHONE, Vec::new())];
    assert_eq!(wildcard.count, 1);
}

#[test]
fn client_links_are_directional() {
    let (m, _) = run_showcase();
    assert_eq!(m.links[&(macs::STA_LAPTOP, macs::STA_PHONE)].frames, 2);
    assert_eq!(m.links[&(macs::STA_PHONE, macs::STA_LAPTOP)].frames, 2);
}

#[test]
fn broadcast_counts_beacon_and_probe_senders() {
    let (m, _) = run_showcase();
    // Each access point beacons three times (to the broadcast address).
    assert_eq!(m.broadcast[&macs::AP_CISCO].frames, 3);
    // The tablet probes once and sends one broadcast data frame.
    assert_eq!(m.broadcast[&macs::STA_TABLET].frames, 2);
}

#[test]
fn flushing_does_not_change_the_result() {
    // A tiny map forces a flush almost every frame; the merged result is identical.
    let mut sc = Scenario::new();
    let counts = wifi_showcase(&mut sc);
    let mut config = crate::LocalConfig::default();
    config.wifi.max_pending = 1;
    let mut analyzer = WifiAnalyzer::new(&config);
    let merged = merge(&run(&mut analyzer, sc.packets()));
    assert_eq!(merged.aps.len() as u64, counts.access_points);
    assert_eq!(merged.probes.len() as u64, counts.probe_requests);
    assert_eq!(merged.broadcast.len() as u64, counts.broadcast);
    assert_eq!(merged.links.len() as u64, counts.client_links);
    assert_eq!(merged.aps[&macs::AP_CISCO].beacons, 3);
}

#[test]
fn hostile_management_bodies_do_not_panic() {
    let mut sc = Scenario::new();
    let beacon = wifi::beacon(macs::AP_INTEL, b"HomeNet", 6, Security::Wpa2);
    // Every truncation of a beacon, then a probe request whose SSID length lies.
    for len in 0..beacon.len() {
        sc.push_link(
            wifi::LINKTYPE_IEEE802_11,
            beacon.get(..len).unwrap().to_vec(),
        );
    }
    let mut lying = wifi::probe_request(macs::STA_PHONE, b"abc");
    lying[25] = 200;
    sc.push_link(wifi::LINKTYPE_IEEE802_11, lying);
    let mut analyzer = WifiAnalyzer::new(&crate::LocalConfig::default());
    let merged = merge(&run(&mut analyzer, sc.packets()));
    // Frames cut inside the body still name their access point (header complete).
    assert!(merged.aps.contains_key(&macs::AP_INTEL));
    // The lying element is ignored: the probe is counted with no SSID (wildcard).
    assert_eq!(merged.probes[&(macs::STA_PHONE, Vec::new())].count, 1);
}

#[test]
fn radiotap_frames_give_the_same_inventory() {
    let records = |link| {
        let mut sc = Scenario::new();
        wifi::wifi_showcase_on(&mut sc, link);
        let mut analyzer = WifiAnalyzer::new(&crate::LocalConfig::default());
        render(&merge(&run(&mut analyzer, sc.packets())))
    };
    assert_eq!(records(WifiLink::Radiotap), records(WifiLink::Plain));
}

/// One line per merged row, in key order.
fn render(m: &Merged) -> String {
    let mac = |m: [u8; 6]| {
        m.iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":")
    };
    let text = |s: &[u8]| String::from_utf8_lossy(s).into_owned();
    let mut out = String::new();
    for a in m.aps.values() {
        writeln!(
            out,
            "ap {} ssid={:?} ch={:?} enc={} beacons={} responses={} vendor={:?} {}..{}",
            mac(a.bssid),
            a.ssid.as_deref().map(text),
            a.channel,
            Encryption::from_rank(a.encryption).as_str(),
            a.beacons,
            a.probe_responses,
            a.vendor,
            a.first_ts,
            a.last_ts
        )
        .unwrap();
    }
    for p in m.probes.values() {
        writeln!(
            out,
            "probe {} ssid={:?} n={} vendor={:?}",
            mac(p.station),
            text(&p.ssid),
            p.count,
            p.vendor
        )
        .unwrap();
    }
    for b in m.broadcast.values() {
        writeln!(
            out,
            "broadcast {} n={} vendor={:?}",
            mac(b.mac),
            b.frames,
            b.vendor
        )
        .unwrap();
    }
    for l in m.links.values() {
        writeln!(out, "link {} -> {} n={}", mac(l.src), mac(l.dst), l.frames).unwrap();
    }
    out
}

#[test]
fn showcase_snapshot() {
    let (m, _) = run_showcase();
    insta::assert_snapshot!("wifi_showcase", render(&m));
}
