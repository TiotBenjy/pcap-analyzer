//! Section « Couche liaison » of the host page (P5.12, `docs/specs/hosts.md`, ADR-043): the MAC
//! addresses of one host with their vendor, and its ARP and SSDP activity, read from the tables of
//! the local group by address.
//!
//! The addresses are those of `hosts.macs` (source and destination of its IP packets) and of its
//! ARP bindings (`arp_bindings`, unique index on `(ip, mac)`); class and vendor come from `eth_macs`
//! (ADR-031), else from the bits of the address alone (session imported before the Ethernet view).
//! Properties of an address, they ignore the time range; the activity follows it (ADR-030).

use std::collections::BTreeMap;
use std::net::IpAddr;

use rusqlite::{Connection, OptionalExtension};

use crate::error::Result;
use crate::range::TimeRange;
use netsift_store_core::host::{ActivitySpec, HostActivity, activities};

/// Most addresses listed (`hosts.macs` keeps 16, ARP bindings add theirs).
pub const MAX_MACS: usize = 32;

/// ARP messages and SSDP messages sent by one host.
pub const ACTIVITY: &[ActivitySpec] = &[
    ActivitySpec {
        view: "arp",
        protocol: "arp",
        role: "sender",
        unit: "messages",
        table: "arp_messages",
        ip: "sender_ip",
        peer: "target_ip",
        count: "count(*)",
        first: "ts",
        last: "ts",
        filter: "",
    },
    ActivitySpec {
        view: "ssdp",
        protocol: "ssdp",
        role: "sender",
        unit: "messages",
        table: "ssdp_messages",
        ip: "src_ip",
        peer: "dst_ip",
        count: "count(*)",
        first: "ts",
        last: "ts",
        filter: "",
    },
];

/// One MAC address of a host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostMac {
    /// Lower-case `aa:bb:cc:dd:ee:ff`.
    pub mac: String,
    pub vendor: Option<String>,
    /// IEEE registry of the vendor's prefix (`ma-l`, `ma-m`, `ma-s`).
    pub registry: Option<String>,
    /// `unicast`, `multicast` or `broadcast`.
    pub kind: String,
    /// Locally administered (U/L bit).
    pub local: bool,
    /// Well-known group (`ipv4_multicast`...).
    pub group: Option<String>,
    /// Seen as the source or destination of the IP packets of the host.
    pub in_packets: bool,
    /// Announced for the address by ARP.
    pub in_arp: bool,
}

/// What the local group knows about one host.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostLocal {
    pub macs: Vec<HostMac>,
    pub activity: Vec<HostActivity>,
}

/// Class of an address from its bits only (IEEE 802): I/G and U/L bits.
fn class_of(mac: &str) -> (String, bool) {
    let first = mac
        .get(0..2)
        .and_then(|h| u8::from_str_radix(h, 16).ok())
        .unwrap_or(0);
    let kind = if mac == "ff:ff:ff:ff:ff:ff" {
        "broadcast"
    } else if first & 1 == 1 {
        "multicast"
    } else {
        "unicast"
    };
    (kind.to_owned(), first & 2 == 2)
}

/// MAC addresses and activity of `ip`, over `range` when given (activity only).
pub fn host_local(conn: &Connection, ip: IpAddr, range: Option<TimeRange>) -> Result<HostLocal> {
    let text = ip.to_string();
    // mac -> (in packets, in ARP)
    let mut seen: BTreeMap<String, (bool, bool)> = BTreeMap::new();
    let mut stmt =
        conn.prepare_cached("SELECT m.value FROM hosts h, json_each(h.macs) m WHERE h.ip = ?1")?;
    for mac in stmt.query_map([&text], |r| r.get::<_, String>(0))? {
        seen.entry(mac?.to_lowercase()).or_default().0 = true;
    }
    drop(stmt);
    let mut stmt = conn.prepare_cached("SELECT mac FROM arp_bindings WHERE ip = ?1")?;
    for mac in stmt.query_map([&text], |r| r.get::<_, String>(0))? {
        seen.entry(mac?.to_lowercase()).or_default().1 = true;
    }
    drop(stmt);

    let mut macs = Vec::new();
    let mut stmt = conn
        .prepare_cached("SELECT vendor, registry, kind, local, grp FROM eth_macs WHERE mac = ?1")?;
    for (mac, (in_packets, in_arp)) in seen.into_iter().take(MAX_MACS) {
        let known = stmt
            .query_row([&mac], |r| {
                Ok((
                    r.get::<_, Option<String>>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, bool>(3)?,
                    r.get::<_, Option<String>>(4)?,
                ))
            })
            .optional()?;
        let (kind, local) = class_of(&mac);
        let (vendor, registry, kind, local, group) =
            known.unwrap_or((None, None, kind, local, None));
        macs.push(HostMac {
            mac,
            vendor,
            registry,
            kind,
            local,
            group,
            in_packets,
            in_arp,
        });
    }
    drop(stmt);
    Ok(HostLocal {
        macs,
        activity: activities(conn, ACTIVITY, ip, range)?,
    })
}

#[cfg(test)]
mod tests {
    use rusqlite::params;

    use super::*;
    use crate::migrate::migrate;
    use crate::schema::SESSION_SCHEMA;

    fn db() -> Connection {
        let mut conn = Connection::open_in_memory().unwrap();
        migrate(&mut conn, &SESSION_SCHEMA).unwrap();
        conn
    }

    #[test]
    fn macs_of_packets_and_arp_with_their_vendor() {
        let conn = db();
        conn.execute(
            "INSERT INTO hosts (ip, macs, first_ts, last_ts) \
             VALUES ('192.168.1.10', '[\"08:00:27:00:00:01\",\"02:00:00:00:00:02\"]', 0, 10)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO eth_macs (mac, vendor, registry, kind, local, first_ts, last_ts) \
             VALUES ('08:00:27:00:00:01', 'PCS Systemtechnik GmbH', 'ma-l', 'unicast', 0, 0, 10)",
            [],
        )
        .unwrap();
        for (mac, ts) in [("08:00:27:00:00:01", 5), ("00:11:22:33:44:55", 6)] {
            conn.execute(
                "INSERT INTO arp_bindings (ip, mac, first_ts, last_ts, messages) \
                 VALUES ('192.168.1.10', ?1, ?2, ?2, 1)",
                params![mac, ts],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO arp_messages (ts, frame, operation, kind, sender_mac, sender_ip, target_ip) \
                 VALUES (?1, ?1, 1, 'request', ?2, '192.168.1.10', '192.168.1.1')",
                params![ts, mac],
            )
            .unwrap();
        }
        let l = host_local(&conn, "192.168.1.10".parse().unwrap(), None).unwrap();
        let rows: Vec<_> = l
            .macs
            .iter()
            .map(|m| {
                (
                    m.mac.as_str(),
                    m.vendor.as_deref(),
                    m.kind.as_str(),
                    m.local,
                    m.in_packets,
                    m.in_arp,
                )
            })
            .collect();
        assert_eq!(
            rows,
            [
                ("00:11:22:33:44:55", None, "unicast", false, false, true),
                ("02:00:00:00:00:02", None, "unicast", true, true, false),
                (
                    "08:00:27:00:00:01",
                    Some("PCS Systemtechnik GmbH"),
                    "unicast",
                    false,
                    true,
                    true
                ),
            ]
        );
        assert_eq!(l.macs[2].registry.as_deref(), Some("ma-l"));
        assert_eq!(l.activity.len(), 1);
        assert_eq!(
            (
                l.activity[0].protocol,
                l.activity[0].count,
                l.activity[0].peers
            ),
            ("arp", 2, 1)
        );
        // The activity follows the range, the addresses do not.
        let l = host_local(&conn, "192.168.1.10".parse().unwrap(), TimeRange::new(6, 7)).unwrap();
        assert_eq!(l.macs.len(), 3);
        assert_eq!(l.activity[0].count, 1);
        assert_eq!(
            class_of("ff:ff:ff:ff:ff:ff"),
            ("broadcast".to_owned(), true)
        );
        assert_eq!(
            class_of("01:00:5e:00:00:01"),
            ("multicast".to_owned(), false)
        );
    }
}
