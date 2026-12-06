//! DTOs shared by the routes of the host page (P5.12, `docs/specs/hosts.md`, ADR-043): every crate
//! of views serves the sections of its group; the activity rows (`HostActivity`) and the address
//! of the path are common.

use std::net::IpAddr;

use netsift_store_core::host::HostActivity as StoreActivity;
use serde::Serialize;
use ts_rs::TS;

use crate::{ApiError, convert};

/// Role of the host in the counted records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum HostRole {
    Client,
    Server,
    /// Sender of datagrams without a client or server (ARP, SSDP, NetBIOS announcements).
    Sender,
}

/// What a [`HostActivity`] counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum ActivityUnit {
    Messages,
    Transactions,
    Sessions,
    Connections,
    Dialogs,
    Announcements,
}

/// Records of one protocol that name the host in one role (« Autres protocoles » of the page).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[ts(export)]
pub struct HostActivity {
    /// Sidebar id of the view that details them (`dns`, `mqtt`, `ibmMq`...).
    pub view: String,
    /// Protocol label (`dns`, `http`, `netbios`...).
    pub protocol: String,
    pub role: HostRole,
    pub unit: ActivityUnit,
    pub count: u64,
    /// Distinct peers (other side of the records).
    pub peers: u64,
    pub first_ts_us: i64,
    pub last_ts_us: i64,
}

impl From<StoreActivity> for HostActivity {
    fn from(a: StoreActivity) -> Self {
        let role = match a.role {
            "server" => HostRole::Server,
            "sender" => HostRole::Sender,
            _ => HostRole::Client,
        };
        let unit = match a.unit {
            "transactions" => ActivityUnit::Transactions,
            "sessions" => ActivityUnit::Sessions,
            "connections" => ActivityUnit::Connections,
            "dialogs" => ActivityUnit::Dialogs,
            "announcements" => ActivityUnit::Announcements,
            _ => ActivityUnit::Messages,
        };
        Self {
            view: a.view.to_owned(),
            protocol: a.protocol.to_owned(),
            role,
            unit,
            count: a.count,
            peers: a.peers,
            first_ts_us: convert::us(a.first_ts),
            last_ts_us: convert::us(a.last_ts),
        }
    }
}

/// Activity rows of a group, as served.
pub fn activities(rows: Vec<StoreActivity>) -> Vec<HostActivity> {
    rows.into_iter().map(HostActivity::from).collect()
}

/// The `{ip}` of a host route: an IPv4 or IPv6 address (400 otherwise).
pub fn parse_ip(raw: &str) -> Result<IpAddr, ApiError> {
    raw.parse()
        .map_err(|_| ApiError::BadRequest("ip: invalid address".to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_and_rows() {
        assert_eq!(parse_ip("2001:DB8::1").unwrap().to_string(), "2001:db8::1");
        assert!(parse_ip("10.0.0.256").is_err());
        let a = HostActivity::from(StoreActivity {
            view: "smb",
            protocol: "netbios",
            role: "sender",
            unit: "announcements",
            count: 3,
            peers: 1,
            first_ts: 2_000,
            last_ts: 5_000,
        });
        assert_eq!(
            (a.role, a.unit, a.first_ts_us, a.last_ts_us),
            (HostRole::Sender, ActivityUnit::Announcements, 2, 5)
        );
    }
}
