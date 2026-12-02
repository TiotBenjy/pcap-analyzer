//! Records of the traffic group, assembled into `Record::Traffic` by the registry.
//!
//! Records fed by several shards must be mergeable in any order: counters are additive,
//! hosts and flows are merged by key (see the merge rules of `netsift-store`).

use std::net::IpAddr;

use netsift_flow::{FlowCtx, FlowId};

use crate::classify::AppProto;
use crate::connections::{ConversationDelta, HostTrafficDelta};
use crate::geo::{AddressCategory, CountryCode};
use crate::ports::OpenPortSeen;

pub use netsift_analyze_core::credential::{Credential, SecretState};

/// One record of an analyzer of the traffic group.
#[derive(Debug, Clone, PartialEq)]
pub enum TrafficRecord {
    // --- core (built-in `core` analyzer) ---
    /// Traffic of one protocol during one second (additive).
    Timeseries(TrafficSample),
    /// Observation of a host (merged by IP).
    Host(HostSeen),
    /// Summary of a finished flow (merged by flow id).
    Flow(FlowSummary),
    // --- registration point: one variant per record type, sorted alphabetically ---
    /// `connections`: flows from a client to a server, folded per IP pair (additive).
    Conversation(ConversationDelta),
    /// FTP, mail, LDAP and SNMP credentials (`credentials` analyzer), see [`Credential`].
    Credential(Credential),
    /// `connections`: traffic sent and received by one host (additive).
    HostTraffic(HostTrafficDelta),
    /// `ports`: a service seen answering (merged by host, transport and port).
    OpenPort(OpenPortSeen),
    /// `servers`: one DHCP message, NTP response or KDC reply.
    Server(crate::servers::ServerRecord),
}

/// Packets and wire bytes of one application protocol during one second.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrafficSample {
    /// Seconds since the Unix epoch (floor of the packet time).
    pub bucket_s: i64,
    pub proto: AppProto,
    pub bytes: u64,
    pub packets: u64,
}

/// A host seen between `first_ts` and `last_ts` (nanoseconds, packet time).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostSeen {
    pub ip: IpAddr,
    /// Unicast MAC addresses seen with this IP (sorted, deduplicated).
    pub macs: Vec<[u8; 6]>,
    /// Names learned for this IP (DNS, NBNS, DHCP...): empty for the `core` analyzer.
    pub names: Vec<String>,
    /// Category of `ip` (deterministic: the same for every observation).
    pub category: AddressCategory,
    /// Country of `ip` when it is public and a country database is loaded.
    pub country: Option<CountryCode>,
    pub first_ts: i64,
    pub last_ts: i64,
}

/// A finished flow and its application protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowSummary {
    pub flow: FlowCtx,
    /// Application protocol, when a well-known port identifies it (`None` for plain TCP/UDP).
    pub app_proto: Option<AppProto>,
}

impl FlowSummary {
    pub fn id(&self) -> FlowId {
        self.flow.id
    }
}
