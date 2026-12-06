//! Section « Autres protocoles » of the host page, messaging part (P5.12, `docs/specs/hosts.md`,
//! ADR-043): the MQTT, MQTT-SN, SIP, Telnet and IBM MQ connections of one host, by role, read from the tables
//! of the messaging group by address. Folded rows, retained under a range when their span overlaps
//! it (ADR-030).
//!
//! Indexes: `mqtt_connections_pair` (client), `mqtt_connections_broker` (server),
//! `mq_connections_client`, `mq_connections_qmgr` (server), `mqttsn_sessions_node` (client),
//! `mqttsn_sessions_gateway` (server); the SIP dialogs and Telnet sessions are read whole (small
//! tables).

use std::net::IpAddr;

use rusqlite::Connection;

use crate::error::Result;
use crate::range::TimeRange;
use netsift_store_core::host::{ActivitySpec, HostActivity, activities};

/// Connections, dialogs and sessions of the messaging protocols, by role.
pub const ACTIVITY: &[ActivitySpec] = &[
    spec(
        "mqtt",
        "mqtt",
        "client",
        "connections",
        "mqtt_connections",
        "client_ip",
        "server_ip",
    ),
    spec(
        "mqtt",
        "mqtt",
        "server",
        "connections",
        "mqtt_connections",
        "server_ip",
        "client_ip",
    ),
    // MQTT-SN: a sub-tab of the MQTT view; the gateway is the server side.
    spec(
        "mqtt",
        "mqtt_sn",
        "client",
        "sessions",
        "mqttsn_sessions",
        "client_ip",
        "gateway_ip",
    ),
    spec(
        "mqtt",
        "mqtt_sn",
        "server",
        "sessions",
        "mqttsn_sessions",
        "gateway_ip",
        "client_ip",
    ),
    spec(
        "sip",
        "sip",
        "client",
        "dialogs",
        "sip_dialogs",
        "client_ip",
        "server_ip",
    ),
    spec(
        "sip",
        "sip",
        "server",
        "dialogs",
        "sip_dialogs",
        "server_ip",
        "client_ip",
    ),
    spec(
        "telnet",
        "telnet",
        "client",
        "sessions",
        "telnet_sessions",
        "client_ip",
        "server_ip",
    ),
    spec(
        "telnet",
        "telnet",
        "server",
        "sessions",
        "telnet_sessions",
        "server_ip",
        "client_ip",
    ),
    spec(
        "ibmMq",
        "ibm_mq",
        "client",
        "connections",
        "mq_connections",
        "client_ip",
        "server_ip",
    ),
    spec(
        "ibmMq",
        "ibm_mq",
        "server",
        "connections",
        "mq_connections",
        "server_ip",
        "client_ip",
    ),
];

const fn spec(
    view: &'static str,
    protocol: &'static str,
    role: &'static str,
    unit: &'static str,
    table: &'static str,
    ip: &'static str,
    peer: &'static str,
) -> ActivitySpec {
    ActivitySpec {
        view,
        protocol,
        role,
        unit,
        table,
        ip,
        peer,
        count: "count(*)",
        first: "first_ts",
        last: "last_ts",
        filter: "",
    }
}

/// Messaging activity of `ip`, over `range` when given.
pub fn host_messaging(
    conn: &Connection,
    ip: IpAddr,
    range: Option<TimeRange>,
) -> Result<Vec<HostActivity>> {
    activities(conn, ACTIVITY, ip, range)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrate::migrate;
    use crate::schema::SESSION_SCHEMA;

    #[test]
    fn connections_of_every_protocol_by_role() {
        let mut conn = Connection::open_in_memory().unwrap();
        migrate(&mut conn, &SESSION_SCHEMA).unwrap();
        conn.execute_batch(
            "INSERT INTO mqtt_connections (flow_id, first_ts, last_ts, client_ip, client_port, \
             server_ip, server_port, transport, end_kind) VALUES \
             (1, 10, 20, '10.0.0.1', 50000, '10.0.0.9', 1883, 'tcp', 'close'), \
             (2, 30, 40, '10.0.0.2', 50000, '10.0.0.9', 1883, 'tcp', 'close');
             INSERT INTO telnet_sessions (flow_id, first_ts, last_ts, client_ip, client_port, \
             server_ip, server_port) VALUES (3, 50, 60, '10.0.0.9', 50000, '10.0.0.3', 23);
             INSERT INTO mq_connections (flow_id, first_ts, last_ts, client_ip, client_port, \
             server_ip, server_port, kind, detected_by, end_kind) VALUES \
             (4, 70, 80, '10.0.0.4', 50000, '10.0.0.9', 1414, 'client', 'port', 'close');
             INSERT INTO sip_dialogs (call_id, method, first_ts, last_ts, client_ip, client_port, \
             server_ip, server_port, transport, requests, responses, state) VALUES \
             ('a', 'INVITE', 90, 95, '10.0.0.9', 5060, '10.0.0.5', 5060, 'udp', 1, 1, 'ok');
             INSERT INTO mqttsn_sessions (first_ts, last_ts, client_ip, client_port, gateway_ip, \
             gateway_port, kind, last_state, expires_ts) VALUES \
             (100, 110, '10.0.0.6', 50000, '10.0.0.9', 1883, 'connected', 'active', 200);",
        )
        .unwrap();
        let ip: IpAddr = "10.0.0.9".parse().unwrap();
        let rows: Vec<_> = host_messaging(&conn, ip, None)
            .unwrap()
            .iter()
            .map(|a| (a.view, a.role, a.unit, a.count, a.peers))
            .collect();
        assert_eq!(
            rows,
            [
                ("mqtt", "server", "connections", 2, 2),
                ("mqtt", "server", "sessions", 1, 1),
                ("sip", "client", "dialogs", 1, 1),
                ("telnet", "client", "sessions", 1, 1),
                ("ibmMq", "server", "connections", 1, 1),
            ]
        );
        let ranged = host_messaging(&conn, ip, TimeRange::new(35, 55)).unwrap();
        assert_eq!(ranged.len(), 2);
        assert_eq!((ranged[0].protocol, ranged[0].count), ("mqtt", 1));
        assert_eq!(ranged[1].protocol, "telnet");
    }
}
