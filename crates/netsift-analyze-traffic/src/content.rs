//! Services recognized by content in UDP datagrams of flows whose ports identify nothing
//! (ADR-056): SIP ([`netsift_dissect::sip::parse_strict`]) and SNMP v1/v2c
//! ([`crate::credentials::snmp`]). TCP flows are recognized by
//! [`netsift_analyze_core::detect`].

use crate::classify::AppProto;
use crate::credentials::snmp;

/// Datagrams of a UDP flow examined before giving up on recognizing it.
pub const UDP_TRIES: u8 = 4;

/// Service of one UDP datagram recognized by content alone.
pub fn udp_service(payload: &[u8]) -> Option<AppProto> {
    match payload.first()? {
        // A SIP method or `SIP/2.0`.
        b'A'..=b'Z' => netsift_dissect::sip::parse_strict(payload).map(|_| AppProto::Sip),
        0x30 => snmp::parse_strict(payload).map(|_| AppProto::Snmp),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
