//! Records of the messaging group, assembled into `Record::Messaging` by the registry.

pub use netsift_analyze_core::credential::{Credential, SecretState};

/// One record of an analyzer of the messaging group.
#[derive(Debug, Clone, PartialEq)]
pub enum MessagingRecord {
    // --- registration point: one variant per record type, sorted alphabetically ---
    /// Logins seen by the analyzers of the messaging group, see [`Credential`].
    Credential(Credential),
    /// `ibm_mq`: connection, stored operation or object aggregate.
    IbmMq(crate::ibm_mq::IbmMqRecord),
    /// `mqtt`: connection, stored packet, topic aggregate or subscription.
    Mqtt(crate::mqtt::MqttRecord),
    /// `mqtt_sn`: session, stored message, topic table entry, subscription, topic aggregate,
    /// discovery aggregate or counters of a shard.
    MqttSn(crate::mqtt_sn::MqttSnRecord),
    /// One SIP message on UDP, TCP or WebSocket (`sip` analyzer), boxed: wide.
    Sip(Box<crate::sip::SipRecord>),
    /// One run of RTP packets of a UDP flow (`sip` analyzer), for the exact counts of each call.
    SipRtp(crate::sip::SipRtpRun),
    /// One Telnet connection with its transcript (`telnet` analyzer), boxed: wide.
    Telnet(Box<crate::telnet::TelnetSession>),
}
