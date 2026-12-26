//! Analyzers of the messaging group (ADR-034): signalling, remote terminals and brokers.
//!
//! - [`ibm_mq`]: IBM MQ channels (negotiation, MQI calls, messages, object handles, logins);
//! - [`mqtt`]: MQTT 3.1, 3.1.1 and 5.0 connections (packets, topics, subscriptions, logins);
//! - [`mqtt_sn`]: MQTT-SN 1.2 sessions over UDP (sleep cycles, topic tables, gateway discovery);
//! - [`sip`]: SIP messages (UDP, TCP, WebSocket), SDP media, RTP runs, scanners and Digest and
//!   Bearer authorizations;
//! - [`telnet`]: Telnet sessions (transcripts, negotiated options) and their logins.
//!
//! Every analyzer emits [`MessagingRecord`]s and is built from [`MessagingConfig`]; the
//! registry (`netsift-analyze`) lifts them into the application-wide record type.

// Captures are hostile input: no panic paths in library code (tests exempted by clippy.toml).
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

pub mod ibm_mq;
pub mod mqtt;
pub mod mqtt_sn;
pub mod record;
pub mod sip;
pub mod telnet;

use netsift_analyze_core::analyzer;
#[cfg(test)]
use netsift_analyze_core::testutil;

pub use record::MessagingRecord;

/// Settings of the analyzers of the group: one field per analyzer that has settings, sorted.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct MessagingConfig {
    pub ibm_mq: ibm_mq::IbmMqConfig,
    pub mqtt: mqtt::MqttConfig,
    pub mqtt_sn: mqtt_sn::MqttSnConfig,
    pub sip: sip::SipConfig,
    pub telnet: telnet::TelnetConfig,
}

impl MessagingConfig {
    /// Prepares one import by `shards` shards (see `AnalyzerConfig::for_import`): each analyzer
    /// whose bounds are shared between shards takes its share (registration point: one line per
    /// analyzer, sorted).
    pub fn for_import(&mut self, shards: usize) {
        self.ibm_mq.for_import(shards);
        self.mqtt.for_import(shards);
        self.mqtt_sn.for_import(shards);
        self.sip.for_import(shards);
        self.telnet.for_import(shards);
    }
}
