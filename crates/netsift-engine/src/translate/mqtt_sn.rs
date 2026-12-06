//! Translation of the `mqtt_sn` analyzer's records into the `mqttsn_*` rows.

use std::fmt::Write as _;

use netsift_analyze::mqtt_sn::{
    AckState, Dir, EndKind, MqttSnCounts, MqttSnDiscovery, MqttSnMessage, MqttSnRecord,
    MqttSnRegistration, MqttSnSession, MqttSnSubscription, MqttSnTopicStat, TopicSource, TopicType,
};
use netsift_store::mqtt_sn::{
    MqttSnDiscoveryRow, MqttSnMessageRow, MqttSnRegistrationRow, MqttSnRow, MqttSnSessionRow,
    MqttSnSubscriptionRow, MqttSnTopicRow,
};

pub(super) fn mqtt_sn_row(r: MqttSnRecord) -> MqttSnRow {
    match r {
        MqttSnRecord::Session(s) => MqttSnRow::Session(Box::new(session_row(*s))),
        MqttSnRecord::Message(m) => MqttSnRow::Message(Box::new(message_row(*m))),
        MqttSnRecord::Registration(r) => MqttSnRow::Registration(registration_row(r)),
        MqttSnRecord::Subscription(s) => MqttSnRow::Subscription(subscription_row(s)),
        MqttSnRecord::Topic(t) => MqttSnRow::Topic(topic_row(t)),
        MqttSnRecord::Discovery(d) => MqttSnRow::Discovery(discovery_row(d)),
        MqttSnRecord::Counts(MqttSnCounts {
            unfollowed,
            not_mqtt_sn,
            broadcast_errors,
        }) => MqttSnRow::Counts {
            unfollowed,
            not_mqtt_sn,
            broadcast_errors,
        },
    }
}

/// Lower-case hexadecimal of a wireless node identifier.
fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

fn session_row(s: MqttSnSession) -> MqttSnSessionRow {
    MqttSnSessionRow {
        id: s.id,
        first_ts: s.first_ts,
        last_ts: s.last_ts,
        client_ip: s.client.ip,
        client_port: s.client.port,
        gateway_ip: s.gateway.ip,
        gateway_port: s.gateway.port,
        node_id: s.node_id.as_deref().map(hex),
        kind: s.kind.as_str(),
        client_id: s.client_id,
        clean_session: s.clean_session,
        keep_alive: s.keep_alive,
        will_topic: s.will_topic,
        will_qos: s.will_qos,
        will_retain: s.will_retain,
        will_payload_len: s.will_payload_len,
        will_payload: s.will_payload,
        will_updates: s.will_updates,
        connack_ts: s.connack_ts,
        connack_code: s.connack_code,
        last_state: s.last_state.as_str(),
        expires_ts: s.expires_ts,
        end_kind: s.end_kind.map(EndKind::as_str),
        end_ts: s.end_ts,
        sleeps: s.sleeps,
        sleep_max_s: s.sleep_max_s,
        last_sleep_s: s.last_sleep_s,
        wakeups: s.wakeups,
        port_changes: s.port_changes,
        inherited_from: s.inherited_from,
        inherited_topics: s.inherited_topics,
        pings: s.pings,
        last_ping_ts: s.last_ping_ts,
        flows: s.flows,
        datagrams_c2g: s.datagrams_c2g,
        datagrams_g2c: s.datagrams_g2c,
        bytes_c2g: s.bytes_c2g,
        bytes_g2c: s.bytes_g2c,
        publish_c2g: s.publish_c2g,
        publish_g2c: s.publish_g2c,
        qos_m1: s.qos_m1,
        payload_bytes_c2g: s.payload_bytes_c2g,
        payload_bytes_g2c: s.payload_bytes_g2c,
        registered: s.registered,
        unresolved: s.unresolved,
        subscribe_count: s.subscribe_count,
        rejections: s.rejections,
        stored_messages: s.stored_messages,
        messages_truncated: s.messages_truncated,
        malformed: s.malformed,
        protocol_errors: s.protocol_errors,
        state_dropped: s.state_dropped,
    }
}

fn message_row(m: MqttSnMessage) -> MqttSnMessageRow {
    MqttSnMessageRow {
        session_id: m.session_id,
        seq: m.seq,
        ts: m.ts,
        frame: i64::try_from(m.frame).unwrap_or(i64::MAX),
        dir: m.dir.as_str(),
        mtype: m.mtype,
        qos: m.qos,
        retain: m.retain,
        dup: m.dup,
        topic_type: m.topic_type.map(TopicType::as_str),
        topic_id: m.topic_id,
        topic: m.topic,
        topic_source: m.topic_source.map(TopicSource::as_str),
        msg_id: m.msg_id,
        return_code: m.return_code,
        duration: m.duration,
        client_id: m.client_id,
        size: m.size,
        payload_len: m.payload_len,
        payload: m.payload,
        ack_state: m.ack_state.map(AckState::as_str),
        ack_code: m.ack_code,
        ack_ns: m.ack_ns,
        buffered: m.buffered,
        malformed: m.malformed,
    }
}

fn registration_row(r: MqttSnRegistration) -> MqttSnRegistrationRow {
    MqttSnRegistrationRow {
        session_id: r.session_id,
        topic_id: r.topic_id,
        topic: r.topic,
        source: r.source.as_str(),
        ts: r.ts,
        return_code: r.return_code,
    }
}

fn subscription_row(s: MqttSnSubscription) -> MqttSnSubscriptionRow {
    MqttSnSubscriptionRow {
        session_id: s.session_id,
        seq: s.seq,
        ts: s.ts,
        topic_type: s.topic_type.as_str(),
        filter: s.filter,
        topic_id: s.topic_id,
        qos: s.qos,
        granted_qos: s.granted_qos,
        granted_topic_id: s.granted_topic_id,
        return_code: s.return_code,
        wildcard: s.wildcard,
        unsubscribed_ts: s.unsubscribed_ts,
    }
}

fn topic_row(t: MqttSnTopicStat) -> MqttSnTopicRow {
    MqttSnTopicRow {
        session_id: t.session_id,
        dir: match t.dir {
            Dir::Client => "c",
            Dir::Gateway => "g",
        },
        topic_type: t.topic_type.map(TopicType::as_str),
        topic_id: t.topic_id,
        topic: t.topic,
        messages: t.messages,
        payload_bytes: t.payload_bytes,
        qos_m1: t.qos_m1,
        qos0: t.qos0,
        qos1: t.qos1,
        qos2: t.qos2,
        retained: t.retained,
        buffered: t.buffered,
        max_payload: t.max_payload,
        first_ts: t.first_ts,
        last_ts: t.last_ts,
    }
}

fn discovery_row(d: MqttSnDiscovery) -> MqttSnDiscoveryRow {
    MqttSnDiscoveryRow {
        // Flow ids are non-negative by construction (`FlowId::from_first_frame`).
        flow_id: d.flow_id.0,
        mtype: d.mtype,
        src_ip: d.src.ip,
        src_port: d.src.port,
        dst_ip: d.dst.ip,
        dst_port: d.dst.port,
        broadcast: d.broadcast,
        gw_id: d.gw_id,
        duration: d.duration,
        radius: d.radius,
        gw_add: d.gw_add,
        messages: d.messages,
        first_ts: d.first_ts,
        last_ts: d.last_ts,
    }
}
