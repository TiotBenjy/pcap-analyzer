//! One MQTT-SN session (a client seen by a gateway): messages, topic table, acknowledgements
//! merged into their message, sleep cycles, deadline, and the bounded state they take.

use std::collections::HashMap;
use std::net::IpAddr;

use netsift_dissect::mqtt_sn::{self as wire, Body, Message, MsgType, Qos, Topic};
use netsift_flow::{Endpoint, FlowId};

use super::{
    AckState, Datagram, Dir, EndKind, MqttSnConfig, MqttSnMessage, MqttSnRecord,
    MqttSnRegistration, MqttSnSession, MqttSnSubscription, MqttSnTopicStat, NS_PER_SEC,
    SessionKind, SleepState, TopicSource, TopicType,
};
use crate::analyzer::RecordSink;
use crate::record::MessagingRecord;

/// Messages stored per session; past it only counted.
pub const MAX_STORED: u32 = 10_000;
/// Topic ids kept per session.
pub const MAX_TOPICS: usize = 1024;
/// Subscriptions kept per session.
pub const MAX_SUBSCRIPTIONS: usize = 256;
/// Messages waiting for their acknowledgement per session.
pub const MAX_PENDING: usize = 256;
/// Topics aggregated per session and direction, beyond which one bucket.
pub const MAX_TOPIC_STATS: usize = 1024;
/// Window in which a refusing PUBACK with message id 0 goes to a `QoS` 0 or -1 PUBLISH.
pub const REFUSAL_WINDOW_NS: i64 = 10 * NS_PER_SEC;
/// Fixed part of the state of a session, charged to the budget.
pub const BASE_COST: usize = 1024;
/// Fixed part of a retained topic table.
const RETAINED_COST: usize = 128;
/// Deadline of a session whose keep alive is unknown (picked up, connectionless).
const UNKNOWN_DEADLINE_S: i64 = 300;
const MIN_DEADLINE_S: i64 = 60;
const MAX_DEADLINE_S: i64 = 24 * 3600;

/// Session key: client, gateway, wireless node behind a forwarder.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct SessionKey {
    pub client: Endpoint,
    pub gateway: Endpoint,
    pub node: Option<Vec<u8>>,
}

/// Key of the topic table inheritance: client address, gateway, client identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Triple {
    pub client_ip: IpAddr,
    pub gateway: Endpoint,
    pub client_id: String,
}

/// Topic table of a finished session, kept for the inheritance window.
#[derive(Debug, Clone)]
pub(crate) struct Retained {
    pub id: i64,
    pub last_ts: i64,
    topics: Vec<(u16, String)>,
    charged: usize,
}

impl Retained {
    pub fn table(&self) -> Vec<(u16, String)> {
        self.topics.clone()
    }
}

/// Bounds shared by the sessions of one shard.
#[derive(Debug)]
pub(crate) struct Shared {
    max_state: usize,
    state: usize,
    /// Live sessions plus retained tables.
    pub sessions: usize,
}

impl Shared {
    pub fn new(config: &MqttSnConfig) -> Self {
        Self {
            max_state: config.max_state_bytes,
            state: 0,
            sessions: 0,
        }
    }

    /// Takes `n` bytes of the budget; false (nothing taken) when it would overflow.
    pub fn charge(&mut self, n: usize) -> bool {
        let next = self.state.saturating_add(n);
        if next > self.max_state {
            return false;
        }
        self.state = next;
        true
    }

    pub fn release(&mut self, n: usize) {
        self.state = self.state.saturating_sub(n);
    }

    pub fn release_retained(&mut self, r: &Retained) {
        self.release(r.charged);
        self.sessions = self.sessions.saturating_sub(1);
    }
}

/// Display text (controls and invisible formatting characters replaced, bounded).
pub(crate) fn clean_text(s: &str) -> String {
    crate::mqtt::clean(s)
}

/// What a waiting message expects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Await {
    Regack(u16),
    /// PUBACK of a `QoS` 1 PUBLISH.
    Puback(u16),
    /// PUBREC then PUBCOMP of a `QoS` 2 PUBLISH.
    Pubcomp(u16),
    Suback(u16),
    Unsuback(u16),
    Willtopicresp,
    Willmsgresp,
}

#[derive(Debug)]
struct Pending {
    msg: MqttSnMessage,
    /// `None`: a `QoS` 0 or -1 PUBLISH kept for a refusing PUBACK ([`REFUSAL_WINDOW_NS`]).
    awaiting: Option<Await>,
    cost: usize,
}

#[derive(Debug, Clone)]
struct TopicEntry {
    name: String,
    source: TopicSource,
}

type StatKey = (Dir, Option<TopicType>, Option<u16>, Option<String>);

/// One session being followed.
#[derive(Debug)]
pub(crate) struct Session {
    key: SessionKey,
    row: MqttSnSession,
    state: SleepState,
    /// A DISCONNECT without duration of the client: only its answer is still expected.
    closing: bool,
    /// The client sent a DISCONNECT: the next DISCONNECT of the gateway answers it.
    awaiting_reply: bool,
    /// Between a waking PINGREQ and the PINGRESP: the gateway delivers buffered messages.
    wake_window: bool,
    end: Option<(EndKind, i64)>,
    topics: HashMap<u16, TopicEntry>,
    registry: Vec<MqttSnRegistration>,
    subscriptions: Vec<MqttSnSubscription>,
    pending: Vec<Pending>,
    stats: HashMap<StatKey, MqttSnTopicStat>,
    stat_counts: [usize; 2],
    seq: u32,
    last_flow: Option<FlowId>,
    /// Bytes charged to the budget besides [`BASE_COST`].
    charged: usize,
}

const fn level(q: Qos) -> i8 {
    q.level()
}

fn secs_ns(s: i64) -> i64 {
    s.saturating_mul(NS_PER_SEC)
}

impl Session {
    pub fn new(id: i64, key: SessionKey, ts: i64, kind: SessionKind) -> Self {
        let row = MqttSnSession {
            id,
            first_ts: ts,
            last_ts: ts,
            client: key.client,
            gateway: key.gateway,
            node_id: key.node.clone(),
            kind,
            client_id: None,
            clean_session: None,
            keep_alive: None,
            will_topic: None,
            will_qos: None,
            will_retain: None,
            will_payload_len: None,
            will_payload: None,
            will_updates: 0,
            connack_ts: None,
            connack_code: None,
            last_state: SleepState::Active,
            expires_ts: ts,
            end_kind: None,
            end_ts: None,
            sleeps: 0,
            sleep_max_s: None,
            last_sleep_s: None,
            wakeups: 0,
            port_changes: 0,
            inherited_from: None,
            inherited_topics: 0,
            pings: 0,
            last_ping_ts: None,
            flows: 0,
            datagrams_c2g: 0,
            datagrams_g2c: 0,
            bytes_c2g: 0,
            bytes_g2c: 0,
            publish_c2g: 0,
            publish_g2c: 0,
            qos_m1: 0,
            payload_bytes_c2g: 0,
            payload_bytes_g2c: 0,
            registered: 0,
            unresolved: 0,
            subscribe_count: 0,
            rejections: 0,
            stored_messages: 0,
            messages_truncated: false,
            malformed: 0,
            protocol_errors: 0,
            state_dropped: 0,
        };
        let mut s = Self {
            key,
            row,
            state: SleepState::Active,
            closing: false,
            awaiting_reply: false,
            wake_window: false,
            end: None,
            topics: HashMap::new(),
            registry: Vec::new(),
            subscriptions: Vec::new(),
            pending: Vec::new(),
            stats: HashMap::new(),
            stat_counts: [0; 2],
            seq: 0,
            last_flow: None,
            charged: 0,
        };
        s.row.expires_ts = s.deadline(ts);
        s
    }

    pub fn id(&self) -> i64 {
        self.row.id
    }

    pub fn last_ts(&self) -> i64 {
        self.row.last_ts
    }

    /// The identifier of the CONNECT that opens the session (set again by its handling).
    pub fn set_client_id(&mut self, id: Option<String>) {
        self.row.client_id = id;
    }

    pub fn client_id(&self) -> Option<&str> {
        self.row.client_id.as_deref()
    }

    pub fn asleep(&self) -> bool {
        self.state == SleepState::Asleep
    }

    pub fn closing(&self) -> bool {
        self.closing
    }

    /// Live for a message at `ts`: not past its deadline.
    pub fn live_at(&self, ts: i64) -> bool {
        ts <= self.row.expires_ts
    }

    /// The topic table (registered ids and their names), sorted by id.
    pub fn topic_table(&self) -> Vec<(u16, String)> {
        let mut t: Vec<(u16, String)> = self
            .topics
            .iter()
            .map(|(id, e)| (*id, e.name.clone()))
            .collect();
        t.sort_unstable_by_key(|(id, _)| *id);
        t
    }

    /// The session continues from another client port (wake-up behind a NAT).
    pub fn rekey(&mut self, key: SessionKey) {
        self.row.client = key.client;
        self.row.port_changes = self.row.port_changes.saturating_add(1);
        self.key = key;
    }

    /// Deadline after a message at `ts` in the current state.
    fn deadline(&self, ts: i64) -> i64 {
        let half = |d: u16| -> i64 { i64::from(d).saturating_mul(3) / 2 };
        let secs = match (self.state, self.row.last_sleep_s, self.row.keep_alive) {
            (SleepState::Asleep, Some(d), _) => half(d).clamp(MIN_DEADLINE_S, MAX_DEADLINE_S),
            (_, _, Some(0)) => MAX_DEADLINE_S,
            (_, _, Some(k)) => half(k).clamp(MIN_DEADLINE_S, MAX_DEADLINE_S),
            _ => UNKNOWN_DEADLINE_S,
        };
        ts.saturating_add(secs_ns(secs))
    }

    /// The table of the previous session of the client (CONNECT without clean session).
    ///
    /// The entries are not written again for this session (a CONNECT without clean session may
    /// repeat every few seconds): the session records its source (`inherited_from`) and the count,
    /// and the detail of a session recomposes its table from the chain of its sources.
    pub fn inherit(&mut self, from: i64, table: Vec<(u16, String)>, shared: &mut Shared) {
        self.row.inherited_from = Some(from);
        for (id, name) in table {
            if self.topics.len() >= MAX_TOPICS {
                self.row.state_dropped = self.row.state_dropped.saturating_add(1);
                break;
            }
            let cost = name.len().saturating_add(48);
            if !self.take(cost, shared) {
                break;
            }
            self.row.inherited_topics = self.row.inherited_topics.saturating_add(1);
            self.topics.insert(
                id,
                TopicEntry {
                    name,
                    source: TopicSource::Inherited,
                },
            );
        }
    }

    fn take(&mut self, cost: usize, shared: &mut Shared) -> bool {
        if shared.charge(cost) {
            self.charged = self.charged.saturating_add(cost);
            true
        } else {
            self.row.state_dropped = self.row.state_dropped.saturating_add(1);
            false
        }
    }

    fn registry_push(&mut self, r: MqttSnRegistration, shared: &mut Shared) {
        if self.registry.len() >= MAX_TOPICS {
            self.row.state_dropped = self.row.state_dropped.saturating_add(1);
            return;
        }
        let cost = r.topic.len().saturating_add(64);
        if self.take(cost, shared) {
            self.registry.push(r);
        }
    }

    fn set_topic(&mut self, id: u16, name: String, source: TopicSource, shared: &mut Shared) {
        if let Some(e) = self.topics.get_mut(&id) {
            e.name = name;
            e.source = source;
            return;
        }
        if self.topics.len() >= MAX_TOPICS {
            self.row.state_dropped = self.row.state_dropped.saturating_add(1);
            return;
        }
        if self.take(name.len().saturating_add(48), shared) {
            self.topics.insert(id, TopicEntry { name, source });
        }
    }

    fn count_datagram(&mut self, d: &Datagram<'_>) {
        match d.dir {
            Dir::Client => {
                self.row.datagrams_c2g = self.row.datagrams_c2g.saturating_add(1);
                self.row.bytes_c2g = self.row.bytes_c2g.saturating_add(d.size);
            }
            Dir::Gateway => {
                self.row.datagrams_g2c = self.row.datagrams_g2c.saturating_add(1);
                self.row.bytes_g2c = self.row.bytes_g2c.saturating_add(d.size);
            }
        }
        if self.last_flow != Some(d.flow) {
            self.last_flow = Some(d.flow);
            self.row.flows = self.row.flows.saturating_add(1);
        }
        self.row.last_ts = self.row.last_ts.max(d.ts);
    }

    /// A message row of `d` (the caller fills the rest), or `None` past [`MAX_STORED`].
    fn new_message(&mut self, d: &Datagram<'_>, mtype: u8, size: usize) -> Option<MqttSnMessage> {
        let seq = self.seq;
        self.seq = self.seq.saturating_add(1);
        if self.row.stored_messages >= MAX_STORED {
            self.row.messages_truncated = true;
            return None;
        }
        self.row.stored_messages = self.row.stored_messages.saturating_add(1);
        Some(MqttSnMessage {
            session_id: self.row.id,
            seq,
            ts: d.ts,
            frame: d.frame,
            dir: d.dir,
            mtype,
            qos: None,
            retain: false,
            dup: false,
            topic_type: None,
            topic_id: None,
            topic: None,
            topic_source: None,
            msg_id: None,
            return_code: None,
            duration: None,
            client_id: None,
            size: u32::try_from(size).unwrap_or(u32::MAX),
            payload_len: None,
            payload: None,
            ack_state: None,
            ack_code: None,
            ack_ns: None,
            buffered: d.dir == Dir::Gateway && self.wake_window,
            malformed: false,
        })
    }

    /// An unreadable datagram of the session.
    pub fn unreadable(
        &mut self,
        d: &Datagram<'_>,
        shared: &mut Shared,
        out: &mut dyn RecordSink<MessagingRecord>,
    ) {
        self.count_datagram(d);
        self.row.malformed = self.row.malformed.saturating_add(1);
        let code = wire::header(d.raw).map_or(255, |h| h.code);
        if let Some(mut m) = self.new_message(d, code, d.raw.len()) {
            m.malformed = true;
            emit_message(out, m);
        }
        self.flush(d.ts, false, shared, out);
        self.row.expires_ts = self.deadline(d.ts);
    }

    /// Keeps `msg` until its acknowledgement (or for the refusal window), else emits it.
    fn hold(
        &mut self,
        msg: MqttSnMessage,
        awaiting: Option<Await>,
        shared: &mut Shared,
        out: &mut dyn RecordSink<MessagingRecord>,
    ) {
        if self.pending.len() >= MAX_PENDING && !self.pending.is_empty() {
            let oldest = self.pending.remove(0);
            self.release_pending(&oldest, shared);
            emit_message(out, settle(oldest));
        }
        let cost = 192usize
            .saturating_add(msg.payload.as_ref().map_or(0, Vec::len))
            .saturating_add(msg.topic.as_ref().map_or(0, String::len));
        if self.take(cost, shared) {
            self.pending.push(Pending {
                msg,
                awaiting,
                cost,
            });
        } else {
            emit_message(
                out,
                settle(Pending {
                    msg,
                    awaiting,
                    cost: 0,
                }),
            );
        }
    }

    fn release_pending(&mut self, p: &Pending, shared: &mut Shared) {
        shared.release(p.cost);
        self.charged = self.charged.saturating_sub(p.cost);
    }

    /// Emits the held messages that no longer wait (or all of them at the end).
    fn flush(
        &mut self,
        now: i64,
        all: bool,
        shared: &mut Shared,
        out: &mut dyn RecordSink<MessagingRecord>,
    ) {
        if self.pending.is_empty() {
            return;
        }
        let mut kept = Vec::with_capacity(self.pending.len());
        for p in std::mem::take(&mut self.pending) {
            let done =
                all || (p.awaiting.is_none() && p.msg.ts.saturating_add(REFUSAL_WINDOW_NS) < now);
            if done {
                self.release_pending(&p, shared);
                emit_message(out, settle(p));
            } else {
                kept.push(p);
            }
        }
        self.pending = kept;
    }

    /// The held message of the other side waiting for `want`, removed from the list.
    fn take_pending(&mut self, from: Dir, want: Await, shared: &mut Shared) -> Option<Pending> {
        let i = self
            .pending
            .iter()
            .rposition(|p| p.msg.dir == from.other() && p.awaiting == Some(want))?;
        let p = self.pending.remove(i);
        self.release_pending(&p, shared);
        Some(p)
    }

    fn resolve(&self, topic: &Topic) -> (TopicType, Option<u16>, Option<String>, TopicSource) {
        match topic {
            Topic::Id(id) => match self.topics.get(id) {
                Some(e) => (TopicType::Normal, Some(*id), Some(e.name.clone()), e.source),
                None => (TopicType::Normal, Some(*id), None, TopicSource::Unresolved),
            },
            Topic::Predefined(id) => (
                TopicType::Predefined,
                Some(*id),
                None,
                TopicSource::Predefined,
            ),
            Topic::Short(b) => (
                TopicType::Short,
                Some(u16::from_be_bytes(*b)),
                Some(clean_text(&String::from_utf8_lossy(b))),
                TopicSource::Short,
            ),
            Topic::Name(t) => (
                TopicType::Name,
                None,
                Some(clean_text(&t.value)),
                TopicSource::Name,
            ),
        }
    }

    #[allow(clippy::too_many_arguments)] // The facts of one PUBLISH.
    fn add_stat(
        &mut self,
        dir: Dir,
        key: (TopicType, Option<u16>, Option<String>),
        ts: i64,
        qos: i8,
        retain: bool,
        buffered: bool,
        payload: u64,
        shared: &mut Shared,
    ) {
        let d = usize::from(dir == Dir::Gateway);
        let mut k: StatKey = (dir, Some(key.0), key.1, key.2);
        if !self.stats.contains_key(&k) {
            let full = self
                .stat_counts
                .get(d)
                .is_some_and(|n| *n >= MAX_TOPIC_STATS);
            let cost = 160usize.saturating_add(k.3.as_ref().map_or(0, String::len));
            if full || !self.take(cost, shared) {
                k = (dir, None, None, None);
            } else if let Some(n) = self.stat_counts.get_mut(d) {
                *n = n.saturating_add(1);
            }
        }
        let session_id = self.row.id;
        let s = self
            .stats
            .entry(k.clone())
            .or_insert_with(|| MqttSnTopicStat {
                session_id,
                dir,
                topic_type: k.1,
                topic_id: k.2,
                topic: k.3.clone(),
                messages: 0,
                payload_bytes: 0,
                qos_m1: 0,
                qos0: 0,
                qos1: 0,
                qos2: 0,
                retained: 0,
                buffered: 0,
                max_payload: 0,
                first_ts: ts,
                last_ts: ts,
            });
        s.messages = s.messages.saturating_add(1);
        s.payload_bytes = s.payload_bytes.saturating_add(payload);
        match qos {
            -1 => s.qos_m1 = s.qos_m1.saturating_add(1),
            0 => s.qos0 = s.qos0.saturating_add(1),
            1 => s.qos1 = s.qos1.saturating_add(1),
            _ => s.qos2 = s.qos2.saturating_add(1),
        }
        s.retained = s.retained.saturating_add(u64::from(retain));
        s.buffered = s.buffered.saturating_add(u64::from(buffered));
        s.max_payload = s.max_payload.max(payload);
        s.first_ts = s.first_ts.min(ts);
        s.last_ts = s.last_ts.max(ts);
    }

    fn reject(&mut self, code: u8) {
        if code != 0 {
            self.row.rejections = self.row.rejections.saturating_add(1);
        }
    }

    /// Merges an acknowledgement into the held message; `false` when there is none.
    fn ack(
        &mut self,
        d: &Datagram<'_>,
        want: Await,
        code: u8,
        shared: &mut Shared,
        out: &mut dyn RecordSink<MessagingRecord>,
    ) -> Option<MqttSnMessage> {
        let mut p = self.take_pending(d.dir, want, shared)?;
        p.msg.ack_code = Some(code);
        p.msg.ack_ns = Some(d.ts.saturating_sub(p.msg.ts));
        p.msg.ack_state = Some(if code == 0 {
            AckState::Acked
        } else {
            AckState::Rejected
        });
        let msg = p.msg.clone();
        emit_message(out, p.msg);
        Some(msg)
    }

    /// One decoded message of the session; returns the end it causes, if any.
    #[allow(clippy::too_many_lines)] // One arm per message type.
    pub fn handle(
        &mut self,
        d: &Datagram<'_>,
        msg: &Message,
        protocol_error: bool,
        shared: &mut Shared,
        out: &mut dyn RecordSink<MessagingRecord>,
    ) -> Option<EndKind> {
        self.count_datagram(d);
        if protocol_error {
            self.row.protocol_errors = self.row.protocol_errors.saturating_add(1);
        }
        self.flush(d.ts, false, shared, out);
        let code = msg.msg_type.code();
        let size = msg.size();
        if self.row.kind == SessionKind::Connectionless
            && !matches!(&msg.body, Body::Publish(p) if p.flags.qos() == Qos::MinusOne)
        {
            self.row.kind = SessionKind::Partial;
        }
        let mut end = None;
        match &msg.body {
            Body::Connect(c) => {
                self.state = SleepState::Active;
                self.row.client_id = Some(clean_text(&c.client_id.value));
                self.row.clean_session = Some(c.flags.clean_session());
                self.row.keep_alive = Some(c.duration);
                if let Some(mut m) = self.new_message(d, code, size) {
                    m.duration = Some(c.duration);
                    m.client_id.clone_from(&self.row.client_id);
                    emit_message(out, m);
                }
            }
            Body::Connack { code: rc } => {
                self.row.connack_ts = Some(d.ts);
                self.row.connack_code = Some(*rc);
                self.reject(*rc);
                if let Some(mut m) = self.new_message(d, code, size) {
                    m.return_code = Some(*rc);
                    emit_message(out, m);
                }
            }
            Body::Willtopic(w) | Body::Willtopicupd(w) => {
                let update = msg.msg_type == MsgType::Willtopicupd;
                if update {
                    self.row.will_updates = self.row.will_updates.saturating_add(1);
                }
                if let Some(w) = w {
                    self.row.will_topic = Some(clean_text(&w.topic.value));
                    self.row.will_qos = Some(level(w.flags.qos()));
                    self.row.will_retain = Some(w.flags.retain());
                } else {
                    self.row.will_topic = None;
                    self.row.will_qos = None;
                    self.row.will_retain = None;
                    self.row.will_payload = None;
                    self.row.will_payload_len = None;
                }
                if let Some(mut m) = self.new_message(d, code, size) {
                    if let Some(w) = w {
                        m.topic_type = Some(TopicType::Name);
                        m.topic.clone_from(&self.row.will_topic);
                        m.qos = Some(level(w.flags.qos()));
                        m.retain = w.flags.retain();
                    }
                    if update {
                        self.hold(m, Some(Await::Willtopicresp), shared, out);
                    } else {
                        emit_message(out, m);
                    }
                }
            }
            Body::Willmsg(x) | Body::Willmsgupd(x) => {
                let update = msg.msg_type == MsgType::Willmsgupd;
                if update {
                    self.row.will_updates = self.row.will_updates.saturating_add(1);
                }
                let before = self.row.will_payload.as_ref().map_or(0, Vec::len);
                if self.take(x.bytes.len(), shared) {
                    self.row.will_payload = Some(x.bytes.clone());
                    self.row.will_payload_len = Some(x.len);
                    shared.release(before);
                    self.charged = self.charged.saturating_sub(before);
                }
                if let Some(mut m) = self.new_message(d, code, size) {
                    m.payload_len = Some(x.len);
                    m.payload = Some(x.bytes.clone());
                    if update {
                        self.hold(m, Some(Await::Willmsgresp), shared, out);
                    } else {
                        emit_message(out, m);
                    }
                }
            }
            Body::Willtopicresp { code: rc } | Body::Willmsgresp { code: rc } => {
                self.reject(*rc);
                let want = if msg.msg_type == MsgType::Willtopicresp {
                    Await::Willtopicresp
                } else {
                    Await::Willmsgresp
                };
                if self.ack(d, want, *rc, shared, out).is_none()
                    && let Some(mut m) = self.new_message(d, code, size)
                {
                    m.return_code = Some(*rc);
                    emit_message(out, m);
                }
            }
            Body::Willtopicreq | Body::Willmsgreq => {
                if let Some(m) = self.new_message(d, code, size) {
                    emit_message(out, m);
                }
            }
            Body::Register(r) => {
                let name = clean_text(&r.topic_name.value);
                if d.dir == Dir::Gateway {
                    self.row.registered = self.row.registered.saturating_add(1);
                    self.set_topic(r.topic_id, name.clone(), TopicSource::Gateway, shared);
                    self.registry_push(
                        MqttSnRegistration {
                            session_id: self.row.id,
                            topic_id: r.topic_id,
                            topic: name.clone(),
                            source: TopicSource::Gateway,
                            ts: d.ts,
                            return_code: None,
                        },
                        shared,
                    );
                }
                if let Some(mut m) = self.new_message(d, code, size) {
                    m.topic_type = Some(TopicType::Name);
                    m.topic = Some(name);
                    m.topic_id = (r.topic_id != 0).then_some(r.topic_id);
                    m.msg_id = Some(r.msg_id);
                    self.hold(m, Some(Await::Regack(r.msg_id)), shared, out);
                }
            }
            Body::Regack(a) => {
                self.reject(a.code);
                match self.ack(d, Await::Regack(a.msg_id), a.code, shared, out) {
                    Some(reg) if d.dir == Dir::Gateway => {
                        // The gateway answers a REGISTER of the client.
                        let name = reg.topic.unwrap_or_default();
                        if a.code == 0 {
                            self.row.registered = self.row.registered.saturating_add(1);
                            self.set_topic(a.topic_id, name.clone(), TopicSource::Client, shared);
                        }
                        self.registry_push(
                            MqttSnRegistration {
                                session_id: self.row.id,
                                topic_id: a.topic_id,
                                topic: name,
                                source: TopicSource::Client,
                                ts: d.ts,
                                return_code: Some(a.code),
                            },
                            shared,
                        );
                    }
                    Some(reg) => {
                        // The client answers a REGISTER of the gateway.
                        if let Some(r) = self
                            .registry
                            .iter_mut()
                            .rev()
                            .find(|r| r.source == TopicSource::Gateway && r.ts == reg.ts)
                        {
                            r.return_code = Some(a.code);
                        }
                    }
                    None => {
                        if let Some(mut m) = self.new_message(d, code, size) {
                            m.topic_id = Some(a.topic_id);
                            m.msg_id = Some(a.msg_id);
                            m.return_code = Some(a.code);
                            emit_message(out, m);
                        }
                    }
                }
            }
            Body::Publish(p) => {
                let qos = level(p.flags.qos());
                let (tt, tid, topic, source) = self.resolve(&p.topic);
                if source == TopicSource::Unresolved {
                    self.row.unresolved = self.row.unresolved.saturating_add(1);
                }
                let buffered = d.dir == Dir::Gateway && self.wake_window;
                match d.dir {
                    Dir::Client => {
                        self.row.publish_c2g = self.row.publish_c2g.saturating_add(1);
                        self.row.payload_bytes_c2g =
                            self.row.payload_bytes_c2g.saturating_add(p.data.len);
                    }
                    Dir::Gateway => {
                        self.row.publish_g2c = self.row.publish_g2c.saturating_add(1);
                        self.row.payload_bytes_g2c =
                            self.row.payload_bytes_g2c.saturating_add(p.data.len);
                    }
                }
                if qos == -1 {
                    self.row.qos_m1 = self.row.qos_m1.saturating_add(1);
                }
                self.add_stat(
                    d.dir,
                    (tt, tid, topic.clone()),
                    d.ts,
                    qos,
                    p.flags.retain(),
                    buffered,
                    p.data.len,
                    shared,
                );
                if let Some(mut m) = self.new_message(d, code, size) {
                    m.qos = Some(qos);
                    m.retain = p.flags.retain();
                    m.dup = p.flags.dup();
                    m.topic_type = Some(tt);
                    m.topic_id = tid;
                    m.topic = topic;
                    m.topic_source = Some(source);
                    m.msg_id = Some(p.msg_id);
                    m.payload_len = Some(p.data.len);
                    m.payload = Some(p.data.bytes.clone());
                    let awaiting = match qos {
                        1 => Some(Await::Puback(p.msg_id)),
                        2 => Some(Await::Pubcomp(p.msg_id)),
                        _ => {
                            m.ack_state = Some(AckState::None);
                            None
                        }
                    };
                    self.hold(m, awaiting, shared, out);
                }
            }
            Body::Puback(a) => {
                self.reject(a.code);
                let mut merged = self
                    .ack(d, Await::Puback(a.msg_id), a.code, shared, out)
                    .is_some();
                if !merged && a.code != 0 {
                    // A refusal of a `QoS` 0 or -1 PUBLISH: the last one of the topic id.
                    let i = self.pending.iter().rposition(|p| {
                        p.awaiting.is_none()
                            && p.msg.dir == d.dir.other()
                            && p.msg.topic_id == Some(a.topic_id)
                            && d.ts.saturating_sub(p.msg.ts) <= REFUSAL_WINDOW_NS
                    });
                    if let Some(i) = i {
                        let mut p = self.pending.remove(i);
                        self.release_pending(&p, shared);
                        p.msg.ack_state = Some(AckState::Rejected);
                        p.msg.ack_code = Some(a.code);
                        p.msg.ack_ns = Some(d.ts.saturating_sub(p.msg.ts));
                        emit_message(out, p.msg);
                        merged = true;
                    }
                }
                if !merged && let Some(mut m) = self.new_message(d, code, size) {
                    m.topic_id = Some(a.topic_id);
                    m.msg_id = Some(a.msg_id);
                    m.return_code = Some(a.code);
                    emit_message(out, m);
                }
            }
            Body::Pubrec { msg_id } | Body::Pubrel { msg_id } => {
                let i = self.pending.iter().position(|p| {
                    p.awaiting == Some(Await::Pubcomp(*msg_id))
                        && (msg.msg_type == MsgType::Pubrel) == (p.msg.dir == d.dir)
                });
                match i {
                    Some(i) => {
                        if msg.msg_type == MsgType::Pubrec
                            && let Some(p) = self.pending.get_mut(i)
                        {
                            p.msg.ack_state = Some(AckState::Received);
                            p.msg.ack_ns = Some(d.ts.saturating_sub(p.msg.ts));
                        }
                    }
                    None => {
                        if let Some(mut m) = self.new_message(d, code, size) {
                            m.msg_id = Some(*msg_id);
                            emit_message(out, m);
                        }
                    }
                }
            }
            Body::Pubcomp { msg_id } => {
                if self
                    .ack(d, Await::Pubcomp(*msg_id), 0, shared, out)
                    .is_none()
                    && let Some(mut m) = self.new_message(d, code, size)
                {
                    m.msg_id = Some(*msg_id);
                    emit_message(out, m);
                }
            }
            Body::Subscribe(s) => {
                self.row.subscribe_count = self.row.subscribe_count.saturating_add(1);
                let (tt, tid, filter, _) = self.resolve(&s.topic);
                let wildcard =
                    matches!(filter.as_deref(), Some("#" | "+/#")) && tt == TopicType::Name;
                if let Some(mut m) = self.new_message(d, code, size) {
                    let seq = m.seq;
                    if self.subscriptions.len() < MAX_SUBSCRIPTIONS
                        && self.take(
                            filter.as_ref().map_or(0, String::len).saturating_add(96),
                            shared,
                        )
                    {
                        self.subscriptions.push(MqttSnSubscription {
                            session_id: self.row.id,
                            seq,
                            ts: d.ts,
                            topic_type: tt,
                            filter: filter.clone(),
                            topic_id: tid,
                            qos: level(s.flags.qos()),
                            granted_qos: None,
                            granted_topic_id: None,
                            return_code: None,
                            wildcard,
                            unsubscribed_ts: None,
                        });
                    } else if self.subscriptions.len() >= MAX_SUBSCRIPTIONS {
                        self.row.state_dropped = self.row.state_dropped.saturating_add(1);
                    }
                    m.qos = Some(level(s.flags.qos()));
                    m.dup = s.flags.dup();
                    m.topic_type = Some(tt);
                    m.topic_id = tid;
                    m.topic = filter;
                    m.msg_id = Some(s.msg_id);
                    self.hold(m, Some(Await::Suback(s.msg_id)), shared, out);
                }
            }
            Body::Suback(a) => {
                self.reject(a.code);
                match self.ack(d, Await::Suback(a.msg_id), a.code, shared, out) {
                    Some(sub_msg) => {
                        let granted = level(a.flags.qos());
                        if let Some(s) =
                            self.subscriptions.iter_mut().find(|s| s.seq == sub_msg.seq)
                        {
                            s.granted_qos = Some(granted);
                            s.granted_topic_id = (a.topic_id != 0).then_some(a.topic_id);
                            s.return_code = Some(a.code);
                        }
                        let plain = sub_msg.topic_type == Some(TopicType::Name)
                            && sub_msg
                                .topic
                                .as_deref()
                                .is_some_and(|t| !t.contains(['#', '+']));
                        if a.code == 0 && a.topic_id != 0 && plain {
                            let name = sub_msg.topic.unwrap_or_default();
                            self.row.registered = self.row.registered.saturating_add(1);
                            self.set_topic(a.topic_id, name.clone(), TopicSource::Suback, shared);
                            self.registry_push(
                                MqttSnRegistration {
                                    session_id: self.row.id,
                                    topic_id: a.topic_id,
                                    topic: name,
                                    source: TopicSource::Suback,
                                    ts: d.ts,
                                    return_code: Some(a.code),
                                },
                                shared,
                            );
                        }
                    }
                    None => {
                        if let Some(mut m) = self.new_message(d, code, size) {
                            m.topic_id = Some(a.topic_id);
                            m.msg_id = Some(a.msg_id);
                            m.return_code = Some(a.code);
                            m.qos = Some(level(a.flags.qos()));
                            emit_message(out, m);
                        }
                    }
                }
            }
            Body::Unsubscribe(s) => {
                let (tt, tid, filter, _) = self.resolve(&s.topic);
                if let Some(sub) = self.subscriptions.iter_mut().rev().find(|x| {
                    x.unsubscribed_ts.is_none()
                        && x.topic_type == tt
                        && x.filter == filter
                        && x.topic_id == tid
                }) {
                    sub.unsubscribed_ts = Some(d.ts);
                }
                if let Some(mut m) = self.new_message(d, code, size) {
                    m.topic_type = Some(tt);
                    m.topic_id = tid;
                    m.topic = filter;
                    m.msg_id = Some(s.msg_id);
                    self.hold(m, Some(Await::Unsuback(s.msg_id)), shared, out);
                }
            }
            Body::Unsuback { msg_id } => {
                if self
                    .ack(d, Await::Unsuback(*msg_id), 0, shared, out)
                    .is_none()
                    && let Some(mut m) = self.new_message(d, code, size)
                {
                    m.msg_id = Some(*msg_id);
                    emit_message(out, m);
                }
            }
            Body::Pingreq {
                client_id: Some(id),
            } => {
                if d.dir == Dir::Client {
                    if self.state == SleepState::Asleep {
                        self.state = SleepState::Awake;
                        self.row.wakeups = self.row.wakeups.saturating_add(1);
                    }
                    self.wake_window = true;
                }
                if let Some(mut m) = self.new_message(d, code, size) {
                    m.client_id = Some(clean_text(&id.value));
                    m.buffered = false;
                    emit_message(out, m);
                }
            }
            Body::Pingreq { client_id: None } | Body::Pingresp => {
                self.row.pings = self.row.pings.saturating_add(1);
                self.row.last_ping_ts = Some(d.ts);
                if msg.msg_type == MsgType::Pingresp && d.dir == Dir::Gateway && self.wake_window {
                    self.wake_window = false;
                    if self.state == SleepState::Awake {
                        self.state = SleepState::Asleep;
                    }
                }
            }
            Body::Disconnect { duration } => {
                if let Some(mut m) = self.new_message(d, code, size) {
                    m.duration = *duration;
                    m.buffered = false;
                    emit_message(out, m);
                }
                match d.dir {
                    Dir::Client => {
                        self.awaiting_reply = true;
                        self.wake_window = false;
                        if let Some(s) = duration {
                            self.state = SleepState::Asleep;
                            self.row.sleeps = self.row.sleeps.saturating_add(1);
                            self.row.last_sleep_s = Some(*s);
                            self.row.sleep_max_s =
                                Some(self.row.sleep_max_s.map_or(*s, |m| m.max(*s)));
                        } else {
                            self.closing = true;
                            self.end = Some((EndKind::Disconnect, d.ts));
                        }
                    }
                    Dir::Gateway if self.awaiting_reply => {
                        self.awaiting_reply = false;
                        if self.closing {
                            end = Some(EndKind::Disconnect);
                        }
                    }
                    Dir::Gateway => end = Some(EndKind::Gateway),
                }
            }
            Body::Advertise { .. } | Body::Searchgw { .. } | Body::Gwinfo { .. } => {}
        }
        self.row.last_state = self.state;
        self.row.expires_ts = self.deadline(d.ts);
        end
    }

    /// Emits the session and its rows; returns its topic table for the inheritance, charged
    /// to the budget (the session's charges are released).
    pub fn finish(
        mut self,
        end: Option<(EndKind, i64)>,
        shared: &mut Shared,
        out: &mut dyn RecordSink<MessagingRecord>,
    ) -> Option<(Triple, Retained)> {
        self.flush(i64::MAX, true, shared, out);
        let end = self.end.or(end);
        self.row.end_kind = end.map(|(k, _)| k);
        self.row.end_ts = end.map(|(_, ts)| ts);
        self.row.last_state = self.state;
        for r in self.registry.drain(..) {
            out.emit(MessagingRecord::MqttSn(MqttSnRecord::Registration(r)));
        }
        for s in self.subscriptions.drain(..) {
            out.emit(MessagingRecord::MqttSn(MqttSnRecord::Subscription(s)));
        }
        let mut stats: Vec<MqttSnTopicStat> = self.stats.drain().map(|(_, v)| v).collect();
        stats.sort_by(|a, b| {
            (a.dir, a.topic_type, a.topic_id, &a.topic).cmp(&(
                b.dir,
                b.topic_type,
                b.topic_id,
                &b.topic,
            ))
        });
        for s in stats {
            out.emit(MessagingRecord::MqttSn(MqttSnRecord::Topic(s)));
        }
        shared.release(self.charged.saturating_add(BASE_COST));
        let table = self.topic_table();
        // Kept even when the table is empty: whether a session is a candidate for the inheritance
        // depends on its timestamps only, never on what the shard still holds (ADR-038).
        let retained = match &self.row.client_id {
            Some(id) => {
                let cost = table
                    .iter()
                    .map(|(_, n)| n.len().saturating_add(48))
                    .fold(RETAINED_COST, usize::saturating_add);
                if shared.charge(cost) {
                    Some((
                        Triple {
                            client_ip: self.key.client.ip,
                            gateway: self.key.gateway,
                            client_id: id.clone(),
                        },
                        Retained {
                            id: self.row.id,
                            last_ts: self.row.last_ts,
                            topics: table,
                            charged: cost,
                        },
                    ))
                } else {
                    None
                }
            }
            None => None,
        };
        if retained.is_none() {
            shared.sessions = shared.sessions.saturating_sub(1);
        }
        out.emit(MessagingRecord::MqttSn(MqttSnRecord::Session(Box::new(
            self.row,
        ))));
        retained
    }
}

/// The acknowledgement state of a held message at its emission.
fn settle(p: Pending) -> MqttSnMessage {
    let mut m = p.msg;
    if p.awaiting.is_some() && m.ack_state != Some(AckState::Received) {
        m.ack_state = Some(AckState::Missing);
    }
    m
}

fn emit_message(out: &mut dyn RecordSink<MessagingRecord>, m: MqttSnMessage) {
    out.emit(MessagingRecord::MqttSn(MqttSnRecord::Message(Box::new(m))));
}
