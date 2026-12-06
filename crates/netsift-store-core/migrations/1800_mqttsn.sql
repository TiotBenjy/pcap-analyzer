-- MQTT-SN analyzer (UDP 1883 and 1884, strict CONNECT or a resumed session on any port). Range
-- 1800-1899 is owned by this migration. Conventions: *_ts columns are i64 nanoseconds since the
-- Unix epoch (UTC); IP addresses are canonical text. Text values are bounded and free of control
-- characters (analyzer). A session lives on the shard of its address pair (ADR-038): every row is
-- written once (ON CONFLICT DO NOTHING).

-- One row per session (a client seen by a gateway), written at its end. `end_kind` NULL until the
-- end-of-import step `mqttsn` resolves it against the end of the capture.
CREATE TABLE mqttsn_sessions (
    id                 INTEGER PRIMARY KEY,         -- frame of the message that opened it
    first_ts           INTEGER NOT NULL,
    last_ts            INTEGER NOT NULL,
    client_ip          TEXT NOT NULL,
    client_port        INTEGER NOT NULL,
    gateway_ip         TEXT NOT NULL,
    gateway_port       INTEGER NOT NULL,
    node_id            TEXT,                        -- wireless node behind a forwarder (hex)
    kind               TEXT NOT NULL CHECK (kind IN ('connected', 'partial', 'connectionless')),
    client_id          TEXT,
    clean_session      INTEGER,
    keep_alive         INTEGER,
    will_topic         TEXT,
    will_qos           INTEGER,
    will_retain        INTEGER,
    will_payload_len   INTEGER,
    will_payload       BLOB,                        -- first 512 bytes
    will_updates       INTEGER NOT NULL DEFAULT 0,
    connack_ts         INTEGER,
    connack_code       INTEGER,
    result             TEXT CHECK (result IN ('accepted', 'rejected')),
    last_state         TEXT NOT NULL CHECK (last_state IN ('active', 'asleep', 'awake')),
    expires_ts         INTEGER NOT NULL,            -- deadline after the last message
    end_kind           TEXT CHECK (end_kind IN ('disconnect', 'gateway', 'reconnect', 'asleep',
                                                'timeout', 'capture')),
    end_ts             INTEGER,
    sleeps             INTEGER NOT NULL DEFAULT 0,
    sleep_max_s        INTEGER,
    last_sleep_s       INTEGER,
    wakeups            INTEGER NOT NULL DEFAULT 0,
    port_changes       INTEGER NOT NULL DEFAULT 0,
    inherited_from     INTEGER,                     -- session whose topic table it took (ADR-038)
    inherited_topics   INTEGER NOT NULL DEFAULT 0,
    pings              INTEGER NOT NULL DEFAULT 0,
    last_ping_ts       INTEGER,
    flows              INTEGER NOT NULL DEFAULT 0,  -- UDP flows the session went through
    datagrams_c2g      INTEGER NOT NULL DEFAULT 0,
    datagrams_g2c      INTEGER NOT NULL DEFAULT 0,
    bytes_c2g          INTEGER NOT NULL DEFAULT 0,
    bytes_g2c          INTEGER NOT NULL DEFAULT 0,
    publish_c2g        INTEGER NOT NULL DEFAULT 0,
    publish_g2c        INTEGER NOT NULL DEFAULT 0,
    qos_m1             INTEGER NOT NULL DEFAULT 0,
    payload_bytes_c2g  INTEGER NOT NULL DEFAULT 0,
    payload_bytes_g2c  INTEGER NOT NULL DEFAULT 0,
    registered         INTEGER NOT NULL DEFAULT 0,
    unresolved         INTEGER NOT NULL DEFAULT 0,
    subscribe_count    INTEGER NOT NULL DEFAULT 0,
    rejections         INTEGER NOT NULL DEFAULT 0,
    stored_messages    INTEGER NOT NULL DEFAULT 0,
    messages_truncated INTEGER NOT NULL DEFAULT 0,
    malformed          INTEGER NOT NULL DEFAULT 0,
    protocol_errors    INTEGER NOT NULL DEFAULT 0,
    state_dropped      INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX mqttsn_sessions_first_ts ON mqttsn_sessions (first_ts, id);
CREATE INDEX mqttsn_sessions_span ON mqttsn_sessions (first_ts, last_ts);
CREATE INDEX mqttsn_sessions_gateway ON mqttsn_sessions (gateway_ip, gateway_port);
CREATE INDEX mqttsn_sessions_client ON mqttsn_sessions (client_id, first_ts);
CREATE INDEX mqttsn_sessions_node ON mqttsn_sessions (client_ip, node_id);

-- Stored messages (at most 10 000 per session; PINGREQ without client id and PINGRESP only
-- counted). Acknowledgements are merged into the message they acknowledge (`ack_*`).
CREATE TABLE mqttsn_messages (
    id           INTEGER PRIMARY KEY,
    session_id   INTEGER NOT NULL,                  -- mqttsn_sessions.id
    seq          INTEGER NOT NULL,                  -- order of arrival in the session
    ts           INTEGER NOT NULL,
    frame        INTEGER NOT NULL,
    dir          TEXT NOT NULL CHECK (dir IN ('c', 'g')),
    mtype        INTEGER NOT NULL,                  -- message type code (12 PUBLISH)
    qos          INTEGER,                           -- -1 to 2
    retain       INTEGER NOT NULL DEFAULT 0,
    dup          INTEGER NOT NULL DEFAULT 0,
    topic_type   TEXT,                              -- normal / predefined / short / name
    topic_id     INTEGER,
    topic        TEXT,
    topic_source TEXT,                              -- client / gateway / suback / inherited / ...
    msg_id       INTEGER,
    return_code  INTEGER,
    duration     INTEGER,                           -- keep alive (CONNECT), sleep (DISCONNECT)
    client_id    TEXT,                              -- waking PINGREQ, CONNECT
    size         INTEGER NOT NULL,
    payload_len  INTEGER,
    payload      BLOB,                              -- first 512 bytes
    ack_state    TEXT,                              -- none / acked / received / missing / rejected
    ack_code     INTEGER,
    ack_ns       INTEGER,
    buffered     INTEGER NOT NULL DEFAULT 0,        -- delivered at a wake-up
    malformed    INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX mqttsn_messages_seq ON mqttsn_messages (session_id, seq);
CREATE INDEX mqttsn_messages_publish_ts ON mqttsn_messages (ts, id) WHERE mtype = 12;
CREATE INDEX mqttsn_messages_publish_topic ON mqttsn_messages (topic, ts) WHERE mtype = 12;

-- Registrations of each session (client, gateway, SUBACK). Entries taken from a previous session
-- (CONNECT without clean session) are not written again: `mqttsn_sessions.inherited_from`.
CREATE TABLE mqttsn_registry (
    session_id  INTEGER NOT NULL,
    topic_id    INTEGER NOT NULL,
    topic       TEXT NOT NULL,
    source      TEXT NOT NULL CHECK (source IN ('client', 'gateway', 'suback')),
    ts          INTEGER NOT NULL,
    return_code INTEGER,
    PRIMARY KEY (session_id, topic_id, ts, source)
) WITHOUT ROWID;
CREATE INDEX mqttsn_registry_topic ON mqttsn_registry (session_id, topic_id);

-- SUBSCRIBE of each session (at most 256).
CREATE TABLE mqttsn_subscriptions (
    session_id       INTEGER NOT NULL,
    seq              INTEGER NOT NULL,              -- seq of the SUBSCRIBE
    ts               INTEGER NOT NULL,
    topic_type       TEXT NOT NULL,                 -- name / predefined / short
    filter           TEXT,                          -- topic name or filter, or the short name
    topic_id         INTEGER,                       -- predefined id, or the short name as an id
    qos              INTEGER NOT NULL,
    granted_qos      INTEGER,
    granted_topic_id INTEGER,
    return_code      INTEGER,
    wildcard         INTEGER NOT NULL DEFAULT 0,    -- # or +/#
    unsubscribed_ts  INTEGER,
    PRIMARY KEY (session_id, seq)
) WITHOUT ROWID;
CREATE INDEX mqttsn_subscriptions_filter ON mqttsn_subscriptions (filter);

-- PUBLISH of one topic in one direction of a session (every PUBLISH, stored or not). `topic_type`
-- NULL: the bucket of the topics beyond the bound; `topic` NULL: predefined or unresolved id.
CREATE TABLE mqttsn_topic_sessions (
    session_id    INTEGER NOT NULL,
    dir           TEXT NOT NULL CHECK (dir IN ('c', 'g')),
    tkey          TEXT,                             -- key of the topic list (NULL: bucket)
    topic_type    TEXT,
    topic_id      INTEGER,
    topic         TEXT,
    messages      INTEGER NOT NULL,
    payload_bytes INTEGER NOT NULL,
    qos_m1        INTEGER NOT NULL DEFAULT 0,
    qos0          INTEGER NOT NULL DEFAULT 0,
    qos1          INTEGER NOT NULL DEFAULT 0,
    qos2          INTEGER NOT NULL DEFAULT 0,
    retained      INTEGER NOT NULL DEFAULT 0,
    buffered      INTEGER NOT NULL DEFAULT 0,
    max_payload   INTEGER NOT NULL DEFAULT 0,
    first_ts      INTEGER NOT NULL,
    last_ts       INTEGER NOT NULL
);
CREATE UNIQUE INDEX mqttsn_topic_sessions_key ON mqttsn_topic_sessions
    (session_id, dir, coalesce(topic_type, ''), coalesce(topic_id, -1), coalesce(topic, ''));
CREATE INDEX mqttsn_topic_sessions_topic ON mqttsn_topic_sessions (topic_type, topic, topic_id);
-- Topic list under a time range: groups in key order, the range checked in the index.
CREATE INDEX mqttsn_topic_sessions_tkey ON mqttsn_topic_sessions (tkey, first_ts, last_ts);
CREATE INDEX mqttsn_topic_sessions_span ON mqttsn_topic_sessions (first_ts, last_ts);
CREATE INDEX mqttsn_topic_sessions_session ON mqttsn_topic_sessions (session_id);

-- ADVERTISE (0), SEARCHGW (1) and GWINFO (2) of one UDP flow, per (type, gateway id).
CREATE TABLE mqttsn_discovery (
    flow_id   INTEGER NOT NULL,
    mtype     INTEGER NOT NULL CHECK (mtype IN (0, 1, 2)),
    src_ip    TEXT NOT NULL,
    src_port  INTEGER NOT NULL,
    dst_ip    TEXT NOT NULL,
    dst_port  INTEGER NOT NULL,
    broadcast INTEGER NOT NULL DEFAULT 0,
    gw_id     INTEGER,                              -- NULL for SEARCHGW and the bucket
    duration  INTEGER,                              -- last announced (ADVERTISE)
    radius    INTEGER,                              -- last radius (SEARCHGW)
    gw_add    TEXT,                                 -- `ip:port` if readable, else hexadecimal
    messages  INTEGER NOT NULL,
    first_ts  INTEGER NOT NULL,
    last_ts   INTEGER NOT NULL
);
CREATE UNIQUE INDEX mqttsn_discovery_key ON mqttsn_discovery (flow_id, mtype, coalesce(gw_id, -1));
CREATE INDEX mqttsn_discovery_gateway ON mqttsn_discovery (src_ip, gw_id);
CREATE INDEX mqttsn_discovery_span ON mqttsn_discovery (first_ts, last_ts);

-- Topics of the whole session (end-of-import step `mqttsn`): one row per name (registered or
-- short) or per predefined or unresolved id, over every session; `tkey` keeps the order of the list.
CREATE TABLE mqttsn_topics (
    tkey          TEXT PRIMARY KEY,
    topic_type    TEXT NOT NULL,
    topic         TEXT,
    topic_id      INTEGER,
    messages_c2g  INTEGER NOT NULL,
    messages_g2c  INTEGER NOT NULL,
    qos_m1        INTEGER NOT NULL,
    sessions      INTEGER NOT NULL,
    clients       INTEGER NOT NULL,
    payload_bytes INTEGER NOT NULL,
    first_ts      INTEGER NOT NULL,
    last_ts       INTEGER NOT NULL
) WITHOUT ROWID;

-- Gateways of the whole session (end-of-import step `mqttsn`), from the sessions and the discovery.
CREATE TABLE mqttsn_gateways (
    ip         TEXT NOT NULL,
    port       INTEGER NOT NULL,
    sessions   INTEGER NOT NULL,
    clients    INTEGER NOT NULL,
    forwarders INTEGER NOT NULL,
    messages   INTEGER NOT NULL,
    exposed    INTEGER NOT NULL DEFAULT 0,
    advertise  INTEGER NOT NULL,
    gwinfo     INTEGER NOT NULL,
    searchgw   INTEGER NOT NULL,
    first_ts   INTEGER NOT NULL,
    last_ts    INTEGER NOT NULL,
    PRIMARY KEY (ip, port)
) WITHOUT ROWID;
