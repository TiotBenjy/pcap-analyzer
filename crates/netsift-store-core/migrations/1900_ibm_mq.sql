-- IBM MQ analyzer (TCP 1414 and strict initial data on any port). Range 1900-1999 is reserved for
-- ibm_mq (see schema.rs). Conventions: *_ts columns are i64 nanoseconds since the Unix epoch (UTC);
-- IP addresses are canonical text. Text values are bounded by the parser (fixed-width MQ fields)
-- and free of control characters. Labels of codes (`*_name`, `platform`) are computed at import
-- from the parser's tables (ADR-033: the API does not depend on the parser). Every row is written
-- once by the shard of its TCP connection (ON CONFLICT DO NOTHING).

-- One row per IBM MQ connection, written at the end of its flow. The operations are in
-- `mq_operations`, the password of the user ID data in `mq_connect_secrets`.
CREATE TABLE mq_connections (
    flow_id              INTEGER PRIMARY KEY,         -- flows.id
    first_ts             INTEGER NOT NULL,
    last_ts              INTEGER NOT NULL,
    client_ip            TEXT NOT NULL,
    client_port          INTEGER NOT NULL,
    server_ip            TEXT NOT NULL,               -- the queue manager
    server_port          INTEGER NOT NULL,
    kind                 TEXT NOT NULL CHECK (kind IN ('client', 'message', 'unknown')),
    detected_by          TEXT NOT NULL CHECK (detected_by IN ('port', 'initial-data')),
    partial              INTEGER NOT NULL DEFAULT 0,  -- first segment is not an initial data
    channel              TEXT,
    qmgr_requested       TEXT,                        -- initial data of the client
    qmgr                 TEXT,                        -- initial data of the server
    fap_level            INTEGER,
    client_product       TEXT,
    client_version       TEXT,                        -- announced (product identifier)
    server_product       TEXT,
    server_version       TEXT,
    max_trans_size       INTEGER,
    max_msg_size         INTEGER,
    heartbeat            INTEGER,                     -- seconds
    sharecnv             INTEGER,                     -- conversations per socket
    negotiation_error    TEXT,                        -- error flags of the initial data (0x..)
    byte_order           TEXT,                        -- big / little
    encoding             INTEGER,                     -- MQENC_* of the first segment
    ccsid                INTEGER,
    user_id              TEXT,
    long_user_id         TEXT,
    has_password         INTEGER NOT NULL DEFAULT 0,
    password_len         INTEGER,
    appl_name            TEXT,
    appl_type            INTEGER,                     -- MQAT_*
    appl_type_name       TEXT,
    platform             TEXT,                        -- deduced: unix, windows, zos, ibmi, ebcdic, java...
    csp_auth_type        INTEGER,                     -- MQCSP_AUTH_*
    conn_ts              INTEGER,
    conn_cc              INTEGER,
    conn_rc              INTEGER,
    conn_rc_name         TEXT,
    login                TEXT CHECK (login IN ('accepted', 'rejected')),
    conversations        INTEGER NOT NULL DEFAULT 0,
    calls                INTEGER NOT NULL DEFAULT 0,
    puts                 INTEGER NOT NULL DEFAULT 0,  -- MQPUT, MQPUT1, transmitted messages
    gets                 INTEGER NOT NULL DEFAULT 0,  -- messages returned by MQGET
    put_bytes            INTEGER NOT NULL DEFAULT 0,
    get_bytes            INTEGER NOT NULL DEFAULT 0,
    failed_calls         INTEGER NOT NULL DEFAULT 0,
    other_segments       TEXT NOT NULL DEFAULT '[]',  -- JSON [type, count] of undocumented types
    bytes_c2s            INTEGER NOT NULL DEFAULT 0,  -- wire bytes
    bytes_s2c            INTEGER NOT NULL DEFAULT 0,
    stored_operations    INTEGER NOT NULL DEFAULT 0,
    operations_truncated INTEGER NOT NULL DEFAULT 0,
    malformed            INTEGER NOT NULL DEFAULT 0,
    gaps                 INTEGER NOT NULL DEFAULT 0,
    end_kind             TEXT NOT NULL                -- disc / close / reset / timeout / capture
);
-- List order (keyset (first_ts, flow_id)), overlap with a range.
CREATE INDEX mq_connections_first_ts ON mq_connections (first_ts, flow_id);
CREATE INDEX mq_connections_span ON mq_connections (first_ts, last_ts);
-- Queue managers (grouped by endpoint and name, answered else requested), channels, signals and
-- repeated failures.
CREATE INDEX mq_connections_qmgr ON mq_connections (server_ip, server_port, coalesce(qmgr, qmgr_requested, ''));
CREATE INDEX mq_connections_channel ON mq_connections (channel);
CREATE INDEX mq_connections_client ON mq_connections (client_ip);
CREATE INDEX mq_connections_login ON mq_connections (login, client_ip, server_ip);

-- Password of the user ID data (text, else `hex:` and hexadecimal). Sensitive: never logged,
-- served only by the detail route of a connection, masked by default in the UI.
CREATE TABLE mq_connect_secrets (
    flow_id  INTEGER PRIMARY KEY,                     -- mq_connections.flow_id
    password TEXT NOT NULL
);

-- Stored operations (at most 10 000 per connection): a request and its reply, one without the
-- other, or a message of a message channel (`msg_dir` = 'transmit', `call_name` NULL).
CREATE TABLE mq_operations (
    id                 INTEGER PRIMARY KEY,
    flow_id            INTEGER NOT NULL,
    seq                INTEGER NOT NULL,              -- order of arrival in the connection
    conversation       INTEGER NOT NULL DEFAULT 0,
    request_id         INTEGER,
    ts                 INTEGER NOT NULL,              -- request, else reply
    reply_ts           INTEGER,
    call               INTEGER NOT NULL,              -- segment type of the request
    call_name          TEXT,
    hobj               INTEGER,
    object_name        TEXT,
    object_qmgr        TEXT,
    object_type        INTEGER,                       -- MQOT_*
    object_type_name   TEXT,
    object_source      TEXT CHECK (object_source IN ('mqod', 'handle', 'unresolved')),
    alt_user           TEXT,
    cc                 INTEGER,
    rc                 INTEGER,
    rc_name            TEXT,
    msg_dir            TEXT CHECK (msg_dir IN ('put', 'get', 'transmit')),
    msg_len            INTEGER,
    msg_len_known      INTEGER NOT NULL DEFAULT 0,    -- from the length field before the data
    msg_seen           INTEGER,                       -- message bytes captured
    msg_format         TEXT,
    msg_type           INTEGER,                       -- MQMT_*
    persistence        INTEGER,
    priority           INTEGER,
    expiry             INTEGER,
    msg_ccsid          INTEGER,
    msg_encoding       INTEGER,
    msg_id             TEXT,                          -- hex
    correl_id          TEXT,                          -- hex
    reply_to_q         TEXT,
    reply_to_qmgr      TEXT,
    md_user            TEXT,
    put_appl_name      TEXT,
    put_appl_type      INTEGER,
    put_appl_type_name TEXT,
    put_datetime       TEXT,                          -- YYYY-MM-DD HH:MM:SS.hh (GMT)
    remote_q           TEXT,                          -- MQXQH
    remote_qmgr        TEXT,
    excerpt            BLOB,                          -- first 512 bytes
    excerpt_text       TEXT,                          -- excerpt decoded with its CCSID, NULL if binary
    options            INTEGER                        -- MQPMO_* / MQGMO_*
);
CREATE UNIQUE INDEX mq_operations_seq ON mq_operations (flow_id, seq);
-- Messages by time (keyset (ts, id); direction and length for the counters) and by queue (same
-- keyset), reason codes of the failed or warned operations.
CREATE INDEX mq_operations_messages ON mq_operations (ts, id, msg_dir, msg_len) WHERE msg_dir IS NOT NULL;
CREATE INDEX mq_operations_queue ON mq_operations (object_name, ts, id) WHERE msg_dir IS NOT NULL;
CREATE INDEX mq_operations_reasons ON mq_operations (rc, ts) WHERE rc != 0;

-- Activity of one object of one queue manager on one connection (written at its end). The
-- empty name is the bucket of the objects beyond the bound.
CREATE TABLE mq_objects (
    flow_id     INTEGER NOT NULL,
    object_qmgr TEXT NOT NULL,
    object_name TEXT NOT NULL,
    object_type INTEGER,
    appl_name   TEXT,                                 -- application of the connection
    opens       INTEGER NOT NULL DEFAULT 0,
    puts        INTEGER NOT NULL DEFAULT 0,
    gets        INTEGER NOT NULL DEFAULT 0,
    put_bytes   INTEGER NOT NULL DEFAULT 0,
    get_bytes   INTEGER NOT NULL DEFAULT 0,
    failures    INTEGER NOT NULL DEFAULT 0,
    first_ts    INTEGER NOT NULL,
    last_ts     INTEGER NOT NULL,
    formats     TEXT NOT NULL DEFAULT '[]',           -- JSON [format, count]
    PRIMARY KEY (flow_id, object_qmgr, object_name)
) WITHOUT ROWID;
CREATE INDEX mq_objects_name ON mq_objects (object_qmgr, object_name);
CREATE INDEX mq_objects_span ON mq_objects (first_ts, last_ts);
CREATE INDEX mq_objects_flow ON mq_objects (flow_id);
