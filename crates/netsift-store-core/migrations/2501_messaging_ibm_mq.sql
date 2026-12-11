-- Queue managers and queues of the whole session (P6.5, `docs/perf/ibm-mq.md`): filled by the step
-- `ibm_mq` of `netsift-store-messaging` from `mq_connections` and `mq_objects`, with the values the
-- lists computed from them at read time, so that the lists without range and without search read one
-- row per item instead of regrouping every connection or object row.

-- One row per queue manager endpoint (address, port, name), grouped as `mq_connections_qmgr`.
CREATE TABLE mq_queue_managers (
    qkey          TEXT PRIMARY KEY,   -- '<server_ip> <server_port> <qmgr>', cursor of the list
    server_ip     TEXT NOT NULL,
    server_port   INTEGER NOT NULL,
    qmgr          TEXT NOT NULL,      -- empty when no initial data named it
    versions      TEXT NOT NULL,      -- JSON array, sorted
    channels      TEXT NOT NULL,      -- JSON array, sorted, at most MAX_QMGR_CHANNELS
    channel_count INTEGER NOT NULL,
    clients       INTEGER NOT NULL,
    connections   INTEGER NOT NULL,
    rejected      INTEGER NOT NULL,
    messages      INTEGER NOT NULL,
    first_ts      INTEGER NOT NULL,
    last_ts       INTEGER NOT NULL
) WITHOUT ROWID;
-- Order of the list (connections descending, then key).
CREATE INDEX mq_queue_managers_order ON mq_queue_managers (connections DESC, qkey);

-- One row per named object of a queue manager, over its connections.
CREATE TABLE mq_queues (
    object_qmgr   TEXT NOT NULL,
    object_name   TEXT NOT NULL,
    object_type   INTEGER,
    connections   INTEGER NOT NULL,
    applications  TEXT NOT NULL,      -- JSON array, sorted, at most MAX_QUEUE_APPLICATIONS
    opens         INTEGER NOT NULL,
    puts          INTEGER NOT NULL,
    gets          INTEGER NOT NULL,
    put_bytes     INTEGER NOT NULL,
    get_bytes     INTEGER NOT NULL,
    failures      INTEGER NOT NULL,
    formats       TEXT NOT NULL,      -- JSON [format, count], most frequent first, at most 8
    first_ts      INTEGER NOT NULL,
    last_ts       INTEGER NOT NULL,
    PRIMARY KEY (object_qmgr, object_name)
) WITHOUT ROWID;
