-- Aggregates of the messaging views (P6.5, `docs/perf/mqtt.md`, `ibm-mq.md`, `sip.md`): tables
-- filled by the end-of-import steps of the messaging analyzers so that their statistics and
-- grouped lists answer without regrouping every row, with or without time range. Range 2500-2599
-- is owned by this migration (`messaging`). Conventions: *_ts and span_* columns are i64
-- nanoseconds since the Unix epoch (UTC).

-- MQTT (step `mqtt` version 2). `seq`: rank, in tree order, of the first topic of the subtree of
-- the node; the topics of a node are the ranks `[seq, seq + topics)`, a topic node has its own
-- rank. 0 on every node until the step runs again (sessions imported before this migration).
ALTER TABLE mqtt_topics ADD COLUMN seq INTEGER NOT NULL DEFAULT 0;
-- The child of a node that holds a rank (the last one starting at or before it).
CREATE INDEX mqtt_topics_seq ON mqtt_topics (parent, seq);

-- One row per row of `mqtt_topic_flows` (topic in the tree, connection known), narrow and keyed
-- by the start of its span so that a time range reads its rows in one walk: `span_first` /
-- `span_last` are the intersection of the span of the row with the span of its connection
-- (a row is in a range when both overlap it: `span_first < to AND span_last >= from`, even when
-- the intersection is empty); `first_ts` / `last_ts` are those of the row.
CREATE TABLE mqtt_topic_spans (
    span_first    INTEGER NOT NULL,
    flow_id       INTEGER NOT NULL,
    dir           INTEGER NOT NULL,                 -- 1: client to broker, 0: broker to client
    seq           INTEGER NOT NULL,                 -- mqtt_topics.seq of the topic
    span_last     INTEGER NOT NULL,
    first_ts      INTEGER NOT NULL,
    last_ts       INTEGER NOT NULL,
    messages      INTEGER NOT NULL,
    payload_bytes INTEGER NOT NULL,
    retained      INTEGER NOT NULL,
    PRIMARY KEY (span_first, flow_id, dir, seq)
) WITHOUT ROWID;
-- Rows longer than an hour, which a range reaches without starting less than an hour before it.
CREATE INDEX mqtt_topic_spans_long ON mqtt_topic_spans (span_last, span_first)
    WHERE span_last - span_first > 3600000000000;
