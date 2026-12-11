-- SIP messages counted by time bucket (P6.5, `docs/perf/sip.md`): counters of `/sip/stats`, filled by
-- the step `sip` (version 2) from `sip_messages`, for the messages with ts >= 0, by minute, hour and day
-- (`width` in seconds, `bucket` = ts / (width * 1 000 000 000)). The statistics read a range as its whole
-- days, then the whole hours and minutes of its sides, and the rest (less than a minute on each side,
-- and the messages before 1970) from `sip_messages`, instead of counting every message of the range.

-- Messages by kind and method.
CREATE TABLE sip_bucket_methods (
    width    INTEGER NOT NULL,
    bucket   INTEGER NOT NULL,
    kind     TEXT NOT NULL,
    method   TEXT,
    messages INTEGER NOT NULL
);
CREATE INDEX sip_bucket_methods_bucket ON sip_bucket_methods (width, bucket, kind, method, messages);

-- Responses by status, with the smallest reason phrase of the bucket.
CREATE TABLE sip_bucket_statuses (
    width    INTEGER NOT NULL,
    bucket   INTEGER NOT NULL,
    status   INTEGER NOT NULL,
    reason   TEXT,
    messages INTEGER NOT NULL
);
CREATE INDEX sip_bucket_statuses_bucket ON sip_bucket_statuses (width, bucket, status, reason, messages);

-- Messages by user agent and scanner tool.
CREATE TABLE sip_bucket_agents (
    width    INTEGER NOT NULL,
    bucket   INTEGER NOT NULL,
    software TEXT NOT NULL,
    scanner  TEXT,
    messages INTEGER NOT NULL
);
CREATE INDEX sip_bucket_agents_bucket ON sip_bucket_agents (width, bucket, software, scanner, messages);

-- Messages of scanners.
CREATE TABLE sip_bucket_scanners (
    width    INTEGER NOT NULL,
    bucket   INTEGER NOT NULL,
    messages INTEGER NOT NULL,
    PRIMARY KEY (width, bucket)
) WITHOUT ROWID;
