-- Protocol follow-ups (range 3900-3999, owner: protocol_followups, task P7.8).
--
-- TLS sessions: a flow may carry several sessions, and DTLS sessions come from UDP flows. The
-- session id stays the flow id for the first session of a flow; a later one takes the index of
-- the frame that started its handshake (unique, ADR-022). `flow_id` is the flow, NULL for the
-- sessions imported before this migration (their id is their flow). `transport` is `udp` for
-- DTLS. Sessions imported before keep `tcp` (they were all TCP).
-- reanalyze: tls_sessions
ALTER TABLE tls_sessions ADD COLUMN flow_id INTEGER;
ALTER TABLE tls_sessions ADD COLUMN transport TEXT NOT NULL DEFAULT 'tcp'
    CHECK (transport IN ('tcp', 'udp'));
