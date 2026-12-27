-- SIP over WebSocket, OAuth 2.0 bearer authentication and exact RTP counts per call (task P7.11,
-- range 4200-4299, ADR-067). The transport of a message may now be `ws` (no constraint to change).
-- reanalyze: sip_auth_rtp

-- Authentication of a message: scheme of its Authorization / Proxy-Authorization (`digest`,
-- `bearer`...), distinct schemes of its challenges (comma separated, sorted), what its bearer token
-- says without the token (JSON: header, jwt, length, cut, unverified claims) and the parameters of
-- its Bearer challenge (JSON: realm, scope, authz_server, error), and the host of the OAuth 2.0 /
-- OIDC provider it names (authz_server, else the issuer of the token). The token itself is a
-- secret: it is only in `credentials` (type `sip-bearer`), never here.
ALTER TABLE sip_messages ADD COLUMN auth_scheme TEXT;
ALTER TABLE sip_messages ADD COLUMN challenge_schemes TEXT;
ALTER TABLE sip_messages ADD COLUMN bearer TEXT;
ALTER TABLE sip_messages ADD COLUMN bearer_challenge TEXT;
ALTER TABLE sip_messages ADD COLUMN provider TEXT;

-- Authentication of a dialog (step `sip`, version 4): `bearer`, `digest` or another scheme of its
-- requests, NULL without any; provider host; JSON of the first bearer token's claims, the first
-- Bearer challenge (or the latest one with an error) and the challenge schemes.
ALTER TABLE sip_dialogs ADD COLUMN auth_scheme TEXT;
ALTER TABLE sip_dialogs ADD COLUMN auth_provider TEXT;
ALTER TABLE sip_dialogs ADD COLUMN auth_info TEXT;

-- RTP runs of the UDP flows (one SSRC without a long silence), written by the `sip` analyzer.
CREATE TABLE sip_rtp_runs (
    id            INTEGER PRIMARY KEY,
    flow_id       INTEGER NOT NULL,
    ssrc          INTEGER NOT NULL,
    payload_type  INTEGER NOT NULL,
    first_ts      INTEGER NOT NULL,
    last_ts       INTEGER NOT NULL,
    packets       INTEGER NOT NULL,
    bytes         INTEGER NOT NULL
);
-- Runs of a flow (step `sip`).
CREATE INDEX sip_rtp_runs_flow ON sip_rtp_runs (flow_id, first_ts);

-- Exact RTP counts of a media (step `sip`, version 4): the runs of its flows given to this
-- dialog; NULL when none of its flows had runs (session imported before, flow not followed or
-- not RTP), the flow counters then being the whole flows.
ALTER TABLE sip_media ADD COLUMN rtp_streams INTEGER;
ALTER TABLE sip_media ADD COLUMN rtp_packets INTEGER;
ALTER TABLE sip_media ADD COLUMN rtp_bytes INTEGER;

-- TLS sessions to the SIP ports of TLS and secure WebSocket (`encrypted_sessions` of
-- `/sip/stats`): its query repeats this expression word for word, so that SQLite uses the index.
CREATE INDEX tls_sessions_sip ON tls_sessions (ts, id) WHERE server_port IN (5061, 7443);
