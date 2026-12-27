-- Secrets kept apart from what the lists show (range 3200-3299, owner: secret_masking, P7.1,
-- ADR-057).
--
-- An MQTT user name that has the shape of a token (JWT, known prefix, long random string:
-- `netsift_analyze_core::credential::token`) is a secret: `mqtt_connections.username` stays NULL,
-- `username_token` is set, and the value goes to `mqtt_username_tokens`, served only by the
-- detail route of a connection (like `mqtt_connect_secrets`), masked by default in the UI. Sessions
-- imported before this migration keep their user names as they were (ADR-013).
-- reanalyze: secret_masking
ALTER TABLE mqtt_connections ADD COLUMN username_token INTEGER NOT NULL DEFAULT 0
    CHECK (username_token IN (0, 1));

CREATE TABLE mqtt_username_tokens (
    flow_id INTEGER PRIMARY KEY,                    -- mqtt_connections.flow_id
    token   TEXT NOT NULL
);
