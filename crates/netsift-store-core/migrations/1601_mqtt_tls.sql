-- TLS sessions of MQTT (range 1600-1699, owner: mqtt): server port 8883 (IANA `secure-mqtt`), or
-- ALPN `mqtt` / `x-amzn-mqtt-ca` selected or offered (`alpn_offered` is a JSON array of strings).
-- Nothing is copied or computed at import: the MQTT view reads `tls_sessions` through this
-- partial index, whose expression its query repeats word for word, so that sessions imported
-- before this migration are listed too (ADR-013).
CREATE INDEX tls_sessions_mqtt ON tls_sessions (ts, id)
    WHERE server_port = 8883 OR alpn IN ('mqtt', 'x-amzn-mqtt-ca')
       OR instr(alpn_offered, '"mqtt"') > 0 OR instr(alpn_offered, '"x-amzn-mqtt-ca"') > 0;
