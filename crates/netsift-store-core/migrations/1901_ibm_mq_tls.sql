-- IBM MQ channel of a TLS session (range 1900-1999, owner: ibm_mq): the channel name decoded from
-- a server name `<mapped name>.chl.mq.ibm.com`, filled at import by the TLS analyzer (NULL for
-- another name and for sessions imported before this migration, ADR-013). The partial index serves
-- the sessions of the IBM MQ view (port 1414 or channel announced by SNI) without scanning
-- `tls_sessions`.
-- reanalyze: ibm_mq_tls
ALTER TABLE tls_sessions ADD COLUMN mq_channel TEXT;
CREATE INDEX tls_sessions_ibm_mq ON tls_sessions (ts, id) WHERE server_port = 1414 OR mq_channel IS NOT NULL;
