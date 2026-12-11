-- Queries of the web and traffic views under a time range (task P6.6b, docs/PERFORMANCE.md).
-- Range 2600-2699 is reserved for range_queries. Indexes, plus the time of a TLS session on the
-- links to its certificates. Every index below keeps its name when it replaces one: an import or
-- an append interrupted before its step `indexes` creates the recorded definitions that do not
-- exist yet (ADR-023), so the former definitions are skipped.

-- DNS. `is_error` is a VIRTUAL generated column: SQLite never counts an index as covering for a
-- query that reads such a column, even an index that holds it, so the statistics and the pairs of
-- a range read every row behind `dns_messages_proto_error` and `dns_messages_pair_cover` (1.3 s for
-- /dns/servers over six days on the bench). The indexes hold `rcode` instead, which the queries
-- test (`is_error` is `rcode IS NOT NULL AND rcode <> 'NOERROR'`).
-- Statistics of the view in one pass: totals, protocols, outcomes, query types and the answered
-- transactions with a response time, per protocol, outcome, type and side.
DROP INDEX IF EXISTS dns_messages_proto_error;
CREATE INDEX dns_messages_proto_error
    ON dns_messages (proto, rcode, qtype, has_query, has_response, ts, latency_ns);
-- Messages, errors and names of each pair over a range (pairs and servers regrouped).
-- `dns_messages_pair_ts` stays for the list of a pair (keyset order `(ts, id)`).
DROP INDEX IF EXISTS dns_messages_pair_cover;
CREATE INDEX dns_messages_pair_cover ON dns_messages (pair_id, ts, rcode, qname);

-- TLS. Sessions of a certificate within a range, by index (list of certificates, statistics):
-- the time of the session is copied on its links, written with them by the store from now on.
ALTER TABLE tls_session_certificates ADD COLUMN ts INTEGER;
UPDATE tls_session_certificates
SET ts = (SELECT s.ts FROM tls_sessions s WHERE s.id = tls_session_certificates.session_id);
DROP INDEX IF EXISTS tls_session_certificates_sha256;
CREATE INDEX tls_session_certificates_sha256 ON tls_session_certificates (sha256, ts);

-- Host page (P5.12): HTTP transactions and TLS sessions of one host, client or server side,
-- covering (count, peers, first and last time, names), over the session or a range. A server
-- side had no index (the server index of the roles is partial) and read every transaction. On the
-- server side the names, then the clients, come in the order of the index: the names served are
-- grouped and the distinct clients counted without sorting the records of a busy server (190 ms
-- for 200 000 transactions, docs/perf/hosts.md).
DROP INDEX IF EXISTS http_transactions_client;
CREATE INDEX http_transactions_client ON http_transactions (client_ip, ts, server_ip, host);
CREATE INDEX http_transactions_server_host
    ON http_transactions (server_ip, host, client_ip, ts);
DROP INDEX IF EXISTS tls_sessions_client;
CREATE INDEX tls_sessions_client ON tls_sessions (client_ip, ts, server_ip, sni);
DROP INDEX IF EXISTS tls_sessions_server_ip;
CREATE INDEX tls_sessions_server_ip ON tls_sessions (server_ip, sni, client_ip, ts);

-- Overview of a range: pictures and documents of the transactions of the range. Only the
-- transactions with a stored body, by time, with the columns tested (the time index read every
-- transaction of the range, 185 ms each over six days on the bench).
CREATE INDEX http_transactions_bodies ON http_transactions (ts, resp_sha256, resp_mime_magic)
    WHERE resp_sha256 IS NOT NULL;

-- Credentials of a range (overlap of `first_ts`, `last_ts`): keyset order of the list and counts
-- per state and protocol, covering the overlap test (each entry was read for its `last_ts`).
DROP INDEX IF EXISTS credentials_first_ts;
CREATE INDEX credentials_first_ts ON credentials (first_ts, id, last_ts);
DROP INDEX IF EXISTS credentials_protocol;
CREATE INDEX credentials_protocol ON credentials (protocol, first_ts, last_ts);
DROP INDEX IF EXISTS credentials_state;
CREATE INDEX credentials_state ON credentials (secret_state, first_ts, last_ts);
