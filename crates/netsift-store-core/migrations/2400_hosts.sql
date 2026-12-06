-- Hosts view (task P5.12, docs/specs/hosts.md, ADR-043). Range 2400-2499 is reserved for hosts.
-- No table: the host page reads the tables of every group by address. Indexes only.

-- Flows of one host, initiated or received, with what its time series reads (covering): the
-- volume per direction over time, under a time range too. They replace the indexes on the
-- address alone (prefixes of these).
DROP INDEX IF EXISTS flows_src_ip;
DROP INDEX IF EXISTS flows_dst_ip;
CREATE INDEX flows_host_src ON flows (src_ip, first_ts, last_ts, bytes_fwd, bytes_rev);
CREATE INDEX flows_host_dst ON flows (dst_ip, first_ts, last_ts, bytes_fwd, bytes_rev);

-- HTTP transactions and TLS sessions of one client (the server sides have their index).
CREATE INDEX http_transactions_client ON http_transactions (client_ip, ts);
CREATE INDEX tls_sessions_client ON tls_sessions (client_ip, ts);

-- DNS queries of one client (covering, queries only): count, distinct names and servers, errors,
-- names asked the most, over the session or a range, without reading the rows.
CREATE INDEX dns_messages_client ON dns_messages (client_ip, ts, qname, qtype, rcode, server_ip)
    WHERE has_query = 1;

-- An import or an append interrupted before its step `indexes` keeps the definitions of the indexes it
-- dropped (ADR-023, ADR-040): the former indexes of the flows must not come back with them.
UPDATE meta
SET value = (SELECT json_group_array(json(e.value)) FROM json_each(meta.value) e
             WHERE json_extract(e.value, '$[0]') NOT IN ('flows_src_ip', 'flows_dst_ip'))
WHERE key = 'import.deferred_indexes';
