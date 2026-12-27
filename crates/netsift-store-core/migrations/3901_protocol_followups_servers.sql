-- DHCPv6 and NTP broadcasts in the Servers view (task P7.8, range 3900-3999).
--
-- DHCPv6 messages (RFC 8415) go to `dhcp_messages`, like DHCPv4: `op` 2 for a server message
-- (ADVERTISE, REPLY, RECONFIGURE, relayed or not), `msg_type` the lower-case label (`solicit`,
-- `advertise`, `request`, `reply`, `information-request`...), `xid` the 24-bit transaction id,
-- `client_mac` the Ethernet address of a DUID-LLT or DUID-LL, `yiaddr` the first `IA_NA` address,
-- `giaddr` the link address of the outermost relay, `lease_s` its valid lifetime, `hostname` the
-- client FQDN (option 39), `dns_servers` option 23. A DHCPv6 server has no identifier option 54:
-- `server_ip` is the sender. The columns below are NULL for DHCPv4.
-- reanalyze: dhcpv6_ntp
ALTER TABLE dhcp_messages ADD COLUMN client_duid TEXT;  -- hexadecimal
ALTER TABLE dhcp_messages ADD COLUMN server_duid TEXT;  -- hexadecimal
ALTER TABLE dhcp_messages ADD COLUMN prefix TEXT;       -- first delegated prefix (`IA_PD`), 2001:db8::/56

-- NTP broadcasts (mode 5, to a broadcast or multicast address) are folded with the responses:
-- `client_ip` is then the destination address, `broadcast` 1.
ALTER TABLE ntp_responses ADD COLUMN broadcast INTEGER NOT NULL DEFAULT 0 CHECK (broadcast IN (0, 1));

-- Evidence and roles of 3700 and 2800 with the DHCPv6 server messages (`dhcp_advertise`,
-- `dhcp_reply`; as for DHCPv4, the relay leg of a relayed reply is dropped from the evidence when
-- the server leg was captured, and the relay stays in the roles) and the NTP broadcasts (`ntp_broadcast`); the signals of 2800 stay DHCPv4 only
-- (no server identifier in DHCPv6, and a client without a link-layer DUID has no MAC to pair
-- the transactions of competing servers). The step `servers` takes version 5.
DROP VIEW server_evidence_source;
DROP VIEW server_roles_source;

CREATE VIEW server_evidence_source (role, ip, kind, count, clients, first_ts, last_ts, example) AS
WITH srv AS (
    -- SRV answers that locate LDAP, global catalog and Kerberos services: owner and target
    -- (the last word of the value `priority weight port target`).
    SELECT owner, lower(substr(v, length(rtrim(v, replace(v, ' ', ''))) + 1)) AS target, ts
    FROM (SELECT lower(json_extract(a.value, '$.n')) AS owner, json_extract(a.value, '$.v') AS v,
                 m.ts + coalesce(m.latency_ns, 0) AS ts
          FROM dns_messages m, json_each(m.answers) a
          WHERE m.qtype = 'SRV' AND m.has_response = 1 AND json_extract(a.value, '$.t') = 'SRV')
    WHERE owner LIKE '\_ldap.\_tcp.%' ESCAPE '\' OR owner LIKE '\_gc.\_tcp.%' ESCAPE '\'
       OR owner LIKE '\_kerberos.\_tcp.%' ESCAPE '\' OR owner LIKE '\_kerberos.\_udp.%' ESCAPE '\'
),
named AS (
    -- Hosts whose learned names include an SRV target.
    SELECT h.ip, lower(n.value) AS name
    FROM hosts h, json_each(h.names) n
    WHERE h.names <> '[]' AND lower(n.value) IN (SELECT target FROM srv)
)
-- DNS: unicast DNS responses sent (the responder of a query, else its destination).
SELECT 'dns', coalesce(responder_ip, server_ip), 'dns_response', count(*),
       count(DISTINCT client_ip), min(ts + coalesce(latency_ns, 0)),
       max(ts + coalesce(latency_ns, 0)), NULL
FROM dns_messages
WHERE proto = 'dns' AND has_response = 1
GROUP BY coalesce(responder_ip, server_ip)
UNION ALL
-- Services of the roles seen answering on their well-known ports (open_ports), with the flows
-- that reached them.
SELECT CASE o.port WHEN 53 THEN 'dns' WHEN 67 THEN 'dhcp' WHEN 88 THEN 'kerberos'
                   WHEN 123 THEN 'ntp' WHEN 139 THEN 'smb' WHEN 445 THEN 'smb'
                   WHEN 1414 THEN 'ibm_mq' WHEN 1883 THEN 'mqtt' WHEN 8883 THEN 'mqtt'
                   ELSE 'ldap' END,
       o.ip, 'open_port', coalesce(f.flows, 0), coalesce(f.clients, 0), o.first_ts, o.last_ts,
       o.port || '/' || CASE o.transport WHEN 6 THEN 'tcp' WHEN 17 THEN 'udp'
                                         ELSE o.transport END
FROM open_ports o
LEFT JOIN (
    -- `+`: not by `flows_dst_port` (one lookup per flow of these ports); by `flows_service` in
    -- group order when it exists, else one scan of `flows`.
    SELECT dst_ip, dst_port, transport, count(*) AS flows, count(DISTINCT src_ip) AS clients
    FROM flows
    WHERE +dst_port IN (53, 67, 88, 123, 139, 389, 445, 636, 3268, 3269, 1414, 1883, 8883)
    GROUP BY dst_ip, dst_port, transport
) f ON f.dst_ip = o.ip AND f.dst_port = o.port AND f.transport = o.transport
WHERE o.port IN (53, 67, 88, 123, 139, 389, 445, 636, 3268, 3269)
   OR (o.port IN (1414, 1883, 8883) AND o.transport = 6)
UNION ALL
-- DHCP: OFFER, ACK and NAK sent, DHCPv6 ADVERTISE and REPLY (3901); the example is the address of
-- the latest one. A relayed reply seen on both legs (server -> relay, then relay -> client, sent
-- from giaddr) counts once: the relay leg is dropped when the server leg of the same transaction
-- was captured.
SELECT 'dhcp', d.server_ip, 'dhcp_' || d.msg_type, count(*), count(DISTINCT d.client_mac),
       min(d.ts), max(d.ts),
       (SELECT x.yiaddr FROM dhcp_messages x
        WHERE x.op = 2 AND x.msg_type = d.msg_type AND x.server_ip = d.server_ip
        ORDER BY x.ts DESC, x.yiaddr DESC LIMIT 1)
FROM dhcp_messages d
WHERE d.op = 2 AND d.msg_type IN ('offer', 'ack', 'nak', 'advertise', 'reply')
  AND NOT (d.src_ip IS d.giaddr AND EXISTS (
      SELECT 1 FROM dhcp_messages s
      WHERE s.xid = d.xid AND s.client_mac IS d.client_mac AND s.op = 2
        AND s.msg_type = d.msg_type AND s.src_ip IS NOT d.giaddr))
  -- DHCPv6: the relay leg (relay -> client, no relay link) of a reply whose relayed leg (server ->
  -- relay, in a RELAY-REPL) was captured.
  AND NOT (d.giaddr IS NULL AND d.client_duid IS NOT NULL AND EXISTS (
      SELECT 1 FROM dhcp_messages s
      WHERE s.xid = d.xid AND s.client_mac IS d.client_mac AND s.op = 2
        AND s.msg_type = d.msg_type AND s.client_duid = d.client_duid
        AND s.giaddr IS NOT NULL))
GROUP BY d.server_ip, d.msg_type
UNION ALL
-- LDAP and Kerberos located by DNS SRV records (target name learned by a host).
SELECT CASE WHEN s.owner LIKE '\_kerberos.%' ESCAPE '\' THEN 'kerberos' ELSE 'ldap' END,
       n.ip, 'dns_srv', count(*), NULL, min(s.ts), max(s.ts), min(s.owner)
FROM srv s JOIN named n ON n.name = s.target
GROUP BY 1, n.ip
UNION ALL
-- NTP: server responses (mode 4), and broadcasts (mode 5, 3901: no client counted); the example is
-- the reference of the latest one.
SELECT 'ntp', t.server_ip, CASE t.broadcast WHEN 1 THEN 'ntp_broadcast' ELSE 'ntp_response' END,
       sum(t.responses), CASE t.broadcast WHEN 1 THEN NULL ELSE count(*) END, min(t.first_ts),
       max(t.last_ts),
       (SELECT 'stratum ' || x.stratum || coalesce(nullif(', ' || x.reference, ', '), '')
        FROM ntp_responses x WHERE x.server_ip = t.server_ip AND x.broadcast = t.broadcast
        ORDER BY x.last_ts DESC, x.stratum DESC, x.reference DESC LIMIT 1)
FROM ntp_responses t
GROUP BY t.server_ip, t.broadcast
UNION ALL
-- Kerberos: KDC replies; the example is the realm of the latest one.
SELECT 'kerberos', k.server_ip, 'kdc_' || k.kind, sum(k.replies), count(*), min(k.first_ts),
       max(k.last_ts),
       (SELECT x.realm FROM kerberos_replies x
        WHERE x.server_ip = k.server_ip AND x.kind = k.kind AND x.realm IS NOT NULL
        ORDER BY x.last_ts DESC, x.realm DESC LIMIT 1)
FROM kerberos_replies k
GROUP BY k.server_ip, k.kind
UNION ALL
-- SMB: sessions served (example: highest dialect label).
SELECT 'smb', server_ip, 'smb_session', count(*), count(DISTINCT client_ip), min(first_ts),
       max(last_ts), max(dialect)
FROM smb_sessions
GROUP BY server_ip
UNION ALL
-- SMB: browser announcements of the server service, domain controllers apart
-- (SV_TYPE_SERVER 0x2, SV_TYPE_DOMAIN_CTRL 0x8, SV_TYPE_DOMAIN_BAKCTRL 0x10).
SELECT 'smb', src_ip, CASE WHEN server_type & 24 <> 0 THEN 'browser_dc' ELSE 'browser_server' END,
       sum(announce_count), NULL, min(first_ts), max(last_ts), min(server_name)
FROM smb_announces
WHERE server_type & 26 <> 0
GROUP BY src_ip, 3
UNION ALL
-- HTTP: responses sent.
SELECT 'http', server_ip, 'http_response', count(*), count(DISTINCT client_ip), min(resp_ts),
       max(resp_ts), NULL
FROM http_transactions
WHERE resp_ts IS NOT NULL
GROUP BY server_ip
UNION ALL
-- MQTT: connections where the broker sent MQTT packets (WebSocket included); the example is the
-- software announced on `$SYS/broker/version` (latest), else the port and transport of the
-- latest connection (`1883/tcp`, `8080/ws`).
SELECT 'mqtt', m.server_ip, 'mqtt_connection', count(*), count(DISTINCT m.client_ip),
       min(m.first_ts), max(m.last_ts),
       (SELECT coalesce(x.broker_software, x.server_port || '/' || x.transport)
        FROM mqtt_connections x
        WHERE x.server_ip = m.server_ip AND x.packets_s2c > 0
        ORDER BY x.broker_software IS NULL, x.last_ts DESC, 1 DESC LIMIT 1)
FROM mqtt_connections m
WHERE m.packets_s2c > 0
GROUP BY m.server_ip
UNION ALL
-- IBM MQ: connections where the queue manager answered (its initial data, an MQCONN reply or
-- messages returned); the example is the name of the queue manager of the latest one.
SELECT 'ibm_mq', q.server_ip, 'mq_connection', count(*), count(DISTINCT q.client_ip),
       min(q.first_ts), max(q.last_ts),
       (SELECT coalesce(x.qmgr, x.qmgr_requested) FROM mq_connections x
        WHERE x.server_ip = q.server_ip AND coalesce(x.qmgr, x.qmgr_requested) IS NOT NULL
          AND (x.qmgr IS NOT NULL OR x.server_product IS NOT NULL OR x.conn_rc IS NOT NULL
               OR x.gets > 0)
        ORDER BY x.last_ts DESC, 1 DESC LIMIT 1)
FROM mq_connections q
WHERE q.qmgr IS NOT NULL OR q.server_product IS NOT NULL OR q.conn_rc IS NOT NULL OR q.gets > 0
GROUP BY q.server_ip;

CREATE VIEW server_roles_source (role, ip) AS
WITH srv AS (
    SELECT owner, lower(substr(v, length(rtrim(v, replace(v, ' ', ''))) + 1)) AS target
    FROM (SELECT lower(json_extract(a.value, '$.n')) AS owner, json_extract(a.value, '$.v') AS v
          FROM dns_messages m, json_each(m.answers) a
          WHERE m.qtype = 'SRV' AND m.has_response = 1 AND json_extract(a.value, '$.t') = 'SRV')
    WHERE owner LIKE '\_ldap.\_tcp.%' ESCAPE '\' OR owner LIKE '\_gc.\_tcp.%' ESCAPE '\'
       OR owner LIKE '\_kerberos.\_tcp.%' ESCAPE '\' OR owner LIKE '\_kerberos.\_udp.%' ESCAPE '\'
),
named AS (
    SELECT h.ip, lower(n.value) AS name
    FROM hosts h, json_each(h.names) n
    WHERE h.names <> '[]' AND lower(n.value) IN (SELECT target FROM srv)
)
SELECT 'dns', coalesce(responder_ip, server_ip) FROM dns_messages
WHERE proto = 'dns' AND has_response = 1
UNION
SELECT CASE port WHEN 53 THEN 'dns' WHEN 67 THEN 'dhcp' WHEN 88 THEN 'kerberos'
                 WHEN 123 THEN 'ntp' WHEN 139 THEN 'smb' WHEN 445 THEN 'smb'
                 WHEN 1414 THEN 'ibm_mq' WHEN 1883 THEN 'mqtt' WHEN 8883 THEN 'mqtt'
                 ELSE 'ldap' END, ip
FROM open_ports
WHERE port IN (53, 67, 88, 123, 139, 389, 445, 636, 3268, 3269)
   OR (port IN (1414, 1883, 8883) AND transport = 6)
UNION
SELECT 'dhcp', server_ip FROM dhcp_messages
WHERE op = 2 AND msg_type IN ('offer', 'ack', 'nak', 'advertise', 'reply')
UNION
SELECT CASE WHEN s.owner LIKE '\_kerberos.%' ESCAPE '\' THEN 'kerberos' ELSE 'ldap' END, n.ip
FROM srv s JOIN named n ON n.name = s.target
UNION
SELECT 'ntp', server_ip FROM ntp_responses
UNION
SELECT 'kerberos', server_ip FROM kerberos_replies
UNION
SELECT 'smb', server_ip FROM smb_sessions
UNION
SELECT 'smb', src_ip FROM smb_announces WHERE server_type & 26 <> 0
UNION
SELECT 'http', server_ip FROM http_transactions WHERE resp_ts IS NOT NULL
UNION
SELECT 'mqtt', server_ip FROM mqtt_connections WHERE packets_s2c > 0
UNION
SELECT 'ibm_mq', server_ip FROM mq_connections
WHERE qmgr IS NOT NULL OR server_product IS NOT NULL OR conn_rc IS NOT NULL OR gets > 0;
