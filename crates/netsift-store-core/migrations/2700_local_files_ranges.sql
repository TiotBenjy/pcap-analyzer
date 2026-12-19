-- Queries of the files and local views on the forged worst cases and under a time range (task
-- P6.6a, docs/PERFORMANCE.md). Range 2700-2799 is reserved for local_files_ranges. Indexes only.
-- Every index below keeps its name when it replaces one: an import or an append interrupted
-- before its step `indexes` creates the recorded definitions that do not exist yet (ADR-023), so
-- the former definitions are skipped.

-- ARP. A flood of spoofed bindings (one row per (IP, MAC) couple, docs/perf/arp.md) is read by
-- covering indexes only: the page in order of first activity filters its span, address and MAC
-- address in the index, the figures and the conflicts group the bindings per address without
-- reading them, and the most active couples of the session are the first entries of an index.
DROP INDEX IF EXISTS arp_bindings_first_ts;
CREATE INDEX arp_bindings_first_ts ON arp_bindings (first_ts, last_ts, ip, mac);
CREATE INDEX arp_bindings_ip_span ON arp_bindings (ip, first_ts, last_ts);
DROP INDEX IF EXISTS arp_bindings_mac;
CREATE INDEX arp_bindings_mac ON arp_bindings (mac, ip, first_ts, last_ts);
CREATE INDEX arp_bindings_top ON arp_bindings (messages DESC, ip, mac);

-- Ethernet. `eth_macs` is WITHOUT ROWID: reading a row is a search by address, seconds over a flood
-- of random addresses (docs/perf/ethernet.md). The index of each sort key of the address list holds
-- the address right after the key (exact keyset order) and every column that the class, vendor,
-- search and range filters test, so that a page walks it without reading rows, and the counts read
-- it whole. The addresses of a registered prefix (searched by vendor name from the pairs) and the
-- tagged rows (VLAN filter) have their own partial indexes.
DROP INDEX IF EXISTS eth_macs_frames;
CREATE INDEX eth_macs_frames
    ON eth_macs (frames_total, mac, kind, local, vendor, first_ts, last_ts);
DROP INDEX IF EXISTS eth_macs_bytes;
CREATE INDEX eth_macs_bytes ON eth_macs (bytes_total, mac, kind, local, vendor, first_ts, last_ts);
DROP INDEX IF EXISTS eth_macs_first_ts;
CREATE INDEX eth_macs_first_ts ON eth_macs (first_ts, mac, last_ts, kind, local, vendor);
DROP INDEX IF EXISTS eth_macs_last_ts;
CREATE INDEX eth_macs_last_ts ON eth_macs (last_ts, mac, first_ts, kind, local, vendor);
CREATE INDEX eth_macs_named ON eth_macs (vendor) WHERE vendor IS NOT NULL;
CREATE INDEX eth_macs_tagged ON eth_macs (first_ts) WHERE vlans <> '[]';
CREATE INDEX eth_pairs_tagged ON eth_pairs (first_ts) WHERE vlans <> '[]';

-- FTP. Statistics of the sessions without reading them: the counters from the span index, the
-- distinct servers, clients and user names each from an index grouped in its order (1 M sessions of
-- a distributed password guessing, docs/perf/ftp.md). The server and client indexes also serve the
-- section « Files » of a host page (count, peers, first and last time), which read every session.
DROP INDEX IF EXISTS ftp_sessions_span;
CREATE INDEX ftp_sessions_span ON ftp_sessions (first_ts, last_ts, login, tls);
CREATE INDEX ftp_sessions_client ON ftp_sessions (client_ip, first_ts, last_ts, server_ip);
CREATE INDEX ftp_sessions_server ON ftp_sessions (server_ip, first_ts, last_ts, client_ip);
CREATE INDEX ftp_sessions_user ON ftp_sessions (username, first_ts, last_ts);

-- SMB and extracted objects, by address: section « Files » of a host page (P5.12 read every SMB
-- session, announcement and object for each host page, docs/perf/hosts.md).
CREATE INDEX smb_sessions_client ON smb_sessions (client_ip, first_ts, last_ts, server_ip);
DROP INDEX IF EXISTS smb_sessions_server_ip;
CREATE INDEX smb_sessions_server_ip ON smb_sessions (server_ip, first_ts, last_ts, client_ip);
CREATE INDEX smb_announces_src ON smb_announces (src_ip, first_ts, last_ts, dst_name, announce_count);
CREATE INDEX objects_client ON objects (client_ip, first_ts, last_ts, mime, size);
CREATE INDEX objects_server ON objects (server_ip, first_ts, last_ts, mime, size);

-- Statistics of Pictures and Documents (docs/perf/documents.md): the figures per type, category,
-- format and origin, then the hosts, grouped in the order of covering indexes without reading the
-- objects; the digest ends each of them, for the objects of a wide range.
CREATE INDEX objects_stats
    ON objects (mime, category, format, source, size, occurrences, mismatch, sha256);
DROP INDEX IF EXISTS objects_host;
CREATE INDEX objects_host ON objects (host, id, mime, sha256);
