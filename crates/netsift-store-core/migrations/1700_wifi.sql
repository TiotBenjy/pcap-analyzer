-- Wi-Fi analyzer (IEEE 802.11 inventory). Range 1700-1799 is reserved for wifi (see schema.rs).
-- Conventions of 0001_core.sql: *_ts in nanoseconds. MAC addresses are lower-case text
-- `aa:bb:cc:dd:ee:ff`. Every table is folded (additive upserts, see wifi.rs), never one row per
-- frame; counters are those of the session (docs/specs/wifi.md, time filter). SSIDs are stored as
-- raw bytes (BLOB): a byte string that is not valid UTF-8, or that carries bidi / invisible
-- characters, is sanitized by the UI (P6.1), never here.

-- Access points, by BSSID (beacons and probe responses).
CREATE TABLE wifi_access_points (
    bssid           TEXT PRIMARY KEY NOT NULL,
    vendor          TEXT,                           -- IEEE organization of the BSSID prefix
    ssid            BLOB,                           -- raw SSID bytes; NULL when never named
    channel         INTEGER,                        -- DS Parameter Set channel
    encryption      INTEGER NOT NULL DEFAULT 0,     -- rank: 0 open, 1 wep, 2 wpa, 3 wpa2, 4 wpa3
    beacons         INTEGER NOT NULL DEFAULT 0,
    probe_responses INTEGER NOT NULL DEFAULT 0,
    first_ts        INTEGER NOT NULL,
    last_ts         INTEGER NOT NULL,
    frames_total    INTEGER GENERATED ALWAYS AS (beacons + probe_responses) VIRTUAL
) WITHOUT ROWID;
-- Sort keys of the access point list (keyset: sort value, then bssid).
CREATE INDEX wifi_access_points_frames ON wifi_access_points (frames_total);
CREATE INDEX wifi_access_points_first_ts ON wifi_access_points (first_ts, last_ts);
CREATE INDEX wifi_access_points_last_ts ON wifi_access_points (last_ts);
CREATE INDEX wifi_access_points_channel ON wifi_access_points (channel);
CREATE INDEX wifi_access_points_encryption ON wifi_access_points (encryption);

-- Probe requests, by station and SSID searched for (empty SSID = wildcard probe).
CREATE TABLE wifi_probe_requests (
    id       INTEGER PRIMARY KEY,
    station  TEXT NOT NULL,
    vendor   TEXT,
    ssid     BLOB NOT NULL,                         -- raw SSID bytes, may be empty (wildcard)
    count    INTEGER NOT NULL DEFAULT 0,
    first_ts INTEGER NOT NULL,
    last_ts  INTEGER NOT NULL,
    -- Unique text key of (station, ssid), tie-breaker of the pages: it does not depend on the
    -- insertion order (row ids do, and so on the number of flow shards).
    pair_key TEXT GENERATED ALWAYS AS (station || '>' || hex(ssid)) VIRTUAL,
    UNIQUE (station, ssid)
);
-- Sort keys of the probe request list (keyset: sort value, then pair_key).
CREATE INDEX wifi_probe_requests_count ON wifi_probe_requests (count, pair_key);
CREATE INDEX wifi_probe_requests_first_ts ON wifi_probe_requests (first_ts, pair_key);
CREATE INDEX wifi_probe_requests_last_ts ON wifi_probe_requests (last_ts, pair_key);
CREATE INDEX wifi_probe_requests_station ON wifi_probe_requests (station);

-- Senders of frames addressed to a broadcast or multicast receiver, by source MAC.
CREATE TABLE wifi_broadcast (
    mac      TEXT PRIMARY KEY NOT NULL,
    vendor   TEXT,
    frames   INTEGER NOT NULL DEFAULT 0,
    first_ts INTEGER NOT NULL,
    last_ts  INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX wifi_broadcast_frames ON wifi_broadcast (frames);
CREATE INDEX wifi_broadcast_first_ts ON wifi_broadcast (first_ts, last_ts);
CREATE INDEX wifi_broadcast_last_ts ON wifi_broadcast (last_ts);

-- Direct station-to-station data frames, by (source, destination).
CREATE TABLE wifi_client_links (
    id         INTEGER PRIMARY KEY,
    src_mac    TEXT NOT NULL,
    dst_mac    TEXT NOT NULL,
    src_vendor TEXT,
    dst_vendor TEXT,
    frames     INTEGER NOT NULL DEFAULT 0,
    first_ts   INTEGER NOT NULL,
    last_ts    INTEGER NOT NULL,
    -- Unique text key of (src_mac, dst_mac), tie-breaker of the pages (see wifi_probe_requests).
    pair_key   TEXT GENERATED ALWAYS AS (src_mac || '>' || dst_mac) VIRTUAL,
    UNIQUE (src_mac, dst_mac)
);
-- Sort keys of the client link list (keyset: sort value, then pair_key).
CREATE INDEX wifi_client_links_frames ON wifi_client_links (frames, pair_key);
CREATE INDEX wifi_client_links_first_ts ON wifi_client_links (first_ts, pair_key);
CREATE INDEX wifi_client_links_last_ts ON wifi_client_links (last_ts, pair_key);
CREATE INDEX wifi_client_links_dst_mac ON wifi_client_links (dst_mac);
