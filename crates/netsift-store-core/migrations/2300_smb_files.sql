-- Files read and written over SMB2/3 (task P5.25, docs/specs/smb.md, ADR-042). Range 2300-2399 is
-- reserved for smb_files.
-- One row per direction of an open file that carried data (or saw a refused write), written once
-- by the shard of its connection: (flow_id, seq) is unique, seq = 2 * order of the CREATE on the
-- connection + 1 for the write side. A complete file (every byte from 0 to its size) is stored
-- as an object (sha256, mime) and listed by the `objects` step with source = 'smb'.
-- Status: complete, partial (bytes missing), too_large (over 64 MiB), memory (shared budget spent
-- or too many holes), failed (write refused by the server).
-- reanalyze: smb_files
CREATE TABLE smb_files (
    id          INTEGER PRIMARY KEY,                  -- tie-breaker only
    flow_id     INTEGER NOT NULL,                     -- flows.id of the SMB connection
    seq         INTEGER NOT NULL,
    ts          INTEGER NOT NULL,                     -- first data of this direction
    end_ts      INTEGER NOT NULL,                     -- last data, or the close when later
    client_ip   TEXT NOT NULL,
    client_port INTEGER NOT NULL DEFAULT 0,
    server_ip   TEXT NOT NULL,
    server_port INTEGER NOT NULL DEFAULT 0,
    share       TEXT,                                 -- \\server\share of the tree, when seen
    path        TEXT NOT NULL,                        -- relative to the share
    direction   TEXT NOT NULL CHECK (direction IN ('read', 'write')),
    size        INTEGER,                              -- size the content is checked against
    bytes       INTEGER NOT NULL DEFAULT 0,           -- data bytes carried
    status      TEXT NOT NULL
                CHECK (status IN ('complete', 'partial', 'too_large', 'memory', 'failed')),
    closed      INTEGER NOT NULL DEFAULT 0,
    sha256      TEXT,                                 -- stored content (objects)
    mime        TEXT,
    UNIQUE (flow_id, seq)
);
-- Point range of the counters and of the objects of a range (Pictures, Documents).
CREATE INDEX smb_files_ts ON smb_files (ts);
CREATE INDEX smb_files_sha256 ON smb_files (sha256, ts);

-- SMB3 encrypted messages (transform header) seen on a connection: never decrypted.
ALTER TABLE smb_sessions ADD COLUMN encrypted INTEGER NOT NULL DEFAULT 0;
