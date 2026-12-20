-- Compression of each chunk file, detected from its content (range 3400-3499, owner: chunk_codec,
-- ADR-059): `none`, `gzip`, `zstd` or `lz4`, filled at import by the engine. NULL for a file that was
-- not recognized as a capture.
ALTER TABLE chunks ADD COLUMN codec TEXT CHECK (codec IN ('none', 'gzip', 'zstd', 'lz4'));

-- Sessions imported before this migration only know whether a chunk was compressed: a plain chunk
-- is `none`; a compressed one takes the codec of its name suffix, which is what the Sources tab
-- showed until now (LIKE is case-insensitive for ASCII). A compressed chunk whose name has no known
-- suffix stays NULL (codec unknown) until the session is imported again.
UPDATE chunks SET codec = 'none' WHERE compressed = 0 AND format IS NOT NULL;
UPDATE chunks SET codec = 'gzip' WHERE compressed = 1 AND path LIKE '%.gz';
UPDATE chunks SET codec = 'zstd' WHERE compressed = 1 AND path LIKE '%.zst';
UPDATE chunks SET codec = 'lz4' WHERE compressed = 1 AND path LIKE '%.lz4';
