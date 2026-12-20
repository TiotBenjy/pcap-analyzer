-- Whether the classification of an object read its blob (range 3300-3399, owner: objects, P7.2).
-- 0: the blob was missing or unreadable when the end-of-import step `objects` classified the row,
-- from its type and name alone; the next run of the step classifies it again once the blob is
-- there. 1 (default, also for the rows of sessions imported before this migration): nothing to
-- redo.
ALTER TABLE objects ADD COLUMN content_read INTEGER NOT NULL DEFAULT 1 CHECK (content_read IN (0, 1));
-- The few rows classified without their blob, found without reading the table.
CREATE INDEX objects_content_unread ON objects (id) WHERE content_read = 0;
