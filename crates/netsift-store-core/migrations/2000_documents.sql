-- Documents view (task P5.11, docs/specs/documents.md, ADR-039). Range 2000-2099 is reserved for
-- documents. Format, category and name mismatch of every extracted object, decided by the
-- end-of-import step `objects` (version 2) from bounded reads of its blob: NULL until then.
-- Categories: image, document, archive, executable, text, media, other.

ALTER TABLE objects ADD COLUMN format TEXT;                         -- pdf, docx, exe, bin...
ALTER TABLE objects ADD COLUMN category TEXT;
ALTER TABLE objects ADD COLUMN mismatch INTEGER NOT NULL DEFAULT 0; -- name and content disagree

-- Filters of the Documents view, keyset on the order of appearance.
CREATE INDEX objects_category ON objects (category, id);
CREATE INDEX objects_format ON objects (format, id);
CREATE INDEX objects_source ON objects (source, id);
-- Keyset orders restricted to the documents (images usually outnumber them): the condition is
-- written the same way by the queries of the view, so the planner can use these.
CREATE INDEX objects_documents ON objects (id) WHERE mime NOT LIKE 'image/%';
CREATE INDEX objects_documents_size ON objects (size, id) WHERE mime NOT LIKE 'image/%';

-- What the Documents view lists (and the overview counts): every object but images.
CREATE VIEW documents AS SELECT * FROM objects WHERE mime NOT LIKE 'image/%';
