-- Upgrade of a text protocol to TLS on the same connection (range 3100-3199, owner: starttls,
-- ADR-056): `STARTTLS` (SMTP, IMAP), `STLS` (POP3) or `AUTH TLS` (FTP) before the handshake of
-- the session, filled at import by the TLS analyzer. NULL for a connection that started with TLS
-- and for sessions imported before this migration (ADR-013).
-- reanalyze: starttls
ALTER TABLE tls_sessions ADD COLUMN starttls TEXT CHECK (starttls IN ('ftp', 'imap', 'pop3', 'smtp'));
