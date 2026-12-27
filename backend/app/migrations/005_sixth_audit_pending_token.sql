-- Open E-Sign Sixth-Audit Pending Token & Safe Auto-Reminder Migration (Migration 005)
-- Compatible with PostgreSQL 15+ and SQLite 3.35+

ALTER TABLE request_signers ADD COLUMN pending_token_hash TEXT;
ALTER TABLE request_signers ADD COLUMN pending_token_expires_at TEXT;
ALTER TABLE request_signers ADD COLUMN last_auto_reminded_at TEXT;
ALTER TABLE request_signers ADD COLUMN auto_reminder_seq INTEGER NOT NULL DEFAULT 0;
