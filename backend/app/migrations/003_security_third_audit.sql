-- Open E-Sign Third-Audit Security & Crash Recovery Migration (Migration 003)
-- Compatible with PostgreSQL 15+ and SQLite 3.35+

ALTER TABLE idempotency_records ADD COLUMN lease_expires_at TEXT;
ALTER TABLE signature_requests ADD COLUMN finalizing_lease_until TEXT;

-- Fallback ANSI SQL redaction for any existing rows containing raw /sign/<token> links
-- Database.run_migrations() performs regex-preserving redaction first and this catches direct SQL runs too.
UPDATE email_deliveries
SET body_preview = '[REDACTED: signing link removed by migration 003]'
WHERE body_preview LIKE '%/sign/%' AND body_preview NOT LIKE '%/sign/[REDACTED]%';

UPDATE email_deliveries
SET subject = '[REDACTED: signing link removed by migration 003]'
WHERE subject LIKE '%/sign/%' AND subject NOT LIKE '%/sign/[REDACTED]%';
