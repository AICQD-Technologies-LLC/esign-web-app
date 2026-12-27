-- Open E-Sign Fifth-Audit Transactional Email Outbox Migration (Migration 004)
-- Compatible with PostgreSQL 15+ and SQLite 3.35+

CREATE TABLE IF NOT EXISTS email_outbox (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    request_id TEXT NOT NULL REFERENCES signature_requests(id) ON DELETE CASCADE,
    signer_id TEXT NOT NULL REFERENCES request_signers(id) ON DELETE CASCADE,
    recipient_email TEXT NOT NULL,
    template_type TEXT NOT NULL,
    send_key TEXT NOT NULL,
    subject_override TEXT,
    personal_message TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    attempt_count INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 5,
    next_attempt_at TEXT NOT NULL,
    lease_owner TEXT,
    lease_expires_at TEXT,
    last_error TEXT,
    delivery_id TEXT,
    first_enqueued_at TEXT NOT NULL,
    expires_retry_at TEXT NOT NULL,
    sent_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(request_id, signer_id, template_type, send_key)
);

CREATE INDEX IF NOT EXISTS idx_email_outbox_due ON email_outbox(status, next_attempt_at, lease_expires_at);
CREATE INDEX IF NOT EXISTS idx_email_outbox_req ON email_outbox(request_id, signer_id, template_type);
