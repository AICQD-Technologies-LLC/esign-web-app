-- Open E-Sign Security Hardening Migration (Migration 002)
-- Compatible with PostgreSQL 15+ and SQLite 3.35+

ALTER TABLE users ADD COLUMN token_version INTEGER NOT NULL DEFAULT 1;

ALTER TABLE signature_requests ADD COLUMN pinned_storage_key TEXT;
ALTER TABLE signature_requests ADD COLUMN pinned_document_sha256 TEXT;

UPDATE signature_requests
SET pinned_storage_key = (SELECT d.storage_key FROM documents d WHERE d.id = signature_requests.document_id),
    pinned_document_sha256 = (SELECT d.sha256 FROM documents d WHERE d.id = signature_requests.document_id)
WHERE pinned_storage_key IS NULL;

ALTER TABLE request_signers ADD COLUMN otp_failed_attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE request_signers ADD COLUMN otp_request_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE request_signers ADD COLUMN otp_last_requested_at TEXT;
ALTER TABLE request_signers ADD COLUMN completion_token_hash TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS idx_signers_completion_token ON request_signers(completion_token_hash);

CREATE TABLE IF NOT EXISTS idempotency_records (
    org_id TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    idem_key TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (org_id, endpoint, idem_key)
);

CREATE TABLE IF NOT EXISTS approval_requests (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    requested_by_user_id TEXT NOT NULL REFERENCES users(id),
    action TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    summary_json TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'consumed', 'rejected', 'expired')),
    approved_by_user_id TEXT,
    approved_at TEXT,
    token_hash TEXT UNIQUE,
    expires_at TEXT NOT NULL,
    consumed_at TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_approvals_org_status ON approval_requests(org_id, status);
