-- Open E-Sign Relational Schema (Migration 001)
-- Compatible with PostgreSQL 15+ and SQLite 3.35+

CREATE TABLE IF NOT EXISTS schema_migrations (
    version TEXT PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS organizations (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    brand_color TEXT NOT NULL DEFAULT '#0F4C81',
    logo_url TEXT,
    email_footer TEXT NOT NULL DEFAULT 'Sent securely via Open E-Sign',
    email_templates_json TEXT NOT NULL DEFAULT '{}',
    retention_days INTEGER NOT NULL DEFAULT 2555,
    auto_delete_expired INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    email TEXT NOT NULL UNIQUE,
    full_name TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'member', 'viewer')),
    password_hash TEXT NOT NULL,
    mfa_enabled INTEGER NOT NULL DEFAULT 0,
    mfa_secret TEXT,
    locale TEXT NOT NULL DEFAULT 'en',
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS api_keys (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    key_prefix TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    scopes_json TEXT NOT NULL,
    revoked_at TEXT,
    last_used_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS revoked_tokens (
    token_jti TEXT PRIMARY KEY,
    revoked_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS documents (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    owner_user_id TEXT NOT NULL REFERENCES users(id),
    title TEXT NOT NULL,
    filename TEXT NOT NULL,
    folder TEXT NOT NULL DEFAULT 'General',
    tags_json TEXT NOT NULL DEFAULT '[]',
    current_version INTEGER NOT NULL DEFAULT 1,
    sha256 TEXT NOT NULL,
    page_count INTEGER NOT NULL,
    file_size_bytes INTEGER NOT NULL,
    storage_key TEXT NOT NULL,
    malware_scan_status TEXT NOT NULL DEFAULT 'clean',
    malware_scan_details TEXT NOT NULL DEFAULT '{}',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    deleted_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS document_versions (
    id TEXT PRIMARY KEY,
    document_id TEXT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    version_number INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    page_count INTEGER NOT NULL,
    file_size_bytes INTEGER NOT NULL,
    storage_key TEXT NOT NULL,
    change_note TEXT NOT NULL DEFAULT 'Initial upload',
    created_by TEXT NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL,
    UNIQUE(document_id, version_number)
);

CREATE TABLE IF NOT EXISTS document_fields (
    id TEXT PRIMARY KEY,
    document_id TEXT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    field_id TEXT NOT NULL,
    field_type TEXT NOT NULL CHECK (field_type IN ('signature', 'initials', 'name', 'date', 'checkbox', 'text')),
    page INTEGER NOT NULL,
    x REAL NOT NULL,
    y REAL NOT NULL,
    width REAL NOT NULL,
    height REAL NOT NULL,
    signer_role TEXT,
    signer_id TEXT,
    label TEXT,
    required INTEGER NOT NULL DEFAULT 1,
    confidence REAL,
    source TEXT DEFAULT 'user',
    UNIQUE(document_id, field_id)
);

CREATE TABLE IF NOT EXISTS templates (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    created_by TEXT NOT NULL REFERENCES users(id),
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    document_id TEXT NOT NULL REFERENCES documents(id),
    default_workflow_mode TEXT NOT NULL DEFAULT 'sequential',
    roles_json TEXT NOT NULL,
    fields_json TEXT NOT NULL,
    default_reminder_policy_json TEXT NOT NULL DEFAULT '{}',
    default_expiration_days INTEGER NOT NULL DEFAULT 14,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS signature_requests (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    created_by TEXT NOT NULL REFERENCES users(id),
    document_id TEXT NOT NULL REFERENCES documents(id),
    document_version INTEGER NOT NULL DEFAULT 1,
    template_id TEXT REFERENCES templates(id),
    title TEXT NOT NULL,
    status TEXT NOT NULL CHECK (
        status IN ('draft', 'sent', 'viewed', 'partially_signed', 'completed', 'declined', 'expired', 'canceled')
    ),
    workflow_mode TEXT NOT NULL CHECK (workflow_mode IN ('sequential', 'parallel')),
    fields_json TEXT NOT NULL DEFAULT '[]',
    email_subject TEXT,
    email_message TEXT,
    reminder_policy_json TEXT NOT NULL DEFAULT '{}',
    expires_at TEXT,
    sent_at TEXT,
    completed_at TEXT,
    canceled_at TEXT,
    cancel_reason TEXT,
    signed_storage_key TEXT,
    signed_document_sha256 TEXT,
    audit_cert_storage_key TEXT,
    audit_certificate_sha256 TEXT,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS request_signers (
    id TEXT PRIMARY KEY,
    request_id TEXT NOT NULL REFERENCES signature_requests(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    email TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'signer',
    routing_order INTEGER NOT NULL DEFAULT 1,
    personal_message TEXT,
    require_otp INTEGER NOT NULL DEFAULT 0,
    otp_verified_at TEXT,
    status TEXT NOT NULL CHECK (status IN ('pending', 'invited', 'viewed', 'signed', 'declined')),
    token_hash TEXT UNIQUE,
    token_expires_at TEXT,
    token_revoked_at TEXT,
    consent_accepted INTEGER NOT NULL DEFAULT 0,
    consent_text_version TEXT,
    consent_at TEXT,
    consent_ip TEXT,
    consent_user_agent TEXT,
    viewed_at TEXT,
    signed_at TEXT,
    declined_at TEXT,
    decline_reason TEXT,
    signing_link_sent_at TEXT,
    last_reminded_at TEXT,
    reminder_count INTEGER NOT NULL DEFAULT 0,
    field_values_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS signer_otps (
    id TEXT PRIMARY KEY,
    signer_id TEXT NOT NULL REFERENCES request_signers(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    consumed_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    org_id TEXT NOT NULL,
    request_id TEXT,
    document_id TEXT,
    actor_type TEXT NOT NULL,
    actor_id TEXT,
    actor_email TEXT,
    event_type TEXT NOT NULL,
    ip_address TEXT,
    user_agent TEXT,
    document_sha256 TEXT,
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    event_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS email_deliveries (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    request_id TEXT,
    signer_id TEXT,
    recipient_email TEXT NOT NULL,
    template_type TEXT NOT NULL,
    subject TEXT NOT NULL,
    body_preview TEXT NOT NULL,
    provider TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('queued', 'sent', 'failed', 'bounced')),
    error_message TEXT,
    created_at TEXT NOT NULL,
    sent_at TEXT
);

CREATE TABLE IF NOT EXISTS webhooks (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    url TEXT NOT NULL,
    secret TEXT NOT NULL,
    events_json TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS webhook_deliveries (
    id TEXT PRIMARY KEY,
    webhook_id TEXT NOT NULL REFERENCES webhooks(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    status_code INTEGER,
    success INTEGER NOT NULL DEFAULT 0,
    response_preview TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS idempotency_keys (
    idem_key TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_documents_org ON documents(org_id);
CREATE INDEX IF NOT EXISTS idx_requests_org_status ON signature_requests(org_id, status);
CREATE INDEX IF NOT EXISTS idx_signers_request ON request_signers(request_id);
CREATE INDEX IF NOT EXISTS idx_audit_request ON audit_events(request_id, seq);
CREATE INDEX IF NOT EXISTS idx_email_request ON email_deliveries(request_id);
