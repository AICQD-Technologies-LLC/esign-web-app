# Security Testing Checklist — Open E-Sign (`sign.example.com`)

Run and document every check before production release and after major changes.

## 1. Authentication, Session & MFA
- [ ] Passwords hashed with PBKDF2-HMAC-SHA256 (>=260,000 iterations) with unique per-user salt.
- [ ] Failed login returns generic `401` without leaking whether email exists.
- [ ] Admin TOTP MFA enrollment and login enforcement verified (`mfa_required: true` when TOTP missing, `401` on invalid code).
- [ ] JWT logout revokes `jti` immediately (`revoked_tokens` blocks replay).
- [ ] API keys stored strictly as SHA-256 hashes; revoked keys immediately return `401`.

## 2. Authorization & Multi-Tenant Isolation
- [ ] `viewer` role cannot upload documents, create requests, send invitations, or modify organization settings (`403`).
- [ ] `member` role cannot manage users, API keys, webhooks, or organization retention settings (`403`).
- [ ] Cross-organization IDOR tests verify users from Org A cannot read/modify Org B documents, requests, or audit trails.

## 3. Document Upload & Malware Screening
- [ ] Non-PDF files renamed to `.pdf` rejected (`400`, missing `%PDF-` header).
- [ ] Files exceeding `ESIGN_MAX_UPLOAD_MB` rejected.
- [ ] EICAR test signature rejected by `scan_pdf_upload`.
- [ ] PDFs containing active `/JavaScript`, `/JS`, `/Launch`, or `/RichMedia` payloads blocked.
- [ ] Optional ClamAV `clamd` integration fails closed when configured and unreachable.

## 4. Encrypted Storage & Cryptographic Integrity
- [ ] Raw files stored on disk/S3 are authenticated ciphertext (cannot be opened as plaintext PDF without `ESIGN_STORAGE_ENCRYPTION_KEY`).
- [ ] Flipping a single byte in encrypted storage causes decryption integrity failure.
- [ ] Original PDF SHA-256, signed PDF SHA-256, and audit certificate SHA-256 match `X-Content-SHA256` download headers.

## 5. Signing Links, OTP & Consent (E-SIGN / UETA Alignment)
- [ ] Signing tokens generated with >=256-bit entropy and stored only as SHA-256 hashes.
- [ ] Expired, canceled, or declined requests immediately revoke unused signing tokens (`410 Gone`).
- [ ] Signers with `require_otp=true` cannot fetch PDF or submit signatures before OTP verification (`403`).
- [ ] OTP brute-force lockout triggers after 5 failed attempts (`429`).
- [ ] Submitting signature without `consent_accepted=true` rejected (`400`).
- [ ] Audit certificate captures UTC timestamps, IP address, User-Agent, consent version, OTP verification, and document SHA-256 hashes.

## 6. Append-Only Audit Chain & Web Hardening
- [ ] Modifying or deleting any row in `audit_events` causes `GET /api/v1/audit/verify` to return `verified: false`.
- [ ] Rate limiter returns `429 Too Many Requests` with `Retry-After` header under burst load.
- [ ] Security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, HSTS in production) present on all responses.
- [ ] Webhook payloads carry valid `X-ESign-Signature-256` HMAC-SHA256 signatures.
