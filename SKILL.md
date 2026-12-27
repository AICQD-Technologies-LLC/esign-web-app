---
name: open-esign-web-app
description: Deploy, configure, brand, secure, and operate a standalone, self-hosted Open E-Sign electronic signature web application (FastAPI + React + TypeScript + PDF.js + PostgreSQL + Valkey + S3/Encrypted Storage + Caddy HTTPS) for any organization or domain.
version: 1.0.0
license: Apache-2.0
---

# Open E-Sign Web Application — Operator & Deployment Skill

Use this skill when a user wants to self-host, white-label, deploy, secure, back up, or connect an AI agent to the standalone **Open E-Sign** electronic signature web application.

## Capabilities

- Self-host an independent electronic signature web portal on any custom domain (e.g., `sign.yourdomain.com`) with automatic HTTPS via Caddy or Nginx.
- Customize organization branding, primary brand color, email templates, SMTP or transactional email API provider, and document retention policy.
- Manage multi-page PDF uploads, drag-and-drop field editing, sequential/parallel multi-signer workflows, accountless desktop/mobile signing, optional email OTP, explicit E-SIGN/UETA consent, and tamper-evident SHA-256 audit certificates.
- Generate scoped API keys so any AI agent or MCP client using [`esign-agent-skill`](https://github.com/dingshijian/esign-agent-skill) can drive signing workflows securely.

## Quick Deployment Steps

1. Copy `.env.example` to `.env` and set strong random `ESIGN_SECRET_KEY`, `ESIGN_STORAGE_ENCRYPTION_KEY`, and `POSTGRES_PASSWORD`.
2. Set `ESIGN_PUBLIC_BASE_URL=https://sign.yourdomain.com` and update `deploy/Caddyfile` with your domain.
3. Configure SMTP or transactional email API settings.
4. Launch with `docker compose up -d --build`.
5. Sign in with the initial admin account, change the password immediately, and enroll TOTP MFA in **Settings & Security**.

See `README.md`, `LICENSE_EVALUATION.md`, `docs/DEPLOYMENT.md`, `docs/ADMIN_AND_USER_GUIDE.md`, and `docs/SECURITY_TESTING_CHECKLIST.md`.
