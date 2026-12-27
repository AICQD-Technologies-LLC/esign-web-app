# Open E-Sign — Standalone Electronic Signature Web Application

**Proposed Deployment Domain:** `sign.example.com`  
**Owner:** Your Organization  
**AI Agent Compatibility:** Native compatibility with the sibling [esign-agent-skill](../esign-agent-skill/) Universal AI Agent Skill & MCP Server (zero proprietary AI provider dependencies).

---

## Key Capabilities

1. **Document Management**: Multi-page PDF.js preview, drag-and-drop field placement (`signature`, `initials`, `date`, `name`, `checkbox`, `text`), required/optional fields, reusable templates, search/filter, draft editing, and version control.
2. **Accountless Signing Workflows**: Single/multi-signer sequential and parallel routing, typed/handwritten (mobile touchscreen)/uploaded signatures, explicit E-SIGN/UETA consent capture, unique expiring links, optional email OTP verification, decline flow, and flattened completed PDFs.
3. **Notifications & Branding**: Personalized invitations, automated reminders, completion/expiration/cancellation notices, delivery failure tracking, configurable company branding, SMTP and transactional email API adapters.
4. **Security & Audit Trail**: RBAC (`owner`, `admin`, `member`, `viewer`), RFC 6238 TOTP MFA for admins, authenticated encrypted storage (AES-256-GCM / Encrypt-then-MAC), token revocation, sliding-window rate limiting, malware/active-PDF screening (+ optional ClamAV), SHA-256 integrity checks, append-only SHA-256 hash-chained audit ledger, downloadable Audit Certificates, and configurable data retention.
5. **Bilingual UI**: Full English (`en`) and Simplified Chinese (`zh-CN`) localization with an extensible dictionary system.
6. **REST API, OpenAPI & Webhooks**: Versioned `/api/v1/*` endpoints, auto-generated OpenAPI at `/api/docs` & `/api/openapi.json`, HMAC-SHA256 signed webhooks, and API key management for AI agents / MCP.

---

## Quick Start (Local Development)

### 1. Start the Backend (FastAPI + SQLite + Encrypted Local Storage)

```bash
cd esign-web-app/backend
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

- Interactive OpenAPI docs: `http://127.0.0.1:8000/api/docs`
- Demo accounts seeded automatically (fictional data):
  - **Owner/Admin:** `admin@demo.example.com` / `DemoAdmin!2026`
  - **Member (zh-CN):** `member@demo.example.com` / `DemoMember!2026`
  - **Viewer:** `viewer@demo.example.com` / `DemoViewer!2026`

### 2. Start the Frontend (React + TypeScript + PDF.js)

```bash
cd esign-web-app/frontend
npm install
npm run dev
```

Open `http://localhost:5173`.

### 3. Production Deployment (Docker Compose + Automatic HTTPS)

```bash
cd esign-web-app
cp .env.example .env
# Edit .env with strong secrets, SMTP credentials, and S3 bucket
docker compose up -d --build
```

---

## Running Automated Tests

```bash
cd esign-web-app/backend
python -m unittest discover -s tests -v
```

See [LICENSE_EVALUATION.md](./LICENSE_EVALUATION.md), [docs/DEPLOYMENT.md](./docs/DEPLOYMENT.md), [docs/ADMIN_AND_USER_GUIDE.md](./docs/ADMIN_AND_USER_GUIDE.md), and [docs/SECURITY_TESTING_CHECKLIST.md](./docs/SECURITY_TESTING_CHECKLIST.md).
