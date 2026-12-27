# Open E-Sign — Administrator & User Guide (EN / 中文)

## Part 1: Administrator Guide (管理员指南)

### 1. Initial Login & Securing Admin Accounts
1. Sign in at `https://sign.example.com` with your owner/admin account (demo: `admin@demo.example.com` / `DemoAdmin!2026`).
2. Immediately change the default password and navigate to **Settings & Security → Administrator Multi-Factor Authentication (TOTP)**.
3. Click **Enroll Authenticator App (TOTP)**, add the secret/URI to any RFC 6238 authenticator app (Google Authenticator, 1Password, Authy), and verify the 6-digit code.

### 2. Managing Roles (RBAC)
- **owner / admin**: Full document, signing, template, organization branding, retention, user management, API key, and webhook control.
- **member**: Upload documents, edit fields, create/send/remind/cancel signature requests, create templates, view audit certificates.
- **viewer**: Read-only access to documents, request status, and audit records.

### 3. Connecting AI Agents & MCP Servers
1. Open **Settings & Security → API Keys & AI Agent / MCP Access**.
2. Generate a scoped API key (`esign_live_...`).
3. Configure the sibling `esign-agent-skill` MCP server with:
   - `ESIGN_API_BASE_URL=https://sign.example.com/api/v1`
   - `ESIGN_AUTH_MODE=api_key`
   - `ESIGN_API_KEY=<your_generated_key>`

### 4. Audit Verification & Retention
- Verify the append-only SHA-256 hash chain anytime via the Dashboard integrity badge or `GET /api/v1/audit/verify`.
- Configure retention days and automatic expiration purging under **Settings & Security → Company Branding & Retention**.

---

## Part 2: Sender & Signer User Guide (发送方与签署人指南)

### Sending a Document (发起签署)
1. Go to **Documents & Requests** and click **Upload PDF** (malware and active-PDF screening runs automatically).
2. Click **Prepare & Place Fields** to open the multi-page PDF.js studio.
3. Click **Auto-Detect Fields** or drag/click fields (`Signature`, `Initials`, `Printed Name`, `Date`, `Checkbox`, `Text`) onto the PDF pages. Assign each field to a signer role and mark required/optional.
4. Choose **Sequential** (Signer 1 signs before Signer 2 is invited) or **Parallel** (all signers invited simultaneously), enable optional **OTP** per signer, set reminder intervals, and click **Send for Signature**.

### Signing a Document Without an Account (免注册签署流程)
1. Open the unique signing link (`https://sign.example.com/sign/<token>`) on any desktop or mobile browser.
2. If email OTP is enabled, click **Send 6-Digit Code** and enter the code sent to your inbox.
3. Review all pages of the PDF. Tap highlighted fields to type, hand-draw (mouse/touchscreen), or upload your signature image.
4. Review and check the **Electronic Record & Signature Disclosure**, then click **Complete & Submit Signature** (or **Decline to Sign** with a reason).
5. Once all signers finish, download the flattened signed PDF with verified SHA-256 integrity.
