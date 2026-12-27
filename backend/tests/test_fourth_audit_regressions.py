"""Fourth-audit regression tests covering Items 1 through 5.

Written BEFORE fixes to reproduce every remaining bug on the current code,
and re-run AFTER fixes to confirm complete resolution on SQLite and PostgreSQL.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import logging
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse

import requests
import uvicorn
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas

os.environ.setdefault("DATABASE_URL", "sqlite:///:memory:")
os.environ.setdefault("ESIGN_SKIP_DEFAULT_APP", "1")

from app.config import Settings
from app.database import Database, utc_now_iso
from app.main import create_app
from app.security import DocumentCipher, hash_password, hash_token, sha256_bytes
from app.worker import run_maintenance_cycle

ROOT = Path(__file__).resolve().parents[2]

# Authentic v1.0.0 ciphertext vector encrypted with master key "v1.0.0-fixed-master-key-32bytes!!"
# Branded copy MUST preserve b"esign-enc:" / b"esign-mac:" forever.
V1_FIXED_MASTER_KEY = "v1.0.0-fixed-master-key-32bytes!!"
V1_EXPECTED_PLAINTEXT = b"%PDF-1.4\n1 0 obj <<>> endobj\n%%V1_0_0_TEST_VECTOR\n%%EOF\n"
V1_STORED_BLOB_B64 = (
    "QVNHTjIwMTIzNDU2Nzg5YWJjZGVmSTo/pJyhouuR7qPw4MSmf1fwCboaIErBZGwQd9tBUZSQLjp2nHhj6jBTr37tgKMyj4R8fP5rVdgkIrSA84/XPZLeCMGTUE064J8hX09FLlJdioGmZPjStw=="
)


def _make_pdf(text: str) -> bytes:
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=letter)
    c.drawString(72, 700, text)
    c.drawString(72, 600, "Signature: ________________________")
    c.save()
    return buf.getvalue()


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _start_app(settings: Settings, *, access_log: bool = False):
    port = _free_port()
    app = create_app(settings)
    server = uvicorn.Server(
        uvicorn.Config(
            app,
            host="127.0.0.1",
            port=port,
            log_level="info" if access_log else "warning",
            access_log=access_log,
            proxy_headers=False,
        )
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"
    for _ in range(60):
        try:
            if requests.get(f"{base}/api/v1/health", timeout=1).status_code == 200:
                break
        except Exception:
            time.sleep(0.08)
    return app, server, thread, base


class TestFourthAuditRegressions(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmpdir.name)
        self.db_url = os.getenv("TEST_DATABASE_URL") or f"sqlite:///{self.tmp / 'audit4.db'}"
        self.strong_secret = "S" * 48
        self.strong_enc = "E" * 48
        self._servers: list[tuple[uvicorn.Server, threading.Thread]] = []

    def tearDown(self) -> None:
        for srv, th in self._servers:
            srv.should_exit = True
            th.join(timeout=5)
        self._tmpdir.cleanup()

    def _spawn(self, **overrides):
        params = dict(
            env="development",
            public_base_url="http://127.0.0.1",
            database_url=self.db_url,
            local_storage_dir=self.tmp / "storage",
            storage_backend="local",
            email_provider="console",
            secret_key=self.strong_secret,
            storage_encryption_key=self.strong_enc,
            rate_limit_per_minute=2000,
            login_rate_limit_per_minute=100,
            seed_demo=False,
            admin_email="owner@audit4.example",
            admin_password="OwnerStrong!Password2026",
            admin_name="Audit4 Owner",
        )
        access_log = bool(overrides.pop("access_log", False))
        params.update(overrides)
        app, srv, th, base = _start_app(Settings(**params), access_log=access_log)
        self._servers.append((srv, th))
        return app, base

    def _login(self, base: str, email: str, password: str) -> dict:
        r = requests.post(f"{base}/api/v1/auth/login", json={"email": email, "password": password}, timeout=5)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def _upload_pdf(self, base: str, headers: dict, text: str = "AUDIT4 DOC") -> str:
        r = requests.post(
            f"{base}/api/v1/documents",
            headers=headers,
            files={"file": ("doc.pdf", _make_pdf(text), "application/pdf")},
            data={"title": text},
            timeout=5,
        )
        self.assertEqual(r.status_code, 201, r.text)
        return r.json()["document_id"]

    # --- Item 1: v1.0.0 DocumentCipher compatibility + upgrade of a sent v1.0.0 contract ---
    def test_audit4_01_v1_cipher_compat_and_upgrade_sent_contract(self) -> None:
        # 1a. Fixed-key decryption of authentic stored v1.0.0 encrypted blob MUST ALWAYS succeed
        cipher = DocumentCipher(V1_FIXED_MASTER_KEY)
        decrypted = cipher.decrypt(base64.b64decode(V1_STORED_BLOB_B64))
        self.assertEqual(decrypted, V1_EXPECTED_PLAINTEXT)

        # Verify no accidental esign_skill_token in frontend client.ts
        client_ts = (ROOT / "frontend" / "src" / "api" / "client.ts").read_text(encoding="utf-8")
        self.assertNotIn("esign_skill_token", client_ts)

        # 1b. Upgrade test: create a v1.0.0 DB (migration 001 ONLY) + v1.0.0 encrypted PDF + sent contract,
        # upgrade to current app (runs 002 + 003), open the document, and finish signing!
        v1_db_path = self.tmp / "v1_upgrade.db"
        v1_storage_dir = self.tmp / "v1_storage"
        v1_pdf = _make_pdf("V1_0_0_UPGRADE_CONTRACT_BODY")
        v1_sha = sha256_bytes(v1_pdf)

        # Encrypt PDF using the exact v1.0.0 key derivation constants
        v1_enc_blob = cipher.encrypt(v1_pdf, aad=b"org_v1/documents/doc_v1/v1.pdf.enc")
        blob_path = v1_storage_dir / "org_v1" / "documents" / "doc_v1" / "v1.pdf.enc"
        blob_path.parent.mkdir(parents=True, exist_ok=True)
        blob_path.write_bytes(v1_enc_blob)

        mig_001 = (ROOT / "backend" / "app" / "migrations" / "001_initial_schema.sql").read_text(encoding="utf-8")
        raw_v1_token = "V1_SENT_LIVE_SIGNING_TOKEN_1234567890"
        now = utc_now_iso()
        future_exp = (datetime.now(timezone.utc) + timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
        fields_json = json.dumps(
            [{"field_id": "sig_v1", "field_type": "signature", "page": 1, "x": 100, "y": 150, "width": 160, "height": 30, "signer_role": "r1", "required": True}]
        )

        db_v1 = Database(f"sqlite:///{v1_db_path}")
        with db_v1.connection() as conn:
            conn.execute("CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL)")
            conn.executescript(mig_001)
            conn.execute("INSERT INTO schema_migrations (version, applied_at) VALUES ('001_initial_schema.sql', ?)", (now,))
            conn.execute(
                "INSERT INTO organizations (id, name, brand_color, created_at, updated_at) VALUES ('org_v1', 'V1 Org', '#0F4C81', ?, ?)",
                (now, now),
            )
            conn.execute(
                """
                INSERT INTO users (id, org_id, email, full_name, role, password_hash, mfa_enabled, locale, is_active, created_at, updated_at)
                VALUES ('usr_v1', 'org_v1', 'owner@v1.example', 'V1 Owner', 'owner', ?, 0, 'en', 1, ?, ?)
                """,
                (hash_password("V1Strong!Password2026"), now, now),
            )
            conn.execute(
                """
                INSERT INTO documents (
                    id, org_id, owner_user_id, title, filename, folder, tags_json, current_version,
                    sha256, page_count, file_size_bytes, storage_key, malware_scan_status, created_at, updated_at
                ) VALUES ('doc_v1', 'org_v1', 'usr_v1', 'V1 Contract', 'v1.pdf', 'General', '[]', 1, ?, 1, ?, 'org_v1/documents/doc_v1/v1.pdf.enc', 'clean', ?, ?)
                """,
                (v1_sha, len(v1_pdf), now, now),
            )
            conn.execute(
                """
                INSERT INTO signature_requests (
                    id, org_id, created_by, document_id, document_version, title, status, workflow_mode,
                    fields_json, expires_at, sent_at, created_at, updated_at
                ) VALUES ('req_v1', 'org_v1', 'usr_v1', 'doc_v1', 1, 'V1 Sent Contract', 'sent', 'sequential', ?, ?, ?, ?, ?)
                """,
                (fields_json, future_exp, now, now, now),
            )
            conn.execute(
                """
                INSERT INTO request_signers (
                    id, request_id, name, email, role, routing_order, require_otp, status,
                    token_hash, token_expires_at, signing_link_sent_at, created_at
                ) VALUES ('sig_v1_u', 'req_v1', 'V1 Signer', 'signer@v1.example', 'r1', 1, 0, 'invited', ?, ?, ?, ?)
                """,
                (hash_token(raw_v1_token), future_exp, now, now),
            )
            conn.execute(
                """
                INSERT INTO email_deliveries (
                    id, org_id, request_id, signer_id, recipient_email, template_type,
                    subject, body_preview, provider, status, created_at, sent_at
                ) VALUES ('eml_v1', 'org_v1', 'req_v1', 'sig_v1_u', 'signer@v1.example', 'invitation',
                          'Sign V1 Contract', ?, 'console', 'sent', ?, ?)
                """,
                (f"Sign at https://sign.example.com/sign/{raw_v1_token}", now, now),
            )

        # Boot upgraded current app against the v1.0.0 database & storage
        app, srv, th, base = _start_app(
            Settings(
                env="development",
                public_base_url="http://127.0.0.1",
                database_url=f"sqlite:///{v1_db_path}",
                local_storage_dir=v1_storage_dir,
                storage_backend="local",
                email_provider="console",
                secret_key=self.strong_secret,
                storage_encryption_key=V1_FIXED_MASTER_KEY,
                seed_demo=False,
            )
        )
        self._servers.append((srv, th))

        # Verify legacy link was redacted on upgrade
        eml = app.state.container.db.fetchone("SELECT body_preview FROM email_deliveries WHERE id = 'eml_v1'")
        self.assertNotIn(raw_v1_token, eml["body_preview"])

        # Open upgraded contract, download decrypted v1.0.0 PDF, and finish signing!
        sess = requests.get(f"{base}/api/v1/public/sign/{raw_v1_token}", timeout=5)
        self.assertEqual(sess.status_code, 200, sess.text)
        pdf_resp = requests.get(f"{base}/api/v1/public/sign/{raw_v1_token}/pdf", timeout=5)
        self.assertEqual(pdf_resp.status_code, 200, pdf_resp.text)
        self.assertEqual(sha256_bytes(pdf_resp.content), v1_sha)

        sub = requests.post(
            f"{base}/api/v1/public/sign/{raw_v1_token}/submit",
            json={"consent_accepted": True, "field_values": {"sig_v1": {"mode": "type", "text": "V1 Signer"}}},
            timeout=10,
        )
        self.assertEqual(sub.status_code, 200, sub.text)
        self.assertEqual(sub.json()["request_status"], "completed")

        oh = {"Authorization": f"Bearer {self._login(base, 'owner@v1.example', 'V1Strong!Password2026')['access_token']}"}
        self.assertEqual(requests.get(f"{base}/api/v1/signature-requests/req_v1/document", headers=oh, timeout=5).status_code, 200)
        self.assertEqual(requests.get(f"{base}/api/v1/signature-requests/req_v1/audit-certificate", headers=oh, timeout=5).status_code, 200)

    # --- Item 2: Crash recovery at ALL 3 points (kill real process at each), idempotent on repeat ---
    def test_audit4_02_crash_recovery_all_three_gaps_and_idempotency(self) -> None:
        db_url = os.getenv("TEST_DATABASE_URL") or f"sqlite:///{self.tmp / 'audit4_crash.db'}"
        storage_dir = self.tmp / "audit4_crash_storage"
        cfg = Settings(
            env="development",
            public_base_url="http://127.0.0.1",
            database_url=db_url,
            local_storage_dir=storage_dir,
            storage_backend="local",
            email_provider="console",
            secret_key=self.strong_secret,
            storage_encryption_key=self.strong_enc,
            seed_demo=False,
            admin_email="owner@crash4.example",
            admin_password="OwnerStrong!Password2026",
            admin_name="Crash4 Owner",
            finalization_lease_seconds=2,
        )
        app, srv, th, base = _start_app(cfg)
        self._servers.append((srv, th))
        oh = {"Authorization": f"Bearer {self._login(base, 'owner@crash4.example', 'OwnerStrong!Password2026')['access_token']}"}
        doc_id = self._upload_pdf(base, oh, "CRASH GAPS PDF")

        def run_killed_child(hook_code: str, token: str, field_id: str, sig_text: str) -> None:
            child_port = _free_port()
            marker = self.tmp / f"kill_{uuid.uuid4().hex[:8]}.marker"
            script = self.tmp / f"child_{uuid.uuid4().hex[:8]}.py"
            script.write_text(
                f"""
import os, sys, time, uvicorn
os.environ["ESIGN_SKIP_DEFAULT_APP"] = "1"
sys.path.insert(0, {str(ROOT / "backend")!r})
from pathlib import Path
from app.config import Settings
from app.main import create_app
import app.finalization as fin_mod
import app.audit as audit_mod
import app.email_service as email_mod

MARKER = Path({str(marker)!r})
cfg = Settings(
    env="development",
    public_base_url="http://127.0.0.1",
    database_url={db_url!r},
    local_storage_dir=Path({str(storage_dir)!r}),
    storage_backend="local",
    email_provider="console",
    secret_key={self.strong_secret!r},
    storage_encryption_key={self.strong_enc!r},
    finalization_lease_seconds=2,
)
{hook_code}
app = create_app(cfg)
uvicorn.run(app, host="127.0.0.1", port={child_port}, log_level="error", proxy_headers=False)
""",
                encoding="utf-8",
            )
            proc = subprocess.Popen([sys.executable, "-u", str(script)])
            try:
                cbase = f"http://127.0.0.1:{child_port}"
                ready = False
                dl = time.monotonic() + 10.0
                while time.monotonic() < dl and proc.poll() is None:
                    try:
                        if requests.get(f"{cbase}/api/v1/health", timeout=0.5).status_code == 200:
                            ready = True
                            break
                    except Exception:
                        time.sleep(0.08)
                self.assertTrue(ready, f"Child failed to start (rc={proc.poll()})")

                def _fire():
                    try:
                        requests.post(
                            f"{cbase}/api/v1/public/sign/{token}/submit",
                            json={"consent_accepted": True, "field_values": {field_id: {"mode": "type", "text": sig_text}}},
                            timeout=10,
                        )
                    except Exception:
                        pass

                t = threading.Thread(target=_fire, daemon=True)
                t.start()
                dl2 = time.monotonic() + 8.0
                while not marker.is_file() and time.monotonic() < dl2:
                    time.sleep(0.05)
                self.assertTrue(marker.is_file(), "Child did not reach crash point")
                proc.kill()
                proc.wait(timeout=5)
                t.join(timeout=3)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)

        # --- Gap 2a: Crash AFTER status='completed' committed, BEFORE audit cert & completion email ---
        req_a = requests.post(
            f"{base}/api/v1/signature-requests",
            headers=oh,
            json={
                "document_id": doc_id,
                "title": "Crash Gap 2a",
                "workflow_mode": "sequential",
                "fields": [{"field_id": "s1", "field_type": "signature", "page": 1, "x": 100, "y": 150, "width": 160, "height": 30, "signer_role": "r1", "required": True}],
                "signers": [{"name": "A", "email": "gap2a@audit4.example", "role": "r1"}],
            },
            timeout=5,
        ).json()["request_id"]
        tok_a = urlparse(requests.post(f"{base}/api/v1/signature-requests/{req_a}/send", headers=oh, json={}, timeout=5).json()["signing_links"]["gap2a@audit4.example"]).path.rsplit("/", 1)[-1]

        hook_2a = """
orig_gen_cert = fin_mod.generate_audit_certificate_pdf
def stall_cert(*args, **kwargs):
    MARKER.write_text("STALLED_BEFORE_CERT", encoding="utf-8")
    time.sleep(30)
    return orig_gen_cert(*args, **kwargs)
fin_mod.generate_audit_certificate_pdf = stall_cert
"""
        run_killed_child(hook_2a, tok_a, "s1", "Signer A")

        row_a_mid = app.state.container.db.fetchone("SELECT status, audit_cert_storage_key FROM signature_requests WHERE id = ?", (req_a,))
        self.assertEqual(row_a_mid["status"], "completed")
        self.assertIsNone(row_a_mid["audit_cert_storage_key"])

        # Worker run 1 repairs cert + completion email; run 2 must be a 0-duplicate no-op!
        s1 = run_maintenance_cycle(settings=cfg, db=app.state.container.db, storage=app.state.container.storage, audit=app.state.container.audit, emailer=app.state.container.emailer, webhooks=app.state.container.webhooks)
        self.assertGreaterEqual(s1.get("recovered_completed_artifacts", 0), 1, s1)
        row_a_done = app.state.container.db.fetchone("SELECT audit_cert_storage_key FROM signature_requests WHERE id = ?", (req_a,))
        self.assertIsNotNone(row_a_done["audit_cert_storage_key"])
        comp_emails_1 = app.state.container.db.fetchall("SELECT id FROM email_deliveries WHERE request_id = ? AND template_type = 'completed'", (req_a,))
        self.assertEqual(len(comp_emails_1), 1)

        s2 = run_maintenance_cycle(settings=cfg, db=app.state.container.db, storage=app.state.container.storage, audit=app.state.container.audit, emailer=app.state.container.emailer, webhooks=app.state.container.webhooks)
        self.assertEqual(s2.get("recovered_completed_artifacts", 0), 0, s2)
        comp_emails_2 = app.state.container.db.fetchall("SELECT id FROM email_deliveries WHERE request_id = ? AND template_type = 'completed'", (req_a,))
        self.assertEqual(len(comp_emails_2), 1, "Repeated worker repair sent duplicate completion email!")

        # --- Gap 2b: Crash in sequential request AFTER Signer 1 signs, BEFORE Signer 2 is invited ---
        req_b = requests.post(
            f"{base}/api/v1/signature-requests",
            headers=oh,
            json={
                "document_id": doc_id,
                "title": "Crash Gap 2b",
                "workflow_mode": "sequential",
                "fields": [
                    {"field_id": "s1", "field_type": "signature", "page": 1, "x": 100, "y": 150, "width": 160, "height": 30, "signer_role": "r1", "required": True},
                    {"field_id": "s2", "field_type": "signature", "page": 1, "x": 100, "y": 220, "width": 160, "height": 30, "signer_role": "r2", "required": True},
                ],
                "signers": [
                    {"name": "B1", "email": "gap2b1@audit4.example", "role": "r1", "routing_order": 1},
                    {"name": "B2", "email": "gap2b2@audit4.example", "role": "r2", "routing_order": 2},
                ],
            },
            timeout=5,
        ).json()["request_id"]
        tok_b1 = urlparse(requests.post(f"{base}/api/v1/signature-requests/{req_b}/send", headers=oh, json={}, timeout=5).json()["signing_links"]["gap2b1@audit4.example"]).path.rsplit("/", 1)[-1]

        hook_2b = """
orig_send_mail = email_mod.EmailService.send_email
def stall_next_invite(self, *args, **kwargs):
    if kwargs.get("to_email") == "gap2b2@audit4.example":
        MARKER.write_text("STALLED_BEFORE_SEQ_INVITE", encoding="utf-8")
        time.sleep(30)
    return orig_send_mail(self, *args, **kwargs)
email_mod.EmailService.send_email = stall_next_invite
"""
        # Note: stall BEFORE _issue_signer_invitation updates signer 2 status by hooking webhook dispatch right after signer 1 signs!
        hook_2b_clean = """
import app.webhooks as wh_mod
orig_wh = wh_mod.WebhookDispatcher.dispatch
def stall_after_s1(self, org_id, event_type, payload):
    if event_type == "signer.signed":
        MARKER.write_text("STALLED_BEFORE_NEXT_SIGNER", encoding="utf-8")
        time.sleep(30)
    return orig_wh(self, org_id, event_type, payload)
wh_mod.WebhookDispatcher.dispatch = stall_after_s1
"""
        run_killed_child(hook_2b_clean, tok_b1, "s1", "B1")

        b2_mid = app.state.container.db.fetchone("SELECT status, token_hash FROM request_signers WHERE request_id = ? AND email = 'gap2b2@audit4.example'", (req_b,))
        self.assertEqual(b2_mid["status"], "pending")
        self.assertIsNone(b2_mid["token_hash"])

        # Intercept outbound URL from worker repair to verify Signer 2 receives a working link
        repaired_urls: list[str] = []
        orig_esend = app.state.container.emailer.send_email

        def spy_esend(*, org, to_email, template_type, context, **kwargs):
            if to_email == "gap2b2@audit4.example" and context.get("signing_url"):
                repaired_urls.append(str(context["signing_url"]))
            return orig_esend(org=org, to_email=to_email, template_type=template_type, context=context, **kwargs)

        app.state.container.emailer.send_email = spy_esend  # type: ignore[method-assign]
        try:
            sb1 = run_maintenance_cycle(settings=cfg, db=app.state.container.db, storage=app.state.container.storage, audit=app.state.container.audit, emailer=app.state.container.emailer, webhooks=app.state.container.webhooks)
            self.assertGreaterEqual(sb1.get("recovered_sequential_invites", 0), 1, sb1)
            self.assertEqual(len(repaired_urls), 1)
            # Repeat run MUST NOT send a duplicate invitation!
            sb2 = run_maintenance_cycle(settings=cfg, db=app.state.container.db, storage=app.state.container.storage, audit=app.state.container.audit, emailer=app.state.container.emailer, webhooks=app.state.container.webhooks)
            self.assertEqual(sb2.get("recovered_sequential_invites", 0), 0, sb2)
            self.assertEqual(len(repaired_urls), 1)
            tok_b2 = urlparse(repaired_urls[0]).path.rsplit("/", 1)[-1]
            self.assertEqual(requests.get(f"{base}/api/v1/public/sign/{tok_b2}", timeout=5).status_code, 200)
        finally:
            app.state.container.emailer.send_email = orig_esend  # type: ignore[method-assign]

        # --- Gap 2c: Crash during signer.signed (now atomic in SAME transaction) + legacy missing audit recovery ---
        req_c = requests.post(
            f"{base}/api/v1/signature-requests",
            headers=oh,
            json={
                "document_id": doc_id,
                "title": "Crash Gap 2c",
                "workflow_mode": "parallel",
                "fields": [
                    {"field_id": "s1", "field_type": "signature", "page": 1, "x": 100, "y": 150, "width": 160, "height": 30, "signer_role": "r1", "required": True},
                    {"field_id": "s2", "field_type": "signature", "page": 1, "x": 100, "y": 220, "width": 160, "height": 30, "signer_role": "r2", "required": True},
                ],
                "signers": [
                    {"name": "C1", "email": "gap2c1@audit4.example", "role": "r1"},
                    {"name": "C2", "email": "gap2c2@audit4.example", "role": "r2"},
                ],
            },
            timeout=5,
        ).json()["request_id"]
        tok_c1 = urlparse(requests.post(f"{base}/api/v1/signature-requests/{req_c}/send", headers=oh, json={}, timeout=5).json()["signing_links"]["gap2c1@audit4.example"]).path.rsplit("/", 1)[-1]

        hook_2c = """
orig_rec = audit_mod.AuditLedger.record
def stall_signed_audit(self, *args, **kwargs):
    if kwargs.get("event_type") == "signer.signed":
        MARKER.write_text("STALLED_BEFORE_SIGNER_AUDIT", encoding="utf-8")
        time.sleep(30)
    return orig_rec(self, *args, **kwargs)
audit_mod.AuditLedger.record = stall_signed_audit
"""
        run_killed_child(hook_2c, tok_c1, "s1", "C1")

        # Fifth Audit Item 3: signer.signed runs in the SAME transaction as status='signed', so killing mid-tx
        # rolls back BOTH — leaving zero orphaned 'signed' signers without a signer.signed audit event!
        c1_row_after_kill = app.state.container.db.fetchone(
            "SELECT id, status FROM request_signers WHERE request_id = ? AND email = 'gap2c1@audit4.example'",
            (req_c,),
        )
        self.assertNotEqual(c1_row_after_kill["status"], "signed", "Kill mid-transaction must roll back signer status too!")
        c1_ev_before = app.state.container.db.fetchall("SELECT id FROM audit_events WHERE request_id = ? AND event_type = 'signer.signed'", (req_c,))
        self.assertEqual(len(c1_ev_before), 0)

        # Also verify worker still idempotently repairs a legacy pre-Audit-5 DB row where signed lacked audit!
        app.state.container.db.execute(
            "UPDATE request_signers SET status = 'signed', signed_at = ? WHERE id = ?",
            (utc_now_iso(), c1_row_after_kill["id"]),
        )
        sc1 = run_maintenance_cycle(settings=cfg, db=app.state.container.db, storage=app.state.container.storage, audit=app.state.container.audit, emailer=app.state.container.emailer, webhooks=app.state.container.webhooks)
        self.assertGreaterEqual(sc1.get("recovered_signer_audits", 0), 1, sc1)
        c1_ev_after = app.state.container.db.fetchall("SELECT id FROM audit_events WHERE request_id = ? AND event_type = 'signer.signed'", (req_c,))
        self.assertEqual(len(c1_ev_after), 1)

        # Repeat run MUST NOT duplicate signer.signed audit event!
        sc2 = run_maintenance_cycle(settings=cfg, db=app.state.container.db, storage=app.state.container.storage, audit=app.state.container.audit, emailer=app.state.container.emailer, webhooks=app.state.container.webhooks)
        self.assertEqual(sc2.get("recovered_signer_audits", 0), 0, sc2)
        c1_ev_after2 = app.state.container.db.fetchall("SELECT id FROM audit_events WHERE request_id = ? AND event_type = 'signer.signed'", (req_c,))
        self.assertEqual(len(c1_ev_after2), 1)

    # --- Item 3: Unique storage path per finalization attempt; loser deletes its file when stamping > lease ---
    def test_audit4_03_unique_finalization_storage_path_and_loser_deleted(self) -> None:
        import app.finalization as fin_mod

        storage_dir = self.tmp / "slow_stamp_storage"
        app, base = self._spawn(local_storage_dir=storage_dir, finalization_lease_seconds=1)
        oh = {"Authorization": f"Bearer {self._login(base, 'owner@audit4.example', 'OwnerStrong!Password2026')['access_token']}"}
        doc_id = self._upload_pdf(base, oh, "SLOW STAMP RACE")

        req_id = requests.post(
            f"{base}/api/v1/signature-requests",
            headers=oh,
            json={
                "document_id": doc_id,
                "title": "Slow Stamp Race",
                "workflow_mode": "sequential",
                "fields": [{"field_id": "s1", "field_type": "signature", "page": 1, "x": 100, "y": 150, "width": 160, "height": 30, "signer_role": "r1", "required": True}],
                "signers": [{"name": "Slow", "email": "slow@audit4.example", "role": "r1"}],
            },
            timeout=5,
        ).json()["request_id"]
        tok = urlparse(requests.post(f"{base}/api/v1/signature-requests/{req_id}/send", headers=oh, json={}, timeout=5).json()["signing_links"]["slow@audit4.example"]).path.rsplit("/", 1)[-1]

        orig_stamp = fin_mod.stamp_signed_pdf
        slow_entered = threading.Event()
        release_slow = threading.Event()
        call_count = {"n": 0}
        lock = threading.Lock()

        def slow_first_stamp(*args, **kwargs):
            with lock:
                call_count["n"] += 1
                is_first = call_count["n"] == 1
            if is_first:
                slow_entered.set()
                # Hold Attempt A past the 1s lease until Attempt B finishes!
                release_slow.wait(timeout=10)
            return orig_stamp(*args, **kwargs)

        fin_mod.stamp_signed_pdf = slow_first_stamp  # type: ignore[assignment]
        try:
            attempt_a_res: list[int] = []

            def run_attempt_a():
                r = requests.post(
                    f"{base}/api/v1/public/sign/{tok}/submit",
                    json={"consent_accepted": True, "field_values": {"s1": {"mode": "type", "text": "Slow"}}},
                    timeout=15,
                )
                attempt_a_res.append(r.status_code)

            ta = threading.Thread(target=run_attempt_a, daemon=True)
            ta.start()
            self.assertTrue(slow_entered.wait(timeout=5), "Attempt A did not enter stamp_signed_pdf")

            # Wait past the 1s finalization lease -> worker Attempt B takes over and finishes fast!
            time.sleep(1.3)
            stats = run_maintenance_cycle(
                settings=app.state.container.settings,
                db=app.state.container.db,
                storage=app.state.container.storage,
                audit=app.state.container.audit,
                emailer=app.state.container.emailer,
                webhooks=app.state.container.webhooks,
            )
            self.assertGreaterEqual(stats.get("recovered_finalizations", 0), 1, stats)

            winner_row = app.state.container.db.fetchone("SELECT status, signed_storage_key, signed_document_sha256 FROM signature_requests WHERE id = ?", (req_id,))
            self.assertEqual(winner_row["status"], "completed")
            winner_key = winner_row["signed_storage_key"]
            winner_sha = winner_row["signed_document_sha256"]
            # Must use a unique attempt path, NOT static signed.pdf.enc!
            self.assertRegex(winner_key, r"/signed_[a-f0-9]+\.pdf\.enc$", f"Expected unique attempt storage path, got {winner_key!r}")

            # Now let slow Attempt A finish stamping -> Attempt A loses conditional update and MUST delete its loser file!
            release_slow.set()
            ta.join(timeout=10)
            self.assertEqual(attempt_a_res, [200])

            # Verify DB still points to winner, winner file hash matches winner_sha, and ONLY 1 signed PDF exists on disk!
            final_row = app.state.container.db.fetchone("SELECT signed_storage_key, signed_document_sha256 FROM signature_requests WHERE id = ?", (req_id,))
            self.assertEqual(final_row["signed_storage_key"], winner_key)
            self.assertEqual(final_row["signed_document_sha256"], winner_sha)

            actual_bytes = app.state.container.storage.get_decrypted(winner_key)
            self.assertEqual(sha256_bytes(actual_bytes), winner_sha, "Winner signed PDF was overwritten by slow loser!")

            req_storage_dir = storage_dir / winner_key.rsplit("/", 1)[0]
            signed_files = list(req_storage_dir.glob("signed*.pdf.enc"))
            self.assertEqual(len(signed_files), 1, f"Loser file was not deleted! Found: {[p.name for p in signed_files]}")
        finally:
            release_slow.set()
            fin_mod.stamp_signed_pdf = orig_stamp  # type: ignore[assignment]

    # --- Item 4: Redact /sign/<token> and /api/v1/public/sign/<token> from Uvicorn, Caddy, and nginx access logs ---
    def test_audit4_04_redact_tokens_in_uvicorn_caddy_and_nginx_access_logs(self) -> None:
        access_records: list[str] = []

        class _MemHandler(logging.Handler):
            def emit(self, record: logging.LogRecord) -> None:
                access_records.append(self.format(record))

        _, base = self._spawn(access_log=True)
        acc_logger = logging.getLogger("uvicorn.access")
        mem_h = _MemHandler()
        acc_logger.addHandler(mem_h)
        try:
            live_tok = "LIVE_ACCESS_LOG_SECRET_TOKEN_987654321"
            requests.get(f"{base}/api/v1/public/sign/{live_tok}", timeout=5)
            requests.get(f"{base}/sign/{live_tok}", timeout=5)
            time.sleep(0.15)
        finally:
            acc_logger.removeHandler(mem_h)

        combined = "\n".join(access_records)
        self.assertIn("/sign/[REDACTED]", combined, f"Expected redacted /sign/[REDACTED] in uvicorn access log, got:\n{combined}")
        self.assertNotIn(live_tok, combined, f"CRITICAL: live signing token appeared in uvicorn.access log:\n{combined}")

        # Verify Caddyfile and nginx.conf both redact /sign/<token> in access logs
        caddy = (ROOT / "deploy" / "Caddyfile").read_text(encoding="utf-8")
        self.assertIn("log {", caddy)
        self.assertIn("[REDACTED]", caddy)
        self.assertIn("/sign/", caddy)

        nginx = (ROOT / "deploy" / "nginx.conf").read_text(encoding="utf-8")
        self.assertIn("map $request_uri", nginx)
        self.assertIn("[REDACTED]", nginx)
        self.assertIn("access_log", nginx)

    # --- Item 5: Outdated deploy-esign-azure.zip must be deleted ---
    def test_audit4_05_outdated_azure_zip_deleted(self) -> None:
        zip_path = ROOT / "deploy-esign-azure.zip"
        self.assertFalse(zip_path.exists(), f"Outdated deployment zip still exists: {zip_path}")


if __name__ == "__main__":
    unittest.main()
