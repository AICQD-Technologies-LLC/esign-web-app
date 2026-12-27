"""Third-audit regression tests covering Items 1 through 8.

Written BEFORE fixes to verify every single bug reproduces on the current code,
and re-run AFTER fixes to confirm complete resolution.
"""

from __future__ import annotations

import io
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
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
from app.email_service import EmailService
from app.audit import AuditLedger
from app.main import create_app
from app.security import extract_client_ip
from app.storage import build_storage
from app.webhooks import WebhookDispatcher
from app.worker import run_maintenance_cycle

ROOT = Path(__file__).resolve().parents[2]
SKILL_ROOT = ROOT.parent / "esign-agent-skill"
if str(SKILL_ROOT) not in sys.path:
    sys.path.insert(0, str(SKILL_ROOT))

try:
    from esign_skill import ESignClient, ESignConfig, ESignToolbox  # type: ignore[import-not-found]
    HAS_SKILL = True
except ImportError:
    HAS_SKILL = False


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


def _start_app(settings: Settings):
    port = _free_port()
    app = create_app(settings)
    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", proxy_headers=False)
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"
    for _ in range(50):
        try:
            if requests.get(f"{base}/api/v1/health", timeout=1).status_code == 200:
                break
        except Exception:
            time.sleep(0.08)
    return app, server, thread, base


class TestThirdAuditRegressions(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmpdir.name)
        self.db_url = os.getenv("TEST_DATABASE_URL") or f"sqlite:///{self.tmp / 'audit3.db'}"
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
            admin_email="owner@audit3.example",
            admin_password="OwnerStrong!Password2026",
            admin_name="Audit3 Owner",
        )
        params.update(overrides)
        app, srv, th, base = _start_app(Settings(**params))
        self._servers.append((srv, th))
        return app, base

    def _login(self, base: str, email: str, password: str, headers: dict | None = None) -> dict:
        r = requests.post(
            f"{base}/api/v1/auth/login",
            json={"email": email, "password": password},
            headers=headers or {},
            timeout=5,
        )
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def _upload_pdf(self, base: str, headers: dict, text: str = "AUDIT3 DOC") -> str:
        r = requests.post(
            f"{base}/api/v1/documents",
            headers=headers,
            files={"file": ("doc.pdf", _make_pdf(text), "application/pdf")},
            data={"title": text},
            timeout=5,
        )
        self.assertEqual(r.status_code, 201, r.text)
        return r.json()["document_id"]

    # --- Item 1 (CRITICAL): Zero token leaks in DB/API for owner/viewer/API-key; migration redacts old rows; API-key default require_otp=True ---
    def test_audit3_01_no_token_leaks_migration_redaction_and_api_key_default_otp(self) -> None:
        app, base = self._spawn(env="production", trusted_proxies=["127.0.0.1"])

        # Intercept outbound email transport in-memory to obtain real tokens sent to signers
        captured_urls: dict[str, list[str]] = {"invitation": [], "reminder": [], "completed": []}
        captured_otps: dict[str, str] = {}
        orig_send = app.state.container.emailer.send_email

        def spy_send(*, org, to_email, template_type, context, **kwargs):
            if context.get("signing_url") and template_type in captured_urls:
                captured_urls[template_type].append(str(context["signing_url"]))
            if template_type == "otp" and context.get("otp_code"):
                captured_otps[to_email.lower()] = str(context["otp_code"])
            return orig_send(org=org, to_email=to_email, template_type=template_type, context=context, **kwargs)

        app.state.container.emailer.send_email = spy_send  # type: ignore[method-assign]

        owner_tok = self._login(base, "owner@audit3.example", "OwnerStrong!Password2026")["access_token"]
        oh = {"Authorization": f"Bearer {owner_tok}"}

        viewer_email = f"viewer_{uuid.uuid4().hex[:8]}@audit3.example"
        requests.post(
            f"{base}/api/v1/users",
            headers=oh,
            json={"email": viewer_email, "full_name": "Viewer", "password": "ViewerStrong!2026", "role": "viewer"},
            timeout=5,
        )
        viewer_tok = self._login(base, viewer_email, "ViewerStrong!2026")["access_token"]
        vh = {"Authorization": f"Bearer {viewer_tok}"}

        api_key = requests.post(f"{base}/api/v1/api-keys", headers=oh, json={"name": "audit3-key"}, timeout=5).json()["api_key"]
        ah = {"X-API-Key": api_key}

        doc_id = self._upload_pdf(base, oh, "SECRET TOKEN TEST")

        # 1c. API key creating a request without specifying require_otp MUST default require_otp to True!
        req_api = requests.post(
            f"{base}/api/v1/signature-requests",
            headers=ah,
            json={
                "document_id": doc_id,
                "title": "API Default OTP",
                "workflow_mode": "sequential",
                "fields": [{"field_id": "s1", "field_type": "signature", "page": 1, "x": 100, "y": 150, "width": 160, "height": 30, "signer_role": "r1", "required": True}],
                "signers": [{"name": "ApiSigner", "email": "apisig@audit3.example", "role": "r1"}],
            },
            timeout=5,
        ).json()
        self.assertTrue(req_api["signers"][0]["require_otp"], "Requests created by API keys must default require_otp=True")

        # Create & run full sent -> reminded -> completed flow
        req = requests.post(
            f"{base}/api/v1/signature-requests",
            headers=oh,
            json={
                "document_id": doc_id,
                "title": "No Token Leak Flow",
                "workflow_mode": "sequential",
                "fields": [{"field_id": "s1", "field_type": "signature", "page": 1, "x": 100, "y": 150, "width": 160, "height": 30, "signer_role": "r1", "required": True}],
                "signers": [{"name": "Signer One", "email": "s1@audit3.example", "role": "r1", "require_otp": False}],
            },
            timeout=5,
        ).json()
        rid = req["request_id"]

        send_resp = requests.post(f"{base}/api/v1/signature-requests/{rid}/send", headers=oh, json={}, timeout=5)
        self.assertEqual(send_resp.status_code, 200, send_resp.text)
        rem_resp = requests.post(f"{base}/api/v1/signature-requests/{rid}/remind", headers=oh, json={"only_pending": True}, timeout=5)
        self.assertEqual(rem_resp.status_code, 200, rem_resp.text)

        self.assertEqual(len(captured_urls["invitation"]), 1)
        self.assertEqual(len(captured_urls["reminder"]), 1)
        sent_tok = urlparse(captured_urls["invitation"][0]).path.rsplit("/", 1)[-1]
        rem_tok = urlparse(captured_urls["reminder"][0]).path.rsplit("/", 1)[-1]

        # Complete signing using the rotated reminder link
        sub_resp = requests.post(
            f"{base}/api/v1/public/sign/{rem_tok}/submit",
            json={"consent_accepted": True, "field_values": {"s1": {"mode": "type", "text": "Signer One"}}},
            timeout=10,
        )
        self.assertEqual(sub_resp.status_code, 200, sub_resp.text)
        self.assertEqual(len(captured_urls["completed"]), 1)
        comp_tok = urlparse(captured_urls["completed"][0]).path.rsplit("/", 1)[-1]

        raw_tokens = [sent_tok, rem_tok, comp_tok]
        self.assertTrue(all(len(t) >= 20 for t in raw_tokens))

        # Check EVERY API response as owner, viewer, and API key — NONE may contain any raw token!
        for role_label, hdrs in [("owner", oh), ("viewer", vh), ("api_key", ah)]:
            endpoints = [
                f"/api/v1/email-deliveries?request_id={rid}",
                f"/api/v1/email-deliveries",
                f"/api/v1/signature-requests/{rid}",
                "/api/v1/documents",
                "/api/v1/dashboard/summary",
                "/api/v1/approvals",
            ]
            for ep in endpoints:
                resp = requests.get(f"{base}{ep}", headers=hdrs, timeout=5)
                body = resp.text
                for tok in raw_tokens:
                    self.assertNotIn(tok, body, f"CRITICAL LEAK: raw token appeared in {ep} for {role_label}!")

        for tok in raw_tokens:
            self.assertNotIn(tok, send_resp.text, "Raw token leaked in POST /send response!")
            self.assertNotIn(tok, rem_resp.text, "Raw token leaked in POST /remind response!")
            self.assertNotIn(tok, sub_resp.text, "Raw token leaked in POST /submit response!")

        # Check database tables directly: email_deliveries and audit_events MUST NOT store raw tokens!
        db_emails = app.state.container.db.fetchall("SELECT subject, body_preview FROM email_deliveries WHERE request_id = ?", (rid,))
        for row in db_emails:
            combined = f"{row['subject']} {row['body_preview']}"
            for tok in raw_tokens:
                self.assertNotIn(tok, combined, "CRITICAL LEAK: raw token persisted in email_deliveries!")

        db_audit = app.state.container.db.fetchall("SELECT payload_json FROM audit_events WHERE request_id = ?", (rid,))
        for row in db_audit:
            for tok in raw_tokens:
                self.assertNotIn(tok, row["payload_json"], "CRITICAL LEAK: raw token persisted in audit_events!")

        # 1b. Migration 003 redacts existing raw /sign/<token> rows in a legacy DB copy
        mig_db_path = self.tmp / "legacy_copy.db"
        legacy_db = Database(f"sqlite:///{mig_db_path}")
        # Apply only migrations 001 and 002 first
        mig_dir = ROOT / "backend" / "app" / "migrations"
        with legacy_db.connection() as conn:
            conn.execute("CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL)")
            for fname in ("001_initial_schema.sql", "002_security_hardening.sql"):
                conn.executescript((mig_dir / fname).read_text(encoding="utf-8"))
                conn.execute("INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)", (fname, utc_now_iso()))
            conn.execute(
                "INSERT INTO organizations (id, name, brand_color, created_at, updated_at) VALUES ('org_t', 'Org', '#0F4C81', ?, ?)",
                (utc_now_iso(), utc_now_iso()),
            )
            leaked_tok = "LEGACY_LIVE_TOKEN_999888777666"
            conn.execute(
                """
                INSERT INTO email_deliveries (
                    id, org_id, recipient_email, template_type, subject, body_preview, provider, status, created_at
                ) VALUES ('eml_legacy', 'org_t', 'u@example.com', 'invitation', 'Sign http://x/sign/LEGACY_LIVE_TOKEN_999888777666',
                          'Click here: https://sign.example.com/sign/LEGACY_LIVE_TOKEN_999888777666 to sign', 'console', 'sent', ?)
                """,
                (utc_now_iso(),),
            )
        applied = legacy_db.run_migrations()
        self.assertTrue(any("003_" in m for m in applied), f"Expected 003 migration to run, got {applied}")
        row = legacy_db.fetchone("SELECT subject, body_preview FROM email_deliveries WHERE id = 'eml_legacy'")
        self.assertNotIn(leaked_tok, row["body_preview"], "Migration 003 failed to redact legacy body_preview link!")
        self.assertNotIn(leaked_tok, row["subject"], "Migration 003 failed to redact legacy subject link!")

        # Approval UI must warn when OTP is disabled
        settings_tsx = (ROOT / "frontend" / "src" / "pages" / "SettingsPage.tsx").read_text(encoding="utf-8")
        self.assertIn("OTP", settings_tsx)
        self.assertRegex(settings_tsx, r"require_otp.*warning|OTP verification is disabled", "Approval screen must warn when require_otp is off")

    # --- Item 2: Cancel, decline, expire, and finalize 20-way race -> strictly ONE wins! ---
    def test_audit3_02_cancel_decline_expire_finalize_20_way_race(self) -> None:
        app, base = self._spawn()
        oh = {"Authorization": f"Bearer {self._login(base, 'owner@audit3.example', 'OwnerStrong!Password2026')['access_token']}"}
        doc_id = self._upload_pdf(base, oh, "20-WAY TERMINAL RACE")

        req_id = requests.post(
            f"{base}/api/v1/signature-requests",
            headers=oh,
            json={
                "document_id": doc_id,
                "title": "Terminal Race",
                "workflow_mode": "parallel",
                "fields": [
                    {"field_id": "s1", "field_type": "signature", "page": 1, "x": 100, "y": 150, "width": 160, "height": 30, "signer_role": "r1", "required": True},
                    {"field_id": "s2", "field_type": "signature", "page": 1, "x": 100, "y": 220, "width": 160, "height": 30, "signer_role": "r2", "required": True},
                ],
                "signers": [
                    {"name": "S1", "email": "r1@audit3.example", "role": "r1"},
                    {"name": "S2", "email": "r2@audit3.example", "role": "r2"},
                ],
            },
            timeout=5,
        ).json()["request_id"]
        sent = requests.post(f"{base}/api/v1/signature-requests/{req_id}/send", headers=oh, json={}, timeout=5).json()
        tok1 = urlparse(sent["signing_links"]["r1@audit3.example"]).path.rsplit("/", 1)[-1]
        tok2 = urlparse(sent["signing_links"]["r2@audit3.example"]).path.rsplit("/", 1)[-1]

        # Signer 1 signs first so Signer 2's submission triggers finalization
        self.assertEqual(
            requests.post(
                f"{base}/api/v1/public/sign/{tok1}/submit",
                json={"consent_accepted": True, "field_values": {"s1": {"mode": "type", "text": "S1"}}},
                timeout=5,
            ).status_code,
            200,
        )
        # Set expires_at to the past directly in DB so worker expire can ALSO race!
        past = (datetime.now(timezone.utc) - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        app.state.container.db.execute("UPDATE signature_requests SET expires_at = ? WHERE id = ?", (past, req_id))

        barrier = threading.Barrier(20)

        def worker_task(idx: int):
            barrier.wait()
            kind = idx % 4
            if kind == 0:
                return ("cancel", requests.post(f"{base}/api/v1/signature-requests/{req_id}/cancel", headers=oh, json={"reason": f"c{idx}", "notify_signers": True}, timeout=15).status_code)
            if kind == 1:
                return ("decline", requests.post(f"{base}/api/v1/public/sign/{tok2}/decline", json={"reason": f"d{idx}"}, timeout=15).status_code)
            if kind == 2:
                return ("finalize", requests.post(f"{base}/api/v1/public/sign/{tok2}/submit", json={"consent_accepted": True, "field_values": {"s2": {"mode": "type", "text": "S2"}}}, timeout=15).status_code)
            stats = run_maintenance_cycle(
                settings=app.state.container.settings,
                db=app.state.container.db,
                storage=app.state.container.storage,
                audit=app.state.container.audit,
                emailer=app.state.container.emailer,
                webhooks=app.state.container.webhooks,
            )
            return ("expire", 200 if stats["expired"] > 0 else 409)

        with ThreadPoolExecutor(max_workers=20) as pool:
            results = [f.result() for f in [pool.submit(worker_task, i) for i in range(20)]]

        winners = [r for r in results if r[1] == 200]
        self.assertEqual(len(winners), 1, f"Expected strictly 1 terminal winner across 20 simultaneous attempts, got {winners}")

        final_req = app.state.container.db.fetchone("SELECT status FROM signature_requests WHERE id = ?", (req_id,))
        self.assertIn(final_req["status"], {"canceled", "declined", "expired", "completed"})

        terminal_events = app.state.container.db.fetchall(
            "SELECT event_type FROM audit_events WHERE request_id = ? AND event_type IN ('request.canceled', 'signer.declined', 'request.expired', 'request.completed')",
            (req_id,),
        )
        self.assertEqual(len(terminal_events), 1, f"Multiple terminal audit events recorded: {terminal_events}")

        terminal_emails = app.state.container.db.fetchall(
            "SELECT template_type FROM email_deliveries WHERE request_id = ? AND template_type IN ('canceled', 'expired', 'completed')",
            (req_id,),
        )
        email_types = {e["template_type"] for e in terminal_emails}
        self.assertLessEqual(len(email_types), 1, f"Conflicting terminal email types sent: {email_types}")
        if email_types:
            self.assertEqual(next(iter(email_types)), final_req["status"])

    # --- Item 3: Email failure returns per-signer delivery status, warns in skill, allows resend ---
    def test_audit3_03_email_failure_per_signer_status_warning_and_resend(self) -> None:
        app, base = self._spawn()
        oh = {"Authorization": f"Bearer {self._login(base, 'owner@audit3.example', 'OwnerStrong!Password2026')['access_token']}"}
        api_key = requests.post(f"{base}/api/v1/api-keys", headers=oh, json={"name": "mailfail"}, timeout=5).json()["api_key"]
        doc_id = self._upload_pdf(base, oh, "EMAIL FAIL TEST")

        # Inject failure for bad@audit3.example on first attempt
        fail_bad = {"active": True}
        orig_send = app.state.container.emailer.send_email

        def flaky_send(*, org, to_email, template_type, context, request_id=None, signer_id=None, override_subject=None):
            if fail_bad["active"] and to_email == "bad@audit3.example":
                # Simulate SMTP failure through real EmailService persistence
                app.state.container.settings.email_provider = "webhook_api"
                app.state.container.settings.email_api_url = "http://127.0.0.1:1/unreachable"
                try:
                    return orig_send(org=org, to_email=to_email, template_type=template_type, context=context, request_id=request_id, signer_id=signer_id, override_subject=override_subject)
                finally:
                    app.state.container.settings.email_provider = "console"
                    app.state.container.settings.email_api_url = ""
            return orig_send(org=org, to_email=to_email, template_type=template_type, context=context, request_id=request_id, signer_id=signer_id, override_subject=override_subject)

        app.state.container.emailer.send_email = flaky_send  # type: ignore[method-assign]

        req = requests.post(
            f"{base}/api/v1/signature-requests",
            headers=oh,
            json={
                "document_id": doc_id,
                "title": "Mail Fail",
                "workflow_mode": "parallel",
                "fields": [
                    {"field_id": "s1", "field_type": "signature", "page": 1, "x": 100, "y": 150, "width": 160, "height": 30, "signer_role": "r1", "required": True},
                    {"field_id": "s2", "field_type": "signature", "page": 1, "x": 100, "y": 220, "width": 160, "height": 30, "signer_role": "r2", "required": True},
                ],
                "signers": [
                    {"name": "Good", "email": "good@audit3.example", "role": "r1"},
                    {"name": "Bad", "email": "bad@audit3.example", "role": "r2"},
                ],
            },
            timeout=5,
        ).json()
        rid = req["request_id"]
        bad_signer_id = next(s["signer_id"] for s in req["signers"] if s["email"] == "bad@audit3.example")

        if HAS_SKILL:
            tb = ESignToolbox(ESignClient(ESignConfig(api_base_url=f"{base}/api/v1", auth_mode="api_key", api_key=api_key, allowed_upload_dir=self.tmp, allow_private_urls=True)))
            gate = tb.call_tool("send_signature_request", {"request_id": rid})
            atok = requests.post(f"{base}/api/v1/approvals/{gate['data']['approval_id']}/approve", headers=oh, timeout=5).json()["approval_token"]
            res = tb.call_tool("send_signature_request", {"request_id": rid, "confirmed": True, "confirmation_token": atok})
            self.assertTrue(res["ok"], res)
            self.assertIn("email_deliveries", res["data"], "send must return per-signer email_deliveries")
            self.assertEqual(len(res["data"]["delivery_failures"]), 1)
            self.assertEqual(res["data"]["delivery_failures"][0]["email"], "bad@audit3.example")
            self.assertTrue(any("bad@audit3.example" in w for w in res["warnings"]), f"Skill must warn on email failure: {res['warnings']}")
        else:
            sent = requests.post(f"{base}/api/v1/signature-requests/{rid}/send", headers=oh, json={}, timeout=10).json()
            self.assertIn("email_deliveries", sent)
            self.assertEqual(len(sent["delivery_failures"]), 1)

        # Now recover email transport and resend to failed signer via remind endpoint
        fail_bad["active"] = False
        resend = requests.post(
            f"{base}/api/v1/signature-requests/{rid}/remind",
            headers=oh,
            json={"signer_ids": [bad_signer_id], "only_pending": True},
            timeout=5,
        )
        self.assertEqual(resend.status_code, 200, resend.text)
        rdata = resend.json()
        self.assertIn("email_deliveries", rdata)
        self.assertEqual(rdata["delivery_failures"], [])
        self.assertEqual(rdata["email_deliveries"][0]["status"], "sent")

    # --- Item 4: Double send WITHOUT Idempotency-Key -> conditional draft->sent, loser gets 409 ---
    def test_audit3_04_double_send_without_idempotency_key(self) -> None:
        app, base = self._spawn()
        oh = {"Authorization": f"Bearer {self._login(base, 'owner@audit3.example', 'OwnerStrong!Password2026')['access_token']}"}
        doc_id = self._upload_pdf(base, oh, "DOUBLE SEND")
        req_id = requests.post(
            f"{base}/api/v1/signature-requests",
            headers=oh,
            json={
                "document_id": doc_id,
                "title": "Double Send",
                "workflow_mode": "sequential",
                "fields": [{"field_id": "s1", "field_type": "signature", "page": 1, "x": 100, "y": 150, "width": 160, "height": 30, "signer_role": "r1", "required": True}],
                "signers": [{"name": "S1", "email": "ds@audit3.example", "role": "r1"}],
            },
            timeout=5,
        ).json()["request_id"]

        # Force race by pausing slightly inside emailer during send if lock wasn't used before send
        orig_send = app.state.container.emailer.send_email

        def slow_send(*args, **kwargs):
            time.sleep(0.15)
            return orig_send(*args, **kwargs)

        app.state.container.emailer.send_email = slow_send  # type: ignore[method-assign]

        barrier = threading.Barrier(6)

        def fire():
            barrier.wait()
            return requests.post(f"{base}/api/v1/signature-requests/{req_id}/send", headers=oh, json={}, timeout=15).status_code

        with ThreadPoolExecutor(max_workers=6) as pool:
            codes = [f.result() for f in [pool.submit(fire) for _ in range(6)]]

        self.assertEqual(codes.count(200), 1, f"Expected strictly 1 winner (200), got {codes}")
        self.assertEqual(codes.count(409), 5, f"Expected 5 losers (409), got {codes}")
        emails = app.state.container.db.fetchall("SELECT id FROM email_deliveries WHERE request_id = ?", (req_id,))
        self.assertEqual(len(emails), 1, f"Expected 1 invitation email, got {len(emails)}")

    # --- Item 5: Validate expires_at as real future date with timezone on create, edit, and send ---
    def test_audit3_05_validate_expires_at_future_with_timezone(self) -> None:
        app, base = self._spawn()
        oh = {"Authorization": f"Bearer {self._login(base, 'owner@audit3.example', 'OwnerStrong!Password2026')['access_token']}"}
        doc_id = self._upload_pdf(base, oh, "EXPIRES VALIDATION")

        bad_dates = [
            "2028-01-01T00:00:00",      # naive (missing timezone)
            "2020-01-01T00:00:00Z",     # in the past
            "2028-02-30T00:00:00Z",     # impossible calendar date
            "not-a-date",               # garbage
        ]
        # 5a. Reject on create
        for bad in bad_dates:
            r = requests.post(
                f"{base}/api/v1/signature-requests",
                headers=oh,
                json={"document_id": doc_id, "title": "Bad Exp", "expires_at": bad},
                timeout=5,
            )
            self.assertEqual(r.status_code, 400, f"Create must reject expires_at={bad!r} with 400, got {r.status_code}: {r.text}")

        # Valid future TZ-aware date succeeds
        future_iso = (datetime.now(timezone.utc) + timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
        req_id = requests.post(
            f"{base}/api/v1/signature-requests",
            headers=oh,
            json={
                "document_id": doc_id,
                "title": "Good Exp",
                "expires_at": future_iso,
                "fields": [{"field_id": "s1", "field_type": "signature", "page": 1, "x": 100, "y": 150, "width": 160, "height": 30, "signer_role": "r1", "required": True}],
                "signers": [{"name": "A", "email": "exp@audit3.example", "role": "r1"}],
            },
            timeout=5,
        ).json()["request_id"]

        # 5b. Reject on draft edit (PATCH)
        for bad in bad_dates:
            r = requests.patch(f"{base}/api/v1/signature-requests/{req_id}", headers=oh, json={"expires_at": bad}, timeout=5)
            self.assertEqual(r.status_code, 400, f"Edit must reject expires_at={bad!r} with 400, got {r.status_code}: {r.text}")

        # 5c. Reject on send if stored draft expires_at is now in the past
        past_iso = (datetime.now(timezone.utc) - timedelta(seconds=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        app.state.container.db.execute("UPDATE signature_requests SET expires_at = ? WHERE id = ?", (past_iso, req_id))
        r_send = requests.post(f"{base}/api/v1/signature-requests/{req_id}/send", headers=oh, json={}, timeout=5)
        self.assertEqual(r_send.status_code, 400, f"Send must reject expired draft expires_at with 400, got {r_send.status_code}: {r_send.text}")

    # --- Item 6: Crash recovery — kill process mid-finalize, worker recovers stale lease & stale idempotency ---
    def test_audit3_06_crash_recovery_mid_finalize_and_stale_idempotency_lease(self) -> None:
        # Use a dedicated file-backed DB (or TEST_DATABASE_URL) shared between parent and killed child process
        db_url = os.getenv("TEST_DATABASE_URL") or f"sqlite:///{self.tmp / 'crash_recovery.db'}"
        storage_dir = self.tmp / "crash_storage"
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
            admin_email="owner@crash.example",
            admin_password="OwnerStrong!Password2026",
            admin_name="Crash Owner",
            idempotency_lease_seconds=1,
            finalization_lease_seconds=1,
        )
        app, srv, th, base = _start_app(cfg)
        self._servers.append((srv, th))

        oh = {"Authorization": f"Bearer {self._login(base, 'owner@crash.example', 'OwnerStrong!Password2026')['access_token']}"}
        doc_id = self._upload_pdf(base, oh, "CRASH RECOVERY PDF")
        req_id = requests.post(
            f"{base}/api/v1/signature-requests",
            headers=oh,
            json={
                "document_id": doc_id,
                "title": "Crash Recovery",
                "workflow_mode": "sequential",
                "fields": [{"field_id": "s1", "field_type": "signature", "page": 1, "x": 100, "y": 150, "width": 160, "height": 30, "signer_role": "r1", "required": True}],
                "signers": [{"name": "Crash Signer", "email": "crash@audit3.example", "role": "r1"}],
            },
            timeout=5,
        ).json()["request_id"]
        sent = requests.post(f"{base}/api/v1/signature-requests/{req_id}/send", headers=oh, json={}, timeout=5).json()
        tok = urlparse(sent["signing_links"]["crash@audit3.example"]).path.rsplit("/", 1)[-1]

        # Spawn a REAL separate OS server process that pauses mid-finalize, writes a marker file,
        # and gets hard-killed mid-request via proc.kill()!
        child_port = _free_port()
        marker_file = self.tmp / "mid_finalize.marker"
        child_script = self.tmp / "crash_child.py"
        child_script.write_text(
            f"""
import os, sys, time, uvicorn
os.environ["ESIGN_SKIP_DEFAULT_APP"] = "1"
sys.path.insert(0, {str(ROOT / "backend")!r})
from pathlib import Path
from app.config import Settings
from app.main import create_app
import app.finalization as fin_mod

cfg = Settings(
    env="development",
    public_base_url="http://127.0.0.1",
    database_url={db_url!r},
    local_storage_dir=Path({str(storage_dir)!r}),
    storage_backend="local",
    email_provider="console",
    secret_key={self.strong_secret!r},
    storage_encryption_key={self.strong_enc!r},
    idempotency_lease_seconds=1,
    finalization_lease_seconds=1,
)
orig_fin = fin_mod.finalize_completed_request
def stall_fin(*args, **kwargs):
    Path({str(marker_file)!r}).write_text("MID_FINALIZE_STALLED", encoding="utf-8")
    time.sleep(30)
    return orig_fin(*args, **kwargs)
fin_mod.finalize_completed_request = stall_fin

app = create_app(cfg)
uvicorn.run(app, host="127.0.0.1", port={child_port}, log_level="error", proxy_headers=False)
""",
            encoding="utf-8",
        )
        proc = subprocess.Popen(
            [sys.executable, "-u", str(child_script)],
        )
        submit_debug: list[str] = []
        try:
            child_base = f"http://127.0.0.1:{child_port}"
            ready = False
            start_deadline = time.monotonic() + 10.0
            while time.monotonic() < start_deadline:
                if proc.poll() is not None:
                    break
                try:
                    if requests.get(f"{child_base}/api/v1/health", timeout=0.5).status_code == 200:
                        ready = True
                        break
                except Exception:
                    time.sleep(0.1)
            self.assertTrue(ready, f"Child server failed to start (rc={proc.poll()})")

            # Fire POST /submit in a background thread so we can kill the server process mid-finalize!
            def _fire_submit():
                try:
                    r = requests.post(
                        f"{child_base}/api/v1/public/sign/{tok}/submit",
                        json={"consent_accepted": True, "field_values": {"s1": {"mode": "type", "text": "Crash Signer"}}},
                        timeout=10,
                    )
                    submit_debug.append(f"HTTP {r.status_code}: {r.text}")
                except Exception as exc:
                    submit_debug.append(f"EXC: {exc}")

            sub_th = threading.Thread(target=_fire_submit, daemon=True)
            sub_th.start()

            deadline = time.monotonic() + 8.0
            while not marker_file.is_file() and time.monotonic() < deadline and not submit_debug:
                time.sleep(0.05)

            self.assertTrue(
                marker_file.is_file(),
                f"Child did not reach mid-finalize; submit={submit_debug}, rc={proc.poll()}",
            )
            # Hard-kill child process mid-finalize!
            proc.kill()
            proc.wait(timeout=5)
            sub_th.join(timeout=3)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)

        # Verify request is NOT marked completed yet (crash interrupted finalization!)
        mid_row = app.state.container.db.fetchone("SELECT status, finalizing_lease_until FROM signature_requests WHERE id = ?", (req_id,))
        self.assertNotEqual(mid_row["status"], "completed")
        self.assertIsNotNone(mid_row["finalizing_lease_until"])

        # Also plant a stale idempotency reservation with an already-expired lease
        stale_key = f"stale-idem-{uuid.uuid4().hex[:8]}"
        org_row = app.state.container.db.fetchone("SELECT org_id FROM signature_requests WHERE id = ?", (req_id,))
        past_lease = (datetime.now(timezone.utc) - timedelta(seconds=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        app.state.container.db.execute(
            """
            INSERT INTO idempotency_records (org_id, endpoint, idem_key, request_hash, status_code, response_json, lease_expires_at, created_at)
            VALUES (?, 'POST:/signature-requests', ?, 'oldhash', 0, '', ?, ?)
            """,
            (org_row["org_id"], stale_key, past_lease, past_lease),
        )

        # Wait for the 1s finalization lease to expire, then run worker recovery!
        time.sleep(1.3)
        stats = run_maintenance_cycle(
            settings=cfg,
            db=app.state.container.db,
            storage=app.state.container.storage,
            audit=app.state.container.audit,
            emailer=app.state.container.emailer,
            webhooks=app.state.container.webhooks,
        )
        self.assertGreaterEqual(stats.get("recovered_finalizations", 0), 1, f"Worker did not recover crashed finalization: {stats}")
        self.assertGreaterEqual(stats.get("recovered_idempotency", 0), 1, f"Worker did not clear stale idempotency lease: {stats}")

        done_row = app.state.container.db.fetchone("SELECT status, signed_storage_key, audit_cert_storage_key FROM signature_requests WHERE id = ?", (req_id,))
        self.assertEqual(done_row["status"], "completed")
        self.assertIsNotNone(done_row["signed_storage_key"])
        self.assertIsNotNone(done_row["audit_cert_storage_key"])

        # Stale idempotency key is cleared and reusable cleanly
        r_reuse = requests.post(
            f"{base}/api/v1/signature-requests",
            headers={**oh, "Idempotency-Key": stale_key},
            json={"document_id": doc_id, "title": "After Stale Recovery"},
            timeout=5,
        )
        self.assertEqual(r_reuse.status_code, 201, r_reuse.text)

    # --- Item 7: Strip ports from X-Forwarded-For (IPv4:port and [IPv6]:port) ---
    def test_audit3_07_xff_strip_ipv4_and_ipv6_ports(self) -> None:
        # 7a. Direct unit checks for IPv4:port and [IPv6]:port
        self.assertEqual(
            extract_client_ip("127.0.0.1:41234", "198.51.100.77:54321, 10.0.0.5:8080", ["127.0.0.1", "10.0.0.0/8"]),
            "198.51.100.77",
        )
        self.assertEqual(
            extract_client_ip("[::1]:41234", "[2001:db8::42]:44321, [::1]:8080", ["::1"]),
            "2001:db8::42",
        )

        # 7b. Live HTTP check: audit log & rate limiter use stripped IP without port!
        app, base = self._spawn(trusted_proxies=["127.0.0.1", "10.0.0.0/8"], rate_limit_per_minute=3)
        self._login(
            base,
            "owner@audit3.example",
            "OwnerStrong!Password2026",
            headers={"X-Forwarded-For": "203.0.113.88:60123, 10.0.0.2:443"},
        )
        ev = app.state.container.db.fetchone("SELECT ip_address FROM audit_events WHERE event_type = 'auth.login' ORDER BY seq DESC LIMIT 1")
        self.assertEqual(ev["ip_address"], "203.0.113.88")

        # Varying ephemeral client ports for the SAME IP must hit the SAME rate-limit bucket!
        statuses = [
            requests.get(f"{base}/api/v1/health", headers={"X-Forwarded-For": f"203.0.113.88:{60200 + i}"}, timeout=5).status_code
            for i in range(4)
        ]
        self.assertIn(429, statuses, f"Different ports on same client IP bypassed rate limiter: {statuses}")

    # --- Item 8: Public copy default DB filename restored to esign.db ---
    def test_audit3_08_public_copy_default_db_filename_esign_db(self) -> None:
        public_cfg = ROOT.parent / "tmp" / "github_release" / "esign-web-app" / "backend" / "app" / "config.py"
        if not public_cfg.is_file():
            # Running inside public repo itself
            public_cfg = ROOT / "backend" / "app" / "config.py"
        txt = public_cfg.read_text(encoding="utf-8")
        self.assertNotIn("esign_skill.db", txt, "Public copy must not use esign_skill.db")
        if "Open E-Sign" in txt:
            self.assertIn("sqlite:///./data/esign.db", txt, "Public copy must default to sqlite:///./data/esign.db")


if __name__ == "__main__":
    unittest.main()
