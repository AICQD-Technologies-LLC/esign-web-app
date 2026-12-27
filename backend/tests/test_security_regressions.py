"""Regression test suite covering Issues 1-14 and server-side Issue 16.

Written BEFORE fixes to verify every bug reproduces on the current codebase,
and re-run AFTER fixes to confirm complete resolution.
"""

from __future__ import annotations

import io
import os
import re
import socket
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse

import requests
import uvicorn
from pypdf import PdfReader
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas

from app.audit import AuditLedger
from app.config import Settings
from app.database import Database
from app.email_service import EmailService
from app.main import create_app
from app.storage import EncryptedLocalStorage
from app.security import DocumentCipher
from app.worker import run_maintenance_cycle
from app.webhooks import WebhookDispatcher


def _make_pdf_with_text(text: str) -> bytes:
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
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", proxy_headers=False))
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


class TestWebAppSecurityRegressions(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmpdir.name)
        self.db_url = os.getenv("TEST_DATABASE_URL") or f"sqlite:///{self.tmp / 'reg.db'}"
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
            rate_limit_per_minute=1000,
            seed_demo=False,
            admin_email="owner@test.example",
            admin_password="OwnerStrong!Password2026",
            admin_name="Test Owner",
        )
        params.update(overrides)
        settings = Settings(**params)
        app, srv, th, base = _start_app(settings)
        self._servers.append((srv, th))
        return app, base

    def _login(self, base: str, email: str, password: str) -> dict:
        r = requests.post(f"{base}/api/v1/auth/login", json={"email": email, "password": password}, timeout=5)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    # --- Issue 1: Default owner account, opt-in demo seeding, password change, disable user ---
    def test_issue_01_demo_seeding_and_user_lifecycle(self) -> None:
        # 1a. Default Settings() must NOT seed demo data
        self.assertFalse(Settings().seed_demo, "Demo seeding must be off by default")

        # 1b. Production must refuse seed_demo=True
        with self.assertRaises(RuntimeError):
            create_app(
                Settings(
                    env="production",
                    database_url=f"sqlite:///{self.tmp / 'prod1.db'}",
                    local_storage_dir=self.tmp / "p1s",
                    secret_key=self.strong_secret,
                    storage_encryption_key=self.strong_enc,
                    seed_demo=True,
                )
            )

        # 1c. Production refuses to start if known demo user still has default password
        demo_db_path = self.tmp / "prod_demo_check.db"
        create_app(
            Settings(
                env="development",
                database_url=f"sqlite:///{demo_db_path}",
                local_storage_dir=self.tmp / "pds",
                secret_key=self.strong_secret,
                storage_encryption_key=self.strong_enc,
                seed_demo=True,
            )
        )
        with self.assertRaises(RuntimeError):
            create_app(
                Settings(
                    env="production",
                    database_url=f"sqlite:///{demo_db_path}",
                    local_storage_dir=self.tmp / "pds",
                    secret_key=self.strong_secret,
                    storage_encryption_key=self.strong_enc,
                    seed_demo=False,
                )
            )

        # 1d. Password change invalidates existing JWT; disabling user invalidates JWT + API keys
        _, base = self._spawn()
        owner_tok = self._login(base, "owner@test.example", "OwnerStrong!Password2026")["access_token"]
        oh = {"Authorization": f"Bearer {owner_tok}"}

        # Create a member user + API key
        u = requests.post(
            f"{base}/api/v1/users",
            headers=oh,
            json={"email": "m1@test.example", "full_name": "Member One", "password": "MemberInit!2026", "role": "admin"},
            timeout=5,
        )
        self.assertEqual(u.status_code, 201, u.text)
        uid = u.json()["id"]

        m_tok = self._login(base, "m1@test.example", "MemberInit!2026")["access_token"]
        mh = {"Authorization": f"Bearer {m_tok}"}
        api_key = requests.post(f"{base}/api/v1/api-keys", headers=mh, json={"name": "m1-key"}, timeout=5).json()["api_key"]

        # Change password -> old JWT must be rejected
        cp = requests.post(
            f"{base}/api/v1/auth/change-password",
            headers=mh,
            json={"current_password": "MemberInit!2026", "new_password": "MemberNew!Pass2026"},
            timeout=5,
        )
        self.assertEqual(cp.status_code, 200, cp.text)
        self.assertEqual(requests.get(f"{base}/api/v1/auth/me", headers=mh, timeout=5).status_code, 401)

        # Re-login with new password, then disable user -> JWT and API key must both fail
        m_tok2 = self._login(base, "m1@test.example", "MemberNew!Pass2026")["access_token"]
        dis = requests.post(f"{base}/api/v1/users/{uid}/disable", headers=oh, timeout=5)
        self.assertEqual(dis.status_code, 200, dis.text)
        self.assertEqual(requests.get(f"{base}/api/v1/auth/me", headers={"Authorization": f"Bearer {m_tok2}"}, timeout=5).status_code, 401)
        self.assertEqual(requests.get(f"{base}/api/v1/documents", headers={"X-API-Key": api_key}, timeout=5).status_code, 401)

    # --- Issue 2: Document swap after signing ---
    def test_issue_02_document_swap_after_signing_uses_pinned_version(self) -> None:
        _, base = self._spawn()
        tok = self._login(base, "owner@test.example", "OwnerStrong!Password2026")["access_token"]
        h = {"Authorization": f"Bearer {tok}"}

        v1_pdf = _make_pdf_with_text("ORIGINAL_AGREEMENT_V1_MARKER")
        v2_pdf = _make_pdf_with_text("SWAPPED_TAMPERED_V2_MARKER")

        up = requests.post(f"{base}/api/v1/documents", headers=h, files={"file": ("doc.pdf", v1_pdf, "application/pdf")}, data={"title": "Pinned NDA"}, timeout=5)
        doc_id = up.json()["document_id"]
        v1_sha = up.json()["sha256"]

        fields = [
            {"field_id": "sig_a", "field_type": "signature", "page": 1, "x": 120, "y": 170, "width": 160, "height": 30, "signer_role": "party_a", "required": True},
            {"field_id": "sig_b", "field_type": "signature", "page": 1, "x": 120, "y": 240, "width": 160, "height": 30, "signer_role": "party_b", "required": True},
        ]
        req = requests.post(
            f"{base}/api/v1/signature-requests",
            headers=h,
            json={
                "document_id": doc_id,
                "title": "Pinned NDA",
                "workflow_mode": "sequential",
                "fields": fields,
                "signers": [
                    {"name": "Signer A", "email": "sa@test.example", "role": "party_a", "routing_order": 1},
                    {"name": "Signer B", "email": "sb@test.example", "role": "party_b", "routing_order": 2},
                ],
            },
            timeout=5,
        ).json()
        req_id = req["request_id"]
        sent = requests.post(f"{base}/api/v1/signature-requests/{req_id}/send", headers=h, json={}, timeout=5).json()
        tok_a = urlparse(sent["signing_links"]["sa@test.example"]).path.rsplit("/", 1)[-1]

        # Signer A signs v1
        sub_a = requests.post(
            f"{base}/api/v1/public/sign/{tok_a}/submit",
            json={"consent_accepted": True, "field_values": {"sig_a": {"mode": "type", "text": "Signer A"}}},
            timeout=5,
        ).json()
        tok_b = urlparse(sub_a["dev_next_signing_links"]["sb@test.example"]).path.rsplit("/", 1)[-1]

        # Malicious/accidental v2 upload AFTER Signer A signed!
        v2_up = requests.post(
            f"{base}/api/v1/documents/{doc_id}/versions",
            headers=h,
            files={"file": ("doc_v2.pdf", v2_pdf, "application/pdf")},
            data={"change_note": "Swap attempt"},
            timeout=5,
        )
        self.assertEqual(v2_up.status_code, 201)

        # Signer B must STILL see v1!
        pdf_b = requests.get(f"{base}/api/v1/public/sign/{tok_b}/pdf", timeout=5)
        self.assertEqual(pdf_b.headers["X-Content-SHA256"], v1_sha)
        self.assertIn("ORIGINAL_AGREEMENT_V1_MARKER", PdfReader(io.BytesIO(pdf_b.content)).pages[0].extract_text())

        # Signer B signs -> finalized PDF must STILL contain V1 and NOT V2
        sub_b = requests.post(
            f"{base}/api/v1/public/sign/{tok_b}/submit",
            json={"consent_accepted": True, "field_values": {"sig_b": {"mode": "type", "text": "Signer B"}}},
            timeout=10,
        )
        self.assertEqual(sub_b.status_code, 200, sub_b.text)
        final_pdf = requests.get(f"{base}/api/v1/signature-requests/{req_id}/document", headers=h, timeout=10).content
        final_text = PdfReader(io.BytesIO(final_pdf)).pages[0].extract_text()
        self.assertIn("ORIGINAL_AGREEMENT_V1_MARKER", final_text)
        self.assertNotIn("SWAPPED_TAMPERED_V2_MARKER", final_text)

    # --- Issue 3: Signature overwrite & shared field assignment ---
    def test_issue_03_signature_overwrite_and_unassigned_field_rejected(self) -> None:
        _, base = self._spawn()
        tok = self._login(base, "owner@test.example", "OwnerStrong!Password2026")["access_token"]
        h = {"Authorization": f"Bearer {tok}"}

        doc_id = requests.post(
            f"{base}/api/v1/documents",
            headers=h,
            files={"file": ("doc.pdf", _make_pdf_with_text("OVERWRITE TEST"), "application/pdf")},
            timeout=5,
        ).json()["document_id"]

        # Shared unassigned field between 2 signers must be rejected before send
        bad_req = requests.post(
            f"{base}/api/v1/signature-requests",
            headers=h,
            json={
                "document_id": doc_id,
                "title": "Shared Field",
                "workflow_mode": "parallel",
                "fields": [{"field_id": "shared_sig", "field_type": "signature", "page": 1, "x": 100, "y": 150, "width": 160, "height": 30}],
                "signers": [
                    {"name": "A", "email": "a@test.example", "role": "signer"},
                    {"name": "B", "email": "b@test.example", "role": "signer"},
                ],
            },
            timeout=5,
        ).json()
        bad_send = requests.post(f"{base}/api/v1/signature-requests/{bad_req['request_id']}/send", headers=h, json={}, timeout=5)
        self.assertEqual(bad_send.status_code, 400, f"Shared field should fail validation: {bad_send.text}")

        # Separate roles: Signer B tries to overwrite Signer A's field -> must be rejected
        req = requests.post(
            f"{base}/api/v1/signature-requests",
            headers=h,
            json={
                "document_id": doc_id,
                "title": "Distinct Fields",
                "workflow_mode": "parallel",
                "fields": [
                    {"field_id": "sig_a", "field_type": "signature", "page": 1, "x": 100, "y": 150, "width": 160, "height": 30, "signer_role": "party_a"},
                    {"field_id": "sig_b", "field_type": "signature", "page": 1, "x": 100, "y": 220, "width": 160, "height": 30, "signer_role": "party_b"},
                ],
                "signers": [
                    {"name": "A", "email": "a2@test.example", "role": "party_a"},
                    {"name": "B", "email": "b2@test.example", "role": "party_b"},
                ],
            },
            timeout=5,
        ).json()
        sent = requests.post(f"{base}/api/v1/signature-requests/{req['request_id']}/send", headers=h, json={}, timeout=5).json()
        tok_b = urlparse(sent["signing_links"]["b2@test.example"]).path.rsplit("/", 1)[-1]
        attack = requests.post(
            f"{base}/api/v1/public/sign/{tok_b}/submit",
            json={
                "consent_accepted": True,
                "field_values": {
                    "sig_b": {"mode": "type", "text": "B Legit"},
                    "sig_a": {"mode": "type", "text": "FORGED BY B"},
                },
            },
            timeout=5,
        )
        self.assertIn(attack.status_code, (400, 403), f"Cross-signer field overwrite must be rejected: {attack.text}")

    # --- Issue 4: Insecure default secrets refused in production ---
    def test_issue_04_insecure_secrets_refused_in_production(self) -> None:
        # Short secret
        with self.assertRaises(RuntimeError):
            create_app(
                Settings(
                    env="production",
                    database_url=f"sqlite:///{self.tmp / 'sec1.db'}",
                    local_storage_dir=self.tmp / "s1",
                    secret_key="too-short",
                    storage_encryption_key=self.strong_enc,
                    seed_demo=False,
                )
            )
        # Built-in default secret
        with self.assertRaises(RuntimeError):
            create_app(
                Settings(
                    env="production",
                    database_url=f"sqlite:///{self.tmp / 'sec2.db'}",
                    local_storage_dir=self.tmp / "s2",
                    seed_demo=False,
                )
            )
        # CHANGE_ME placeholder in PostgreSQL password
        with self.assertRaises(RuntimeError):
            create_app(
                Settings(
                    env="production",
                    database_url="postgresql://esign:CHANGE_ME_STRONG_PASSWORD@localhost:5432/esign",
                    local_storage_dir=self.tmp / "s3",
                    secret_key=self.strong_secret,
                    storage_encryption_key=self.strong_enc,
                    seed_demo=False,
                )
            )

    # --- Issue 5: Audit chain concurrency across separate connections ---
    def test_issue_05_audit_chain_concurrent_events_no_fork(self) -> None:
        db_file = self.tmp / "concurrent_audit.db"
        url = os.getenv("TEST_DATABASE_URL") or f"sqlite:///{db_file}"
        db_init = Database(url)
        db_init.run_migrations()
        org_id = f"org_race_{int(time.time() * 1000)}"

        def write_one(idx: int) -> None:
            # Separate Database instance per worker simulates multi-process contention!
            db = Database(url)
            ledger = AuditLedger(db)
            ledger.record(org_id=org_id, actor_type="system", event_type=f"race.evt.{idx}", payload={"i": idx})

        with ThreadPoolExecutor(max_workers=12) as pool:
            futs = [pool.submit(write_one, i) for i in range(45)]
            for f in futs:
                f.result()

        ok, count, err = AuditLedger(db_init).verify_org_chain(org_id)
        self.assertTrue(ok, f"Audit hash chain forked under concurrency: {err}")
        self.assertEqual(count, 45)

    # --- Issue 6: PostgreSQL-safe SQL (no INSERT OR REPLACE / INSERT OR IGNORE) ---
    def test_issue_06_no_sqlite_only_insert_or_syntax(self) -> None:
        app_dir = Path(__file__).resolve().parents[1] / "app"
        offenders = []
        for py in app_dir.rglob("*.py"):
            txt = py.read_text(encoding="utf-8")
            if re.search(r"INSERT\s+OR\s+(REPLACE|IGNORE)", txt, re.IGNORECASE):
                offenders.append(py.name)
        self.assertEqual(offenders, [], f"SQLite-only INSERT OR syntax found in: {offenders}")

    # --- Issue 7: OTP security, rate limits, newest-only, consent/decline gate, no prod signing_links ---
    def test_issue_07_otp_hardening_and_no_prod_signing_links(self) -> None:
        app, base = self._spawn()
        tok = self._login(base, "owner@test.example", "OwnerStrong!Password2026")["access_token"]
        h = {"Authorization": f"Bearer {tok}"}

        doc_id = requests.post(
            f"{base}/api/v1/documents",
            headers=h,
            files={"file": ("doc.pdf", _make_pdf_with_text("OTP TEST"), "application/pdf")},
            timeout=5,
        ).json()["document_id"]
        req = requests.post(
            f"{base}/api/v1/signature-requests",
            headers=h,
            json={
                "document_id": doc_id,
                "title": "OTP Doc",
                "workflow_mode": "sequential",
                "fields": [{"field_id": "s1", "field_type": "signature", "page": 1, "x": 100, "y": 150, "width": 160, "height": 30, "signer_role": "signer"}],
                "signers": [{"name": "OTP User", "email": "otp@test.example", "role": "signer", "require_otp": True}],
            },
            timeout=5,
        ).json()
        sent = requests.post(f"{base}/api/v1/signature-requests/{req['request_id']}/send", headers=h, json={}, timeout=5).json()
        sign_tok = urlparse(sent["signing_links"]["otp@test.example"]).path.rsplit("/", 1)[-1]

        # Consent and decline MUST be blocked (403) before OTP verification!
        self.assertEqual(
            requests.post(f"{base}/api/v1/public/sign/{sign_tok}/consent", json={"accepted": True}, timeout=5).status_code,
            403,
        )
        self.assertEqual(
            requests.post(f"{base}/api/v1/public/sign/{sign_tok}/decline", json={"reason": "no"}, timeout=5).status_code,
            403,
        )

        # Request OTP #1 -> response MUST NOT leak code, and email_deliveries MUST NOT store code
        otp1 = requests.post(f"{base}/api/v1/public/sign/{sign_tok}/otp/request", timeout=5)
        self.assertEqual(otp1.status_code, 200)
        self.assertNotIn("dev_otp_code", otp1.json(), "OTP code must never be exposed in API responses")
        deliveries = requests.get(f"{base}/api/v1/email-deliveries", headers=h, params={"request_id": req["request_id"]}, timeout=5).json()["items"]
        otp_deliveries = [d for d in deliveries if d["template_type"] == "otp"]
        self.assertGreaterEqual(len(otp_deliveries), 1)
        self.assertIsNone(re.search(r"\b\d{6}\b", otp_deliveries[0]["subject"] + " " + otp_deliveries[0]["body_preview"]), "OTP code leaked in email_deliveries!")

        # 3 wrong guesses on code #1, request code #2, 2 more wrong guesses -> locked out (cumulative across codes)
        for _ in range(3):
            requests.post(f"{base}/api/v1/public/sign/{sign_tok}/otp/verify", json={"code": "000001"}, timeout=5)
        requests.post(f"{base}/api/v1/public/sign/{sign_tok}/otp/request", timeout=5)
        for _ in range(2):
            requests.post(f"{base}/api/v1/public/sign/{sign_tok}/otp/verify", json={"code": "000002"}, timeout=5)
        locked = requests.post(f"{base}/api/v1/public/sign/{sign_tok}/otp/verify", json={"code": "000003"}, timeout=5)
        self.assertEqual(locked.status_code, 429, f"Expected cumulative OTP lockout, got {locked.status_code}: {locked.text}")

    # --- Issue 8: Signature validation & double-submit protection ---
    def test_issue_08_signature_validation_rejects_empty_or_malformed(self) -> None:
        _, base = self._spawn()
        tok = self._login(base, "owner@test.example", "OwnerStrong!Password2026")["access_token"]
        h = {"Authorization": f"Bearer {tok}"}

        doc_id = requests.post(
            f"{base}/api/v1/documents",
            headers=h,
            files={"file": ("doc.pdf", _make_pdf_with_text("SIG VAL"), "application/pdf")},
            timeout=5,
        ).json()["document_id"]
        req = requests.post(
            f"{base}/api/v1/signature-requests",
            headers=h,
            json={
                "document_id": doc_id,
                "title": "Sig Validation",
                "workflow_mode": "sequential",
                "fields": [{"field_id": "s1", "field_type": "signature", "page": 1, "x": 100, "y": 150, "width": 160, "height": 30, "signer_role": "signer"}],
                "signers": [{"name": "Val User", "email": "val@test.example", "role": "signer"}],
            },
            timeout=5,
        ).json()
        sent = requests.post(f"{base}/api/v1/signature-requests/{req['request_id']}/send", headers=h, json={}, timeout=5).json()
        sign_tok = urlparse(sent["signing_links"]["val@test.example"]).path.rsplit("/", 1)[-1]

        # Empty typed text rejected
        r1 = requests.post(
            f"{base}/api/v1/public/sign/{sign_tok}/submit",
            json={"consent_accepted": True, "field_values": {"s1": {"mode": "type", "text": "   "}}},
            timeout=5,
        )
        self.assertEqual(r1.status_code, 400, f"Blank signature should be 400: {r1.text}")

        # Malformed image data URL rejected BEFORE marking signer signed
        r2 = requests.post(
            f"{base}/api/v1/public/sign/{sign_tok}/submit",
            json={"consent_accepted": True, "field_values": {"s1": {"mode": "draw", "image_data_url": "data:image/png;base64,NOT_VALID_PNG!!!"}}},
            timeout=5,
        )
        self.assertEqual(r2.status_code, 400, f"Malformed PNG should be 400: {r2.text}")

        # Signer must still be unsigned and able to submit valid signature cleanly
        r3 = requests.post(
            f"{base}/api/v1/public/sign/{sign_tok}/submit",
            json={"consent_accepted": True, "field_values": {"s1": {"mode": "type", "text": "Val User"}}},
            timeout=10,
        )
        self.assertEqual(r3.status_code, 200, r3.text)

    # --- Issue 9 & 10: Reminder rotates token, completion link works accountless, unsigned download 409 ---
    def test_issue_09_and_10_reminder_rotation_completion_link_and_409_unsigned(self) -> None:
        app, base = self._spawn()
        captured_urls: dict[str, str] = {}
        orig_send = app.state.container.emailer.send_email

        def spy_send(*, org, to_email, template_type, context, **kwargs):
            if context.get("signing_url"):
                captured_urls[template_type] = str(context["signing_url"])
            return orig_send(org=org, to_email=to_email, template_type=template_type, context=context, **kwargs)

        app.state.container.emailer.send_email = spy_send  # type: ignore[method-assign]
        tok = self._login(base, "owner@test.example", "OwnerStrong!Password2026")["access_token"]
        h = {"Authorization": f"Bearer {tok}"}

        doc_id = requests.post(
            f"{base}/api/v1/documents",
            headers=h,
            files={"file": ("doc.pdf", _make_pdf_with_text("REMINDER LINK TEST"), "application/pdf")},
            timeout=5,
        ).json()["document_id"]
        req = requests.post(
            f"{base}/api/v1/signature-requests",
            headers=h,
            json={
                "document_id": doc_id,
                "title": "Link Test",
                "workflow_mode": "sequential",
                "fields": [{"field_id": "s1", "field_type": "signature", "page": 1, "x": 100, "y": 150, "width": 160, "height": 30, "signer_role": "signer"}],
                "signers": [{"name": "Link User", "email": "link@test.example", "role": "signer"}],
            },
            timeout=5,
        ).json()
        req_id = req["request_id"]

        # Issue 10: Downloading signed doc while draft MUST return 409
        self.assertEqual(requests.get(f"{base}/api/v1/signature-requests/{req_id}/document", headers=h, timeout=5).status_code, 409)

        sent = requests.post(f"{base}/api/v1/signature-requests/{req_id}/send", headers=h, json={}, timeout=5).json()
        old_tok = urlparse(sent["signing_links"]["link@test.example"]).path.rsplit("/", 1)[-1]

        # Still 409 while sent (unsigned)
        self.assertEqual(requests.get(f"{base}/api/v1/signature-requests/{req_id}/document", headers=h, timeout=5).status_code, 409)

        # Issue 9: Reminder rotates token -> old token revoked (410), new token works (200)
        rem = requests.post(f"{base}/api/v1/signature-requests/{req_id}/remind", headers=h, json={"only_pending": True}, timeout=5)
        self.assertEqual(rem.status_code, 200, rem.text)
        self.assertEqual(requests.get(f"{base}/api/v1/public/sign/{old_tok}", timeout=5).status_code, 410)

        deliveries = requests.get(f"{base}/api/v1/email-deliveries", headers=h, params={"request_id": req_id}, timeout=5).json()["items"]
        rem_email = next(d for d in deliveries if d["template_type"] == "reminder")
        new_tok = urlparse(captured_urls["reminder"]).path.rsplit("/", 1)[-1]
        self.assertNotEqual(new_tok, old_tok)
        self.assertNotIn(new_tok, rem_email["body_preview"], "Reminder token MUST be redacted in email_deliveries!")
        self.assertIn("/sign/[REDACTED]", rem_email["body_preview"])
        self.assertEqual(requests.get(f"{base}/api/v1/public/sign/{new_tok}", timeout=5).status_code, 200)

        # Sign and check completion email sends working accountless link while redacting token in email_deliveries
        sub = requests.post(
            f"{base}/api/v1/public/sign/{new_tok}/submit",
            json={"consent_accepted": True, "field_values": {"s1": {"mode": "type", "text": "Link User"}}},
            timeout=10,
        )
        self.assertEqual(sub.status_code, 200)
        comp_tok = urlparse(captured_urls["completed"]).path.rsplit("/", 1)[-1]
        self.assertEqual(requests.get(f"{base}/api/v1/public/sign/{comp_tok}/completed-pdf", timeout=5).status_code, 200)
        deliveries2 = requests.get(f"{base}/api/v1/email-deliveries", headers=h, params={"request_id": req_id}, timeout=5).json()["items"]
        comp_email = next(d for d in deliveries2 if d["template_type"] == "completed")
        self.assertNotIn(comp_tok, comp_email["body_preview"], "Completion token MUST be redacted in email_deliveries!")
        self.assertIn("/sign/[REDACTED]", comp_email["body_preview"])

    # --- Issue 11: Editing signers after send ---
    def test_issue_11_edit_signers_after_send_invites_new_and_protects_signed(self) -> None:
        _, base = self._spawn()
        tok = self._login(base, "owner@test.example", "OwnerStrong!Password2026")["access_token"]
        h = {"Authorization": f"Bearer {tok}"}

        doc_id = requests.post(
            f"{base}/api/v1/documents",
            headers=h,
            files={"file": ("doc.pdf", _make_pdf_with_text("EDIT SIGNERS"), "application/pdf")},
            timeout=5,
        ).json()["document_id"]
        req = requests.post(
            f"{base}/api/v1/signature-requests",
            headers=h,
            json={
                "document_id": doc_id,
                "title": "Edit Signers",
                "workflow_mode": "sequential",
                "fields": [
                    {"field_id": "s1", "field_type": "signature", "page": 1, "x": 100, "y": 150, "width": 160, "height": 30, "signer_role": "r1"},
                    {"field_id": "s2", "field_type": "signature", "page": 1, "x": 100, "y": 220, "width": 160, "height": 30, "signer_role": "r2"},
                ],
                "signers": [
                    {"name": "First", "email": "first@test.example", "role": "r1", "routing_order": 1},
                    {"name": "OldSecond", "email": "old2@test.example", "role": "r2", "routing_order": 2},
                ],
            },
            timeout=5,
        ).json()
        req_id = req["request_id"]
        sent = requests.post(f"{base}/api/v1/signature-requests/{req_id}/send", headers=h, json={}, timeout=5).json()
        tok1 = urlparse(sent["signing_links"]["first@test.example"]).path.rsplit("/", 1)[-1]
        sub1 = requests.post(
            f"{base}/api/v1/public/sign/{tok1}/submit",
            json={"consent_accepted": True, "field_values": {"s1": {"mode": "type", "text": "First"}}},
            timeout=5,
        ).json()
        old_tok2 = urlparse(sub1["dev_next_signing_links"]["old2@test.example"]).path.rsplit("/", 1)[-1]

        # Replace unsigned second signer -> old2 token revoked AND new2 invited!
        upd = requests.put(
            f"{base}/api/v1/signature-requests/{req_id}/signers",
            headers=h,
            json={
                "workflow_mode": "sequential",
                "signers": [
                    {"name": "NewSecond", "email": "new2@test.example", "role": "r2", "routing_order": 2},
                ],
            },
            timeout=5,
        )
        self.assertEqual(upd.status_code, 200, upd.text)
        # Old second signer's token must be revoked (404/410)
        self.assertIn(requests.get(f"{base}/api/v1/public/sign/{old_tok2}", timeout=5).status_code, (404, 410))
        # New second signer must already be invited (not stuck in pending!)
        new_signer = next(s for s in upd.json()["signers"] if s["email"] == "new2@test.example")
        self.assertEqual(new_signer["status"], "invited")

    # --- Issue 12: Server-side Idempotency-Key ---
    def test_issue_12_idempotency_key_enforced(self) -> None:
        _, base = self._spawn()
        tok = self._login(base, "owner@test.example", "OwnerStrong!Password2026")["access_token"]
        h = {"Authorization": f"Bearer {tok}", "Idempotency-Key": "idem-key-001"}

        doc_id = requests.post(
            f"{base}/api/v1/documents",
            headers={"Authorization": f"Bearer {tok}"},
            files={"file": ("doc.pdf", _make_pdf_with_text("IDEM TEST"), "application/pdf")},
            timeout=5,
        ).json()["document_id"]
        payload = {"document_id": doc_id, "title": "Idem Request A", "workflow_mode": "sequential"}
        r1 = requests.post(f"{base}/api/v1/signature-requests", headers=h, json=payload, timeout=5)
        r2 = requests.post(f"{base}/api/v1/signature-requests", headers=h, json=payload, timeout=5)
        self.assertEqual(r1.status_code, 201)
        self.assertEqual(r2.status_code, 201)
        self.assertEqual(r1.json()["request_id"], r2.json()["request_id"], "Same Idempotency-Key must replay first result")

        # Different body with same key -> 409 Conflict
        r3 = requests.post(f"{base}/api/v1/signature-requests", headers=h, json={**payload, "title": "Different Title"}, timeout=5)
        self.assertEqual(r3.status_code, 409, f"Different body with same Idempotency-Key must return 409, got {r3.status_code}")

    # --- Issue 13: Trusted proxies for XFF & strict login rate limit ---
    def test_issue_13_xff_untrusted_ignored_and_login_rate_limit(self) -> None:
        app, base = self._spawn()
        # Spoof X-Forwarded-For from untrusted peer
        tok = requests.post(
            f"{base}/api/v1/auth/login",
            headers={"X-Forwarded-For": "203.0.113.99"},
            json={"email": "owner@test.example", "password": "OwnerStrong!Password2026"},
            timeout=5,
        ).json()["access_token"]
        ev = app.state.container.db.fetchone("SELECT ip_address FROM audit_events WHERE event_type = 'auth.login' ORDER BY seq DESC LIMIT 1")
        self.assertNotEqual(ev["ip_address"], "203.0.113.99", "Untrusted X-Forwarded-For must NOT be trusted!")

        # Strict login rate limit (should block well before 1000 general limit, e.g., <=10 failed attempts)
        hit_429 = False
        for i in range(12):
            r = requests.post(
                f"{base}/api/v1/auth/login",
                json={"email": "owner@test.example", "password": f"WrongPass!{i}"},
                timeout=5,
            )
            if r.status_code == 429:
                hit_429 = True
                break
        self.assertTrue(hit_429, "Strict login rate limit did not trigger within 12 attempts")

    # --- Issue 14: Webhook SSRF, Email HTML escaping, full retention purge ---
    def test_issue_14_webhook_ssrf_html_escape_and_retention_purge(self) -> None:
        _, base = self._spawn()
        tok = self._login(base, "owner@test.example", "OwnerStrong!Password2026")["access_token"]
        h = {"Authorization": f"Bearer {tok}"}

        # 14a. Private/loopback webhook URL rejected
        wh = requests.post(f"{base}/api/v1/webhooks", headers=h, json={"url": "http://127.0.0.1:9999/hook", "events": ["*"]}, timeout=5)
        self.assertEqual(wh.status_code, 400, f"Loopback webhook URL must be rejected: {wh.text}")
        wh2 = requests.post(f"{base}/api/v1/webhooks", headers=h, json={"url": "http://169.254.169.254/latest/meta-data/", "events": ["*"]}, timeout=5)
        self.assertEqual(wh2.status_code, 400)

        # 14b. Email HTML escapes org/signer/message strings
        db = Database(f"sqlite:///{self.tmp / 'esc.db'}")
        db.run_migrations()
        emailer = EmailService(Settings(email_provider="console"), db)
        html_out = emailer.render_html(
            {"id": "o1", "name": "<script>alert(1)</script>", "brand_color": "#0F4C81"},
            "Hello <b>Signer</b>",
        )
        self.assertNotIn("<script>", html_out)
        self.assertIn("&lt;script&gt;", html_out)

        # 14c. Retention purge deletes old versions AND signed/certificate blobs
        db2 = Database(f"sqlite:///{self.tmp / 'ret.db'}")
        db2.run_migrations()
        store = EncryptedLocalStorage(self.tmp / "ret_store", DocumentCipher(self.strong_enc))
        audit = AuditLedger(db2)
        old_ts = (datetime.now(timezone.utc) - timedelta(days=40)).strftime("%Y-%m-%dT%H:%M:%SZ")
        db2.execute(
            "INSERT INTO organizations (id, name, retention_days, auto_delete_expired, created_at, updated_at) VALUES ('o1','Org',30,1,?,?)",
            (old_ts, old_ts),
        )
        db2.execute(
            "INSERT INTO users (id, org_id, email, full_name, role, password_hash, created_at, updated_at) VALUES ('u1','o1','u@e.com','U','owner','h',?,?)",
            (old_ts, old_ts),
        )
        store.put_encrypted("o1/d1/v1.enc", b"%PDF-1.7\nv1")
        store.put_encrypted("o1/d1/v2.enc", b"%PDF-1.7\nv2")
        store.put_encrypted("o1/r1/signed.enc", b"%PDF-1.7\nsig")
        store.put_encrypted("o1/r1/cert.enc", b"%PDF-1.7\ncert")
        db2.execute(
            "INSERT INTO documents (id, org_id, owner_user_id, title, filename, current_version, sha256, page_count, file_size_bytes, storage_key, created_at, updated_at) VALUES ('d1','o1','u1','D','d.pdf',2,'abc',1,10,'o1/d1/v2.enc',?,?)",
            (old_ts, old_ts),
        )
        db2.execute(
            "INSERT INTO document_versions (id, document_id, version_number, sha256, page_count, file_size_bytes, storage_key, created_by, created_at) VALUES ('v1','d1',1,'a',1,10,'o1/d1/v1.enc','u1',?)",
            (old_ts,),
        )
        db2.execute(
            "INSERT INTO document_versions (id, document_id, version_number, sha256, page_count, file_size_bytes, storage_key, created_by, created_at) VALUES ('v2','d1',2,'b',1,10,'o1/d1/v2.enc','u1',?)",
            (old_ts,),
        )
        db2.execute(
            "INSERT INTO signature_requests (id, org_id, created_by, document_id, title, status, workflow_mode, signed_storage_key, audit_cert_storage_key, created_at, updated_at) VALUES ('r1','o1','u1','d1','R','completed','sequential','o1/r1/signed.enc','o1/r1/cert.enc',?,?)",
            (old_ts, old_ts),
        )
        run_maintenance_cycle(
            settings=Settings(email_provider="console"),
            db=db2,
            storage=store,
            audit=audit,
            emailer=EmailService(Settings(email_provider="console"), db2),
            webhooks=WebhookDispatcher(db2),
        )
        for key in ("o1/d1/v1.enc", "o1/d1/v2.enc", "o1/r1/signed.enc", "o1/r1/cert.enc"):
            with self.assertRaises(FileNotFoundError, msg=f"Retention failed to delete {key}"):
                store.get_decrypted(key)

    # --- Issue 16 (Server-side): Human-only single-use content-bound approval gate ---
    def test_issue_16_server_enforced_human_approval_gate(self) -> None:
        _, base = self._spawn()
        human_tok = self._login(base, "owner@test.example", "OwnerStrong!Password2026")["access_token"]
        hh = {"Authorization": f"Bearer {human_tok}"}
        api_key = requests.post(f"{base}/api/v1/api-keys", headers=hh, json={"name": "agent"}, timeout=5).json()["api_key"]
        ah = {"X-API-Key": api_key}

        doc_id = requests.post(
            f"{base}/api/v1/documents",
            headers=ah,
            files={"file": ("doc.pdf", _make_pdf_with_text("APPROVAL TEST"), "application/pdf")},
            timeout=5,
        ).json()["document_id"]
        req = requests.post(
            f"{base}/api/v1/signature-requests",
            headers=ah,
            json={
                "document_id": doc_id,
                "title": "Agent Approval NDA",
                "workflow_mode": "sequential",
                "fields": [{"field_id": "s1", "field_type": "signature", "page": 1, "x": 100, "y": 150, "width": 160, "height": 30, "signer_role": "signer"}],
                "signers": [{"name": "Bob", "email": "bob@test.example", "role": "signer"}],
            },
            timeout=5,
        ).json()
        req_id = req["request_id"]

        # API key trying to send WITHOUT human approval MUST fail (428)
        r_unapproved = requests.post(f"{base}/api/v1/signature-requests/{req_id}/send", headers=ah, json={}, timeout=5)
        self.assertEqual(r_unapproved.status_code, 428, f"Agent send without human approval must be 428: {r_unapproved.text}")

        # Create pending approval request -> includes live summary (recipients, title, sha256, etc.)
        appr = requests.post(
            f"{base}/api/v1/approvals",
            headers=ah,
            json={"action": "send_signature_request", "request_id": req_id, "payload": {}},
            timeout=5,
        )
        self.assertEqual(appr.status_code, 201, appr.text)
        appr_data = appr.json()
        self.assertIn("document_sha256", appr_data["summary"])
        self.assertIn("signers", appr_data["summary"])
        appr_id = appr_data["approval_id"]

        # API key CANNOT approve its own request! (403)
        self_approve = requests.post(f"{base}/api/v1/approvals/{appr_id}/approve", headers=ah, timeout=5)
        self.assertEqual(self_approve.status_code, 403, f"API key must NOT be allowed to approve: {self_approve.text}")

        # Signed-in human approves -> returns single-use approval_token
        human_approve = requests.post(f"{base}/api/v1/approvals/{appr_id}/approve", headers=hh, timeout=5)
        self.assertEqual(human_approve.status_code, 200, human_approve.text)
        approval_token = human_approve.json()["approval_token"]

        # Modifying draft AFTER approval invalidates the content hash!
        requests.patch(f"{base}/api/v1/signature-requests/{req_id}", headers=ah, json={"title": "Tampered Title"}, timeout=5)
        tampered_send = requests.post(
            f"{base}/api/v1/signature-requests/{req_id}/send",
            headers=ah,
            json={"confirmation_token": approval_token},
            timeout=5,
        )
        self.assertIn(tampered_send.status_code, (409, 428), f"Tampered content must invalidate approval: {tampered_send.text}")


if __name__ == "__main__":
    unittest.main()
