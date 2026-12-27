"""Fifth-audit regression tests covering Email Outbox, Retry Caps, Retention,
In-Transaction signer.signed, Interrupted Invitations, v1.0.0 Upgrade, and Dual Workers.

Written BEFORE fixes to reproduce every issue on the current code,
and re-run AFTER fixes to confirm complete resolution on SQLite and PostgreSQL.
"""

from __future__ import annotations

import io
import json
import os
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

from app.audit import AuditLedger
from app.config import Settings
from app.database import Database, utc_now_iso
from app.email_service import EmailService
from app.main import create_app
from app.security import DocumentCipher, hash_password, hash_token, sha256_bytes
from app.storage import EncryptedLocalStorage
from app.webhooks import WebhookDispatcher
from app.worker import run_maintenance_cycle

ROOT = Path(__file__).resolve().parents[2]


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
        uvicorn.Config(
            app,
            host="127.0.0.1",
            port=port,
            log_level="warning",
            access_log=False,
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


class TestFifthAuditRegressions(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmpdir.name)
        self.db_url = os.getenv("TEST_DATABASE_URL") or f"sqlite:///{self.tmp / 'audit5.db'}"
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
            admin_email="owner@audit5.example",
            admin_password="OwnerStrong!Password2026",
            admin_name="Audit5 Owner",
        )
        params.update(overrides)
        app, srv, th, base = _start_app(Settings(**params))
        self._servers.append((srv, th))
        return app, base

    def _login(self, base: str, email: str, password: str) -> dict:
        r = requests.post(f"{base}/api/v1/auth/login", json={"email": email, "password": password}, timeout=5)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def _upload_pdf(self, base: str, headers: dict, text: str = "AUDIT5 DOC") -> str:
        r = requests.post(
            f"{base}/api/v1/documents",
            headers=headers,
            files={"file": ("doc.pdf", _make_pdf(text), "application/pdf")},
            data={"title": text},
            timeout=5,
        )
        self.assertEqual(r.status_code, 201, r.text)
        return r.json()["document_id"]

    # --- Test 1: Worker runs while completion emails are being sent -> exactly 2 emails, 0 dead links ---
    def test_audit5_01_worker_during_completion_emails_2_emails_0_dead_links(self) -> None:
        app, base = self._spawn()
        oh = {"Authorization": f"Bearer {self._login(base, 'owner@audit5.example', 'OwnerStrong!Password2026')['access_token']}"}
        doc_id = self._upload_pdf(base, oh, "COMPLETION RACE")

        req_id = requests.post(
            f"{base}/api/v1/signature-requests",
            headers=oh,
            json={
                "document_id": doc_id,
                "title": "Completion Email Race",
                "workflow_mode": "parallel",
                "fields": [
                    {"field_id": "s1", "field_type": "signature", "page": 1, "x": 100, "y": 150, "width": 160, "height": 30, "signer_role": "r1", "required": True},
                    {"field_id": "s2", "field_type": "signature", "page": 1, "x": 100, "y": 220, "width": 160, "height": 30, "signer_role": "r2", "required": True},
                ],
                "signers": [
                    {"name": "S1", "email": "c1@audit5.example", "role": "r1"},
                    {"name": "S2", "email": "c2@audit5.example", "role": "r2"},
                ],
            },
            timeout=5,
        ).json()["request_id"]
        sent = requests.post(f"{base}/api/v1/signature-requests/{req_id}/send", headers=oh, json={}, timeout=5).json()
        tok1 = urlparse(sent["signing_links"]["c1@audit5.example"]).path.rsplit("/", 1)[-1]
        tok2 = urlparse(sent["signing_links"]["c2@audit5.example"]).path.rsplit("/", 1)[-1]

        # Signer 1 signs first
        r1 = requests.post(
            f"{base}/api/v1/public/sign/{tok1}/submit",
            json={"consent_accepted": True, "field_values": {"s1": {"mode": "type", "text": "S1"}}},
            timeout=5,
        )
        self.assertEqual(r1.status_code, 200, r1.text)

        # Hook emailer so that while the first completion email is mid-flight, the worker runs concurrently!
        captured_comp_urls: list[tuple[str, str]] = []
        cap_lock = threading.Lock()
        orig_send = app.state.container.emailer.send_email
        worker_triggered = {"done": False}
        worker_errors: list[Exception] = []

        def intercept_send(*, org, to_email, template_type, context, request_id=None, signer_id=None, override_subject=None):
            if template_type == "completed" and request_id == req_id:
                run_worker_now = False
                with cap_lock:
                    if not worker_triggered["done"]:
                        worker_triggered["done"] = True
                        run_worker_now = True
                if run_worker_now:
                    # Run worker WHILE this completion email is actively in flight!
                    def _run_w():
                        try:
                            run_maintenance_cycle(
                                settings=app.state.container.settings,
                                db=app.state.container.db,
                                storage=app.state.container.storage,
                                audit=app.state.container.audit,
                                emailer=app.state.container.emailer,
                                webhooks=app.state.container.webhooks,
                            )
                        except Exception as exc:
                            worker_errors.append(exc)

                    wt = threading.Thread(target=_run_w, daemon=True)
                    wt.start()
                    wt.join(timeout=10)
                res = orig_send(
                    org=org,
                    to_email=to_email,
                    template_type=template_type,
                    context=context,
                    request_id=request_id,
                    signer_id=signer_id,
                    override_subject=override_subject,
                )
                with cap_lock:
                    captured_comp_urls.append((to_email, str(context.get("signing_url") or "")))
                return res
            return orig_send(
                org=org,
                to_email=to_email,
                template_type=template_type,
                context=context,
                request_id=request_id,
                signer_id=signer_id,
                override_subject=override_subject,
            )

        app.state.container.emailer.send_email = intercept_send  # type: ignore[method-assign]
        try:
            r2 = requests.post(
                f"{base}/api/v1/public/sign/{tok2}/submit",
                json={"consent_accepted": True, "field_values": {"s2": {"mode": "type", "text": "S2"}}},
                timeout=15,
            )
            self.assertEqual(r2.status_code, 200, r2.text)
            self.assertEqual(r2.json()["request_status"], "completed")
        finally:
            app.state.container.emailer.send_email = orig_send  # type: ignore[method-assign]

        self.assertEqual(worker_errors, [])
        self.assertTrue(worker_triggered["done"])

        # Assert: EXACTLY 2 completion emails total, and ZERO dead links!
        comp_deliveries = app.state.container.db.fetchall(
            "SELECT * FROM email_deliveries WHERE request_id = ? AND template_type = 'completed'",
            (req_id,),
        )
        self.assertEqual(len(comp_deliveries), 2, f"Expected exactly 2 completion emails, got {len(comp_deliveries)}")
        self.assertEqual(len(captured_comp_urls), 2, f"Expected 2 captured completion URLs, got {captured_comp_urls}")

        # Verify email_outbox exists, has 2 sent rows, and NEVER stores raw tokens
        outbox_rows = app.state.container.db.fetchall(
            "SELECT * FROM email_outbox WHERE request_id = ? AND template_type = 'completed'",
            (req_id,),
        )
        self.assertEqual(len(outbox_rows), 2)
        self.assertTrue(all(r["status"] == "sent" for r in outbox_rows))

        for email_addr, url in captured_comp_urls:
            tok = urlparse(url).path.rsplit("/", 1)[-1]
            self.assertTrue(len(tok) >= 20, f"Invalid completion link for {email_addr}: {url}")
            # Must not be stored raw in email_outbox
            for ob in outbox_rows:
                self.assertNotIn(tok, json.dumps(ob, default=str))
            dl = requests.get(f"{base}/api/v1/public/sign/{tok}/completed-pdf", timeout=5)
            self.assertEqual(dl.status_code, 200, f"Dead completion link for {email_addr} (status={dl.status_code})!")

    # --- Test 2: Worker runs between a signature and the next invitation -> 1 signed event, 1 invitation ---
    def test_audit5_02_worker_between_signature_and_next_invite_1_signed_1_invite(self) -> None:
        app, base = self._spawn()
        oh = {"Authorization": f"Bearer {self._login(base, 'owner@audit5.example', 'OwnerStrong!Password2026')['access_token']}"}
        doc_id = self._upload_pdf(base, oh, "SEQ INTERLEAVE")

        req_id = requests.post(
            f"{base}/api/v1/signature-requests",
            headers=oh,
            json={
                "document_id": doc_id,
                "title": "Sequential Race",
                "workflow_mode": "sequential",
                "fields": [
                    {"field_id": "s1", "field_type": "signature", "page": 1, "x": 100, "y": 150, "width": 160, "height": 30, "signer_role": "r1", "required": True},
                    {"field_id": "s2", "field_type": "signature", "page": 1, "x": 100, "y": 220, "width": 160, "height": 30, "signer_role": "r2", "required": True},
                ],
                "signers": [
                    {"name": "Seq1", "email": "seq1@audit5.example", "role": "r1", "routing_order": 1},
                    {"name": "Seq2", "email": "seq2@audit5.example", "role": "r2", "routing_order": 2},
                ],
            },
            timeout=5,
        ).json()["request_id"]
        sent = requests.post(f"{base}/api/v1/signature-requests/{req_id}/send", headers=oh, json={}, timeout=5).json()
        tok1 = urlparse(sent["signing_links"]["seq1@audit5.example"]).path.rsplit("/", 1)[-1]

        s2_urls: list[str] = []
        orig_esend = app.state.container.emailer.send_email

        def spy_esend(*, org, to_email, template_type, context, **kwargs):
            if to_email == "seq2@audit5.example" and template_type == "invitation":
                s2_urls.append(str(context.get("signing_url") or ""))
            return orig_esend(org=org, to_email=to_email, template_type=template_type, context=context, **kwargs)

        # Hook WebhookDispatcher.dispatch('signer.signed') which fires right BETWEEN Signer 1's signature
        # commit and the API dispatching Signer 2's invitation!
        orig_wh = app.state.container.webhooks.dispatch
        signed_count_when_worker_ran = {"before_worker": -1}

        def run_worker_in_between(org_id, event_type, payload):
            if event_type == "signer.signed" and payload.get("request_id") == req_id:
                # Item 3: signer.signed MUST ALREADY exist in DB because it was written in the SAME transaction!
                evs = app.state.container.db.fetchall(
                    "SELECT id FROM audit_events WHERE request_id = ? AND event_type = 'signer.signed'",
                    (req_id,),
                )
                signed_count_when_worker_ran["before_worker"] = len(evs)
                run_maintenance_cycle(
                    settings=app.state.container.settings,
                    db=app.state.container.db,
                    storage=app.state.container.storage,
                    audit=app.state.container.audit,
                    emailer=app.state.container.emailer,
                    webhooks=app.state.container.webhooks,
                )
            return orig_wh(org_id, event_type, payload)

        app.state.container.emailer.send_email = spy_esend  # type: ignore[method-assign]
        app.state.container.webhooks.dispatch = run_worker_in_between  # type: ignore[method-assign]
        try:
            r1 = requests.post(
                f"{base}/api/v1/public/sign/{tok1}/submit",
                json={"consent_accepted": True, "field_values": {"s1": {"mode": "type", "text": "Seq1"}}},
                timeout=10,
            )
            self.assertEqual(r1.status_code, 200, r1.text)
        finally:
            app.state.container.emailer.send_email = orig_esend  # type: ignore[method-assign]
            app.state.container.webhooks.dispatch = orig_wh  # type: ignore[method-assign]

        # Exactly 1 signer.signed event (already present before worker ran!) and 1 invitation for Signer 2!
        self.assertEqual(signed_count_when_worker_ran["before_worker"], 1, "signer.signed was not committed in the same transaction as the signature!")
        signed_events = app.state.container.db.fetchall(
            "SELECT id FROM audit_events WHERE request_id = ? AND event_type = 'signer.signed'",
            (req_id,),
        )
        self.assertEqual(len(signed_events), 1, f"Expected 1 signer.signed event, got {len(signed_events)}")

        s2_deliveries = app.state.container.db.fetchall(
            "SELECT id FROM email_deliveries WHERE request_id = ? AND recipient_email = 'seq2@audit5.example' AND template_type = 'invitation'",
            (req_id,),
        )
        self.assertEqual(len(s2_deliveries), 1, f"Expected exactly 1 invitation for Signer 2, got {len(s2_deliveries)}")
        self.assertEqual(len(s2_urls), 1)
        tok2 = urlparse(s2_urls[0]).path.rsplit("/", 1)[-1]
        self.assertEqual(requests.get(f"{base}/api/v1/public/sign/{tok2}", timeout=5).status_code, 200)

    # --- Test 3: Mail server down for 100 worker cycles -> at most 5 attempts, increasing delays, failed status + manual resend ---
    def test_audit5_03_mail_server_down_100_cycles_at_most_5_attempts_and_manual_resend(self) -> None:
        app, base = self._spawn()
        oh = {"Authorization": f"Bearer {self._login(base, 'owner@audit5.example', 'OwnerStrong!Password2026')['access_token']}"}
        doc_id = self._upload_pdf(base, oh, "MAIL DOWN 100")

        req_id = requests.post(
            f"{base}/api/v1/signature-requests",
            headers=oh,
            json={
                "document_id": doc_id,
                "title": "Mail Down 100 Cycles",
                "workflow_mode": "sequential",
                "fields": [{"field_id": "s1", "field_type": "signature", "page": 1, "x": 100, "y": 150, "width": 160, "height": 30, "signer_role": "r1", "required": True}],
                "signers": [{"name": "Down", "email": "down@audit5.example", "role": "r1"}],
            },
            timeout=5,
        ).json()["request_id"]

        # Simulate mail server down via EmailService
        mail_down = {"active": True}
        orig_send = app.state.container.emailer.send_email
        delivered_urls: list[str] = []

        def flaky_send(*, org, to_email, template_type, context, request_id=None, signer_id=None, override_subject=None):
            if mail_down["active"]:
                app.state.container.settings.email_provider = "webhook_api"
                app.state.container.settings.email_api_url = "http://127.0.0.1:1/mail-down"
                try:
                    return orig_send(
                        org=org,
                        to_email=to_email,
                        template_type=template_type,
                        context=context,
                        request_id=request_id,
                        signer_id=signer_id,
                        override_subject=override_subject,
                    )
                finally:
                    app.state.container.settings.email_provider = "console"
                    app.state.container.settings.email_api_url = ""
            if context.get("signing_url"):
                delivered_urls.append(str(context["signing_url"]))
            return orig_send(
                org=org,
                to_email=to_email,
                template_type=template_type,
                context=context,
                request_id=request_id,
                signer_id=signer_id,
                override_subject=override_subject,
            )

        app.state.container.emailer.send_email = flaky_send  # type: ignore[method-assign]
        try:
            send_resp = requests.post(f"{base}/api/v1/signature-requests/{req_id}/send", headers=oh, json={}, timeout=10)
            self.assertEqual(send_resp.status_code, 200, send_resp.text)

            # Item 4: Signer MUST still be 'pending' (NOT 'invited') when email failed!
            signer_row = app.state.container.db.fetchone(
                "SELECT status FROM request_signers WHERE request_id = ? AND email = 'down@audit5.example'",
                (req_id,),
            )
            self.assertEqual(signer_row["status"], "pending", "Signer must not count as invited when email failed!")

            # Check initial outbox row exists and records increasing backoff delays across retries
            ob = app.state.container.db.fetchone(
                "SELECT * FROM email_outbox WHERE request_id = ? AND template_type = 'invitation'",
                (req_id,),
            )
            self.assertIsNotNone(ob, "email_outbox row missing!")
            self.assertEqual(ob["attempt_count"], 1)
            self.assertEqual(ob["status"], "pending")

            observed_delays: list[float] = []
            prev_next = datetime.fromisoformat(ob["next_attempt_at"].replace("Z", "+00:00"))
            prev_upd = datetime.fromisoformat(ob["updated_at"].replace("Z", "+00:00"))
            observed_delays.append((prev_next - prev_upd).total_seconds())

            past_iso = (datetime.now(timezone.utc) - timedelta(seconds=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
            for cycle in range(100):
                # Advance due time for any pending row to simulate time passing across 100 cycles
                app.state.container.db.execute(
                    "UPDATE email_outbox SET next_attempt_at = ? WHERE id = ? AND status = 'pending'",
                    (past_iso, ob["id"]),
                )
                run_maintenance_cycle(
                    settings=app.state.container.settings,
                    db=app.state.container.db,
                    storage=app.state.container.storage,
                    audit=app.state.container.audit,
                    emailer=app.state.container.emailer,
                    webhooks=app.state.container.webhooks,
                )
                cur_ob = app.state.container.db.fetchone("SELECT * FROM email_outbox WHERE id = ?", (ob["id"],))
                if cur_ob["status"] == "pending":
                    nxt = datetime.fromisoformat(cur_ob["next_attempt_at"].replace("Z", "+00:00"))
                    upd = datetime.fromisoformat(cur_ob["updated_at"].replace("Z", "+00:00"))
                    observed_delays.append((nxt - upd).total_seconds())

            final_ob = app.state.container.db.fetchone("SELECT * FROM email_outbox WHERE id = ?", (ob["id"],))
            self.assertEqual(final_ob["status"], "failed", f"Expected failed after 5 attempts, got {final_ob}")
            self.assertEqual(final_ob["attempt_count"], 5, f"Expected exactly 5 attempts, got {final_ob['attempt_count']}")
            # Verify strictly increasing backoff delays across attempts 1..4
            self.assertGreaterEqual(len(observed_delays), 4)
            for i in range(1, 4):
                self.assertGreater(
                    observed_delays[i],
                    observed_delays[i - 1],
                    f"Backoff delays must strictly increase: {observed_delays}",
                )

            all_deliveries = app.state.container.db.fetchall(
                "SELECT id FROM email_deliveries WHERE request_id = ? AND recipient_email = 'down@audit5.example'",
                (req_id,),
            )
            self.assertEqual(len(all_deliveries), 5, f"Mail server down for 100 cycles must make at most 5 attempts, made {len(all_deliveries)}")

            # Verify 24-hour retry window cap: even with attempt_count=1, past expires_retry_at marks failed with 0 sends
            win_ob_id = f"ob_win_{uuid.uuid4().hex[:10]}"
            expired_iso = (datetime.now(timezone.utc) - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
            s_id = app.state.container.db.fetchone("SELECT id FROM request_signers WHERE request_id = ?", (req_id,))["id"]
            org_id_3 = app.state.container.db.fetchone("SELECT org_id FROM signature_requests WHERE id = ?", (req_id,))["org_id"]
            app.state.container.db.execute(
                """
                INSERT INTO email_outbox (
                    id, org_id, request_id, signer_id, recipient_email, template_type, send_key,
                    status, attempt_count, max_attempts, next_attempt_at, first_enqueued_at, expires_retry_at, created_at, updated_at
                ) VALUES (?, ?, ?, ?, 'down@audit5.example', 'reminder', 'win24', 'pending', 1, 5, ?, ?, ?, ?, ?)
                """,
                (win_ob_id, org_id_3, req_id, s_id, expired_iso, expired_iso, expired_iso, expired_iso, expired_iso),
            )
            run_maintenance_cycle(
                settings=app.state.container.settings,
                db=app.state.container.db,
                storage=app.state.container.storage,
                audit=app.state.container.audit,
                emailer=app.state.container.emailer,
                webhooks=app.state.container.webhooks,
            )
            win_row = app.state.container.db.fetchone("SELECT status, attempt_count FROM email_outbox WHERE id = ?", (win_ob_id,))
            self.assertEqual(win_row["status"], "failed")
            self.assertEqual(win_row["attempt_count"], 1, "Expired 24h retry window must not make another attempt!")

            # Verify both failed outbox rows (5-attempt cap + 24h window cap) are exposed via API for UI display + manual resend recovers!
            ob_list = requests.get(f"{base}/api/v1/email-outbox?request_id={req_id}", headers=oh, timeout=5)
            self.assertEqual(ob_list.status_code, 200, ob_list.text)
            failed_ids = {x["id"] for x in ob_list.json()["items"] if x["status"] == "failed"}
            self.assertEqual(failed_ids, {ob["id"], win_ob_id})

            # Mail server recovers -> manual resend succeeds!
            mail_down["active"] = False
            resend_resp = requests.post(
                f"{base}/api/v1/signature-requests/{req_id}/outbox/{ob['id']}/resend",
                headers=oh,
                timeout=5,
            )
            self.assertEqual(resend_resp.status_code, 200, resend_resp.text)
            self.assertEqual(resend_resp.json()["delivery"]["status"], "sent")
            signer_after = app.state.container.db.fetchone(
                "SELECT status FROM request_signers WHERE request_id = ? AND email = 'down@audit5.example'",
                (req_id,),
            )
            self.assertEqual(signer_after["status"], "invited")
            self.assertEqual(len(delivered_urls), 1)
            tok = urlparse(delivered_urls[0]).path.rsplit("/", 1)[-1]
            self.assertEqual(requests.get(f"{base}/api/v1/public/sign/{tok}", timeout=5).status_code, 200)
        finally:
            app.state.container.emailer.send_email = orig_send  # type: ignore[method-assign]

    # --- Test 4: Process killed while sending ANY invitation (first AND later signer) -> signer still gets one ---
    def test_audit5_04_process_killed_during_any_invitation_signer_still_gets_one(self) -> None:
        db_url = os.getenv("TEST_DATABASE_URL") or f"sqlite:///{self.tmp / 'audit5_kill_inv.db'}"
        storage_dir = self.tmp / "audit5_kill_storage"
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
            admin_email="owner@killinv.example",
            admin_password="OwnerStrong!Password2026",
            admin_name="KillInv Owner",
            email_outbox_lease_seconds=1,
        )
        app, srv, th, base = _start_app(cfg)
        self._servers.append((srv, th))
        oh = {"Authorization": f"Bearer {self._login(base, 'owner@killinv.example', 'OwnerStrong!Password2026')['access_token']}"}
        doc_id = self._upload_pdf(base, oh, "KILL INVITE PDF")

        req_id = requests.post(
            f"{base}/api/v1/signature-requests",
            headers=oh,
            json={
                "document_id": doc_id,
                "title": "Kill Mid-Invite",
                "workflow_mode": "sequential",
                "fields": [
                    {"field_id": "s1", "field_type": "signature", "page": 1, "x": 100, "y": 150, "width": 160, "height": 30, "signer_role": "r1", "required": True},
                    {"field_id": "s2", "field_type": "signature", "page": 1, "x": 100, "y": 220, "width": 160, "height": 30, "signer_role": "r2", "required": True},
                ],
                "signers": [
                    {"name": "First", "email": "first@killinv.example", "role": "r1", "routing_order": 1},
                    {"name": "Second", "email": "second@killinv.example", "role": "r2", "routing_order": 2},
                ],
            },
            timeout=5,
        ).json()["request_id"]

        def run_child_killed_on_email(target_email: str, fire_fn) -> None:
            child_port = _free_port()
            marker = self.tmp / f"kill_inv_{uuid.uuid4().hex[:8]}.marker"
            script = self.tmp / f"child_inv_{uuid.uuid4().hex[:8]}.py"
            script.write_text(
                f"""
import os, sys, time, uvicorn
os.environ["ESIGN_SKIP_DEFAULT_APP"] = "1"
sys.path.insert(0, {str(ROOT / "backend")!r})
from pathlib import Path
from app.config import Settings
from app.main import create_app
import app.email_service as email_mod

MARKER = Path({str(marker)!r})
orig_send = email_mod.EmailService.send_email
def stall_on_target(self, *args, **kwargs):
    if kwargs.get("to_email") == {target_email!r} and kwargs.get("template_type") == "invitation":
        MARKER.write_text("STALLED_MID_INVITE", encoding="utf-8")
        time.sleep(30)
    return orig_send(self, *args, **kwargs)
email_mod.EmailService.send_email = stall_on_target

cfg = Settings(
    env="development",
    public_base_url="http://127.0.0.1",
    database_url={db_url!r},
    local_storage_dir=Path({str(storage_dir)!r}),
    storage_backend="local",
    email_provider="console",
    secret_key={self.strong_secret!r},
    storage_encryption_key={self.strong_enc!r},
    email_outbox_lease_seconds=1,
)
app = create_app(cfg)
uvicorn.run(app, host="127.0.0.1", port={child_port}, log_level="error", proxy_headers=False)
""",
                encoding="utf-8",
            )
            proc = subprocess.Popen([sys.executable, "-u", str(script)])
            try:
                cbase = f"http://127.0.0.1:{child_port}"
                dl = time.monotonic() + 10.0
                ready = False
                while time.monotonic() < dl and proc.poll() is None:
                    try:
                        if requests.get(f"{cbase}/api/v1/health", timeout=0.5).status_code == 200:
                            ready = True
                            break
                    except Exception:
                        time.sleep(0.08)
                self.assertTrue(ready, f"Child failed to start (rc={proc.poll()})")

                t = threading.Thread(target=lambda: fire_fn(cbase), daemon=True)
                t.start()
                dl2 = time.monotonic() + 8.0
                while not marker.is_file() and time.monotonic() < dl2:
                    time.sleep(0.05)
                self.assertTrue(marker.is_file(), f"Child did not reach stall point for {target_email}")
                proc.kill()
                proc.wait(timeout=5)
                t.join(timeout=3)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)

        # (a) Kill process while sending FIRST signer's invitation
        def fire_send(cbase: str) -> None:
            try:
                requests.post(f"{cbase}/api/v1/signature-requests/{req_id}/send", headers=oh, json={}, timeout=10)
            except Exception:
                pass

        run_child_killed_on_email("first@killinv.example", fire_send)

        # First signer MUST NOT count as invited yet!
        s1_mid = app.state.container.db.fetchone(
            "SELECT status FROM request_signers WHERE request_id = ? AND email = 'first@killinv.example'",
            (req_id,),
        )
        self.assertEqual(s1_mid["status"], "pending", "Interrupted first signer must stay pending until outbox is sent!")

        # Wait past 1s outbox lease -> worker recovers and sends First Signer's invitation!
        time.sleep(1.3)
        captured_urls: dict[str, list[str]] = {"first@killinv.example": [], "second@killinv.example": []}
        orig_esend = app.state.container.emailer.send_email

        def spy_esend(*, org, to_email, template_type, context, **kwargs):
            if to_email in captured_urls and template_type == "invitation":
                captured_urls[to_email].append(str(context.get("signing_url") or ""))
            return orig_esend(org=org, to_email=to_email, template_type=template_type, context=context, **kwargs)

        app.state.container.emailer.send_email = spy_esend  # type: ignore[method-assign]
        try:
            run_maintenance_cycle(
                settings=cfg,
                db=app.state.container.db,
                storage=app.state.container.storage,
                audit=app.state.container.audit,
                emailer=app.state.container.emailer,
                webhooks=app.state.container.webhooks,
            )
            self.assertEqual(len(captured_urls["first@killinv.example"]), 1)
            s1_after = app.state.container.db.fetchone(
                "SELECT status FROM request_signers WHERE request_id = ? AND email = 'first@killinv.example'",
                (req_id,),
            )
            self.assertEqual(s1_after["status"], "invited")
            tok1 = urlparse(captured_urls["first@killinv.example"][0]).path.rsplit("/", 1)[-1]
            self.assertEqual(requests.get(f"{base}/api/v1/public/sign/{tok1}", timeout=5).status_code, 200)

            # (b) Kill process while sending LATER (second) signer's invitation after Signer 1 signs
            def fire_sign1(cbase: str) -> None:
                try:
                    requests.post(
                        f"{cbase}/api/v1/public/sign/{tok1}/submit",
                        json={"consent_accepted": True, "field_values": {"s1": {"mode": "type", "text": "First"}}},
                        timeout=10,
                    )
                except Exception:
                    pass

            run_child_killed_on_email("second@killinv.example", fire_sign1)

            s2_mid = app.state.container.db.fetchone(
                "SELECT status FROM request_signers WHERE request_id = ? AND email = 'second@killinv.example'",
                (req_id,),
            )
            self.assertEqual(s2_mid["status"], "pending", "Interrupted second signer must stay pending until outbox is sent!")

            time.sleep(1.3)
            run_maintenance_cycle(
                settings=cfg,
                db=app.state.container.db,
                storage=app.state.container.storage,
                audit=app.state.container.audit,
                emailer=app.state.container.emailer,
                webhooks=app.state.container.webhooks,
            )
            self.assertEqual(len(captured_urls["second@killinv.example"]), 1)
            s2_after = app.state.container.db.fetchone(
                "SELECT status FROM request_signers WHERE request_id = ? AND email = 'second@killinv.example'",
                (req_id,),
            )
            self.assertEqual(s2_after["status"], "invited")
            tok2 = urlparse(captured_urls["second@killinv.example"][0]).path.rsplit("/", 1)[-1]
            self.assertEqual(requests.get(f"{base}/api/v1/public/sign/{tok2}", timeout=5).status_code, 200)
        finally:
            app.state.container.emailer.send_email = orig_esend  # type: ignore[method-assign]

    # --- Test 5: Retention purge followed by 3 worker cycles -> nothing recreated ---
    def test_audit5_05_retention_purge_then_3_worker_cycles_nothing_recreated(self) -> None:
        storage_dir = self.tmp / "ret5_storage"
        app, base = self._spawn(local_storage_dir=storage_dir)
        oh = {"Authorization": f"Bearer {self._login(base, 'owner@audit5.example', 'OwnerStrong!Password2026')['access_token']}"}
        doc_id = self._upload_pdf(base, oh, "RETENTION PURGE DOC")

        req_id = requests.post(
            f"{base}/api/v1/signature-requests",
            headers=oh,
            json={
                "document_id": doc_id,
                "title": "Purge Test",
                "workflow_mode": "sequential",
                "fields": [{"field_id": "s1", "field_type": "signature", "page": 1, "x": 100, "y": 150, "width": 160, "height": 30, "signer_role": "r1", "required": True}],
                "signers": [{"name": "P1", "email": "p1@audit5.example", "role": "r1"}],
            },
            timeout=5,
        ).json()["request_id"]
        tok = urlparse(
            requests.post(f"{base}/api/v1/signature-requests/{req_id}/send", headers=oh, json={}, timeout=5).json()["signing_links"]["p1@audit5.example"]
        ).path.rsplit("/", 1)[-1]
        sub = requests.post(
            f"{base}/api/v1/public/sign/{tok}/submit",
            json={"consent_accepted": True, "field_values": {"s1": {"mode": "type", "text": "P1"}}},
            timeout=10,
        )
        self.assertEqual(sub.status_code, 200, sub.text)
        self.assertEqual(sub.json()["request_status"], "completed")

        # Enable auto_delete_expired with 30-day retention on this request's org & backdate document 60 days
        old_ts = (datetime.now(timezone.utc) - timedelta(days=60)).strftime("%Y-%m-%dT%H:%M:%SZ")
        req_org_id = app.state.container.db.fetchone("SELECT org_id FROM signature_requests WHERE id = ?", (req_id,))["org_id"]
        app.state.container.db.execute(
            "UPDATE organizations SET retention_days = 30, auto_delete_expired = 1 WHERE id = ?",
            (req_org_id,),
        )
        app.state.container.db.execute("UPDATE documents SET created_at = ? WHERE id = ?", (old_ts, doc_id))
        app.state.container.db.execute(
            "UPDATE signature_requests SET completed_at = ?, updated_at = ? WHERE id = ?",
            (old_ts, old_ts, req_id),
        )

        try:
            # Cycle 1: purges blobs and sets documents.deleted_at
            s_purge = run_maintenance_cycle(
                settings=app.state.container.settings,
                db=app.state.container.db,
                storage=app.state.container.storage,
                audit=app.state.container.audit,
                emailer=app.state.container.emailer,
                webhooks=app.state.container.webhooks,
            )
            self.assertGreaterEqual(s_purge["purged"], 1)
            email_count_after_purge = len(app.state.container.db.fetchall("SELECT id FROM email_deliveries WHERE request_id = ?", (req_id,)))
            blobs_after_purge = list(storage_dir.rglob("*.pdf.enc"))
            self.assertEqual(blobs_after_purge, [], f"Purged blobs still remain: {blobs_after_purge}")

            # Run 3 MORE worker cycles -> NOTHING may be recreated (no cert, no signed PDF, no emails)!
            for i in range(3):
                st = run_maintenance_cycle(
                    settings=app.state.container.settings,
                    db=app.state.container.db,
                    storage=app.state.container.storage,
                    audit=app.state.container.audit,
                    emailer=app.state.container.emailer,
                    webhooks=app.state.container.webhooks,
                )
                self.assertEqual(st.get("recovered_completed_artifacts", 0), 0, f"Cycle {i+1} recreated artifacts on purged doc: {st}")

            req_row = app.state.container.db.fetchone(
                "SELECT signed_storage_key, audit_cert_storage_key FROM signature_requests WHERE id = ?",
                (req_id,),
            )
            self.assertIsNone(req_row["signed_storage_key"])
            self.assertIsNone(req_row["audit_cert_storage_key"], "Purged audit certificate was recreated by worker!")
            self.assertEqual(list(storage_dir.rglob("*.pdf.enc")), [], "Worker recreated encrypted PDF files after retention purge!")
            self.assertEqual(
                len(app.state.container.db.fetchall("SELECT id FROM email_deliveries WHERE request_id = ?", (req_id,))),
                email_count_after_purge,
            )
        finally:
            app.state.container.db.execute("UPDATE organizations SET auto_delete_expired = 0 WHERE id = ?", (req_org_id,))

    # --- Test 6: Upgrade from v1.0.0 with completed contracts (no old signer emailed) + Azure worker supervision + 2 concurrent workers ---
    def test_audit5_06_upgrade_v1_completed_no_reemail_and_azure_dual_workers(self) -> None:
        # 6a. Upgrade from v1.0.0 with ALREADY-completed contracts (even with 0 rows in email_deliveries!) -> 0 emails sent!
        v1_db_path = self.tmp / "v1_completed.db"
        v1_storage_dir = self.tmp / "v1_completed_storage"
        v1_pdf = _make_pdf("V1 COMPLETED HISTORICAL CONTRACT")
        v1_sha = sha256_bytes(v1_pdf)
        cipher = DocumentCipher(self.strong_enc)
        for rel in ("org_v1c/documents/doc_v1c/v1.pdf.enc", "org_v1c/requests/req_v1c/signed.pdf.enc", "org_v1c/requests/req_v1c/audit_certificate.pdf.enc"):
            p = v1_storage_dir / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(cipher.encrypt(v1_pdf, aad=rel.encode("utf-8")))

        mig_001 = (ROOT / "backend" / "app" / "migrations" / "001_initial_schema.sql").read_text(encoding="utf-8")
        now = utc_now_iso()
        db_v1 = Database(f"sqlite:///{v1_db_path}")
        with db_v1.connection() as conn:
            conn.execute("CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL)")
            conn.executescript(mig_001)
            conn.execute("INSERT INTO schema_migrations (version, applied_at) VALUES ('001_initial_schema.sql', ?)", (now,))
            conn.execute("INSERT INTO organizations (id, name, brand_color, created_at, updated_at) VALUES ('org_v1c', 'Old Org', '#0F4C81', ?, ?)", (now, now))
            conn.execute(
                "INSERT INTO users (id, org_id, email, full_name, role, password_hash, mfa_enabled, locale, is_active, created_at, updated_at) VALUES ('usr_v1c', 'org_v1c', 'o@v1c.example', 'Owner', 'owner', ?, 0, 'en', 1, ?, ?)",
                (hash_password("StrongV1!Password2026"), now, now),
            )
            conn.execute(
                "INSERT INTO documents (id, org_id, owner_user_id, title, filename, folder, tags_json, current_version, sha256, page_count, file_size_bytes, storage_key, malware_scan_status, created_at, updated_at) VALUES ('doc_v1c', 'org_v1c', 'usr_v1c', 'Old Contract', 'old.pdf', 'General', '[]', 1, ?, 1, ?, 'org_v1c/documents/doc_v1c/v1.pdf.enc', 'clean', ?, ?)",
                (v1_sha, len(v1_pdf), now, now),
            )
            conn.execute(
                """
                INSERT INTO signature_requests (
                    id, org_id, created_by, document_id, document_version, title, status, workflow_mode,
                    fields_json, signed_storage_key, signed_document_sha256, audit_cert_storage_key,
                    audit_certificate_sha256, sent_at, completed_at, created_at, updated_at
                ) VALUES ('req_v1c', 'org_v1c', 'usr_v1c', 'doc_v1c', 1, 'Old Completed NDA', 'completed', 'parallel',
                          '[]', 'org_v1c/requests/req_v1c/signed.pdf.enc', ?, 'org_v1c/requests/req_v1c/audit_certificate.pdf.enc', ?, ?, ?, ?, ?)
                """,
                (v1_sha, v1_sha, now, now, now, now),
            )
            conn.execute(
                "INSERT INTO request_signers (id, request_id, name, email, role, routing_order, require_otp, status, signed_at, created_at) VALUES ('sig_old1', 'req_v1c', 'Old Signer 1', 'old1@v1c.example', 'r1', 1, 0, 'signed', ?, ?)",
                (now, now),
            )
            conn.execute(
                "INSERT INTO request_signers (id, request_id, name, email, role, routing_order, require_otp, status, signed_at, created_at) VALUES ('sig_old2', 'req_v1c', 'Old Signer 2', 'old2@v1c.example', 'r2', 2, 0, 'signed', ?, ?)",
                (now, now),
            )

        # Boot upgraded app (runs 002, 003, 004) and run 3 worker cycles
        cfg_v1 = Settings(
            env="development",
            public_base_url="http://127.0.0.1",
            database_url=f"sqlite:///{v1_db_path}",
            local_storage_dir=v1_storage_dir,
            storage_backend="local",
            email_provider="console",
            secret_key=self.strong_secret,
            storage_encryption_key=self.strong_enc,
            seed_demo=False,
        )
        app_v1, srv_v1, th_v1, _ = _start_app(cfg_v1)
        self._servers.append((srv_v1, th_v1))
        for _ in range(3):
            run_maintenance_cycle(
                settings=cfg_v1,
                db=app_v1.state.container.db,
                storage=app_v1.state.container.storage,
                audit=app_v1.state.container.audit,
                emailer=app_v1.state.container.emailer,
                webhooks=app_v1.state.container.webhooks,
            )
        old_emails = app_v1.state.container.db.fetchall("SELECT * FROM email_deliveries WHERE request_id = 'req_v1c'")
        self.assertEqual(len(old_emails), 0, f"Upgraded v1.0.0 completed contract re-emailed old signers: {old_emails}")

        # 6b. Azure startup script check (present in branded deploy/)
        azure_script = ROOT / "deploy" / "azure-startup.sh"
        if azure_script.is_file():
            txt = azure_script.read_text(encoding="utf-8")
            self.assertIn("app.worker", txt, "azure-startup.sh must run the background worker!")
            self.assertIn("while true", txt, "azure-startup.sh must restart the worker if it stops!")
            self.assertIn("uvicorn", txt)

        # 6c. Prove TWO concurrent worker copies running at once send ZERO duplicates!
        dual_db_url = os.getenv("TEST_DATABASE_URL") or f"sqlite:///{self.tmp / 'dual_workers.db'}"
        dual_storage_dir = self.tmp / "dual_storage"
        dual_cfg = Settings(
            env="development",
            public_base_url="http://127.0.0.1",
            database_url=dual_db_url,
            local_storage_dir=dual_storage_dir,
            storage_backend="local",
            email_provider="console",
            secret_key=self.strong_secret,
            storage_encryption_key=self.strong_enc,
            seed_demo=False,
            admin_email="owner@dual.example",
            admin_password="OwnerStrong!Password2026",
            admin_name="Dual Owner",
        )
        app_d, srv_d, th_d, base_d = _start_app(dual_cfg)
        self._servers.append((srv_d, th_d))
        oh_d = {"Authorization": f"Bearer {self._login(base_d, 'owner@dual.example', 'OwnerStrong!Password2026')['access_token']}"}
        doc_d = self._upload_pdf(base_d, oh_d, "DUAL WORKER DOC")

        # Create request with 6 parallel signers, manually enqueue outbox rows (simulating queued invites)
        signers_spec = [{"name": f"W{i}", "email": f"w{i}@dual.example", "role": f"r{i}"} for i in range(1, 7)]
        fields_spec = [
            {"field_id": f"f{i}", "field_type": "signature", "page": 1, "x": 100, "y": 100 + i * 35, "width": 160, "height": 25, "signer_role": f"r{i}", "required": True}
            for i in range(1, 7)
        ]
        req_d = requests.post(
            f"{base_d}/api/v1/signature-requests",
            headers=oh_d,
            json={"document_id": doc_d, "title": "Dual Worker Batch", "workflow_mode": "parallel", "fields": fields_spec, "signers": signers_spec},
            timeout=5,
        ).json()
        rid_d = req_d["request_id"]
        org_d = app_d.state.container.db.fetchone("SELECT org_id FROM signature_requests WHERE id = ?", (rid_d,))["org_id"]
        now_d = utc_now_iso()
        exp_retry = (datetime.now(timezone.utc) + timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ")
        app_d.state.container.db.execute("UPDATE signature_requests SET status = 'sent', sent_at = ? WHERE id = ?", (now_d, rid_d))
        for s in req_d["signers"]:
            app_d.state.container.db.execute(
                """
                INSERT INTO email_outbox (
                    id, org_id, request_id, signer_id, recipient_email, template_type, send_key,
                    status, attempt_count, max_attempts, next_attempt_at, first_enqueued_at, expires_retry_at, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, 'invitation', 'initial', 'pending', 0, 5, ?, ?, ?, ?, ?)
                """,
                (f"ob_{uuid.uuid4().hex[:14]}", org_d, rid_d, s["signer_id"], s["email"], now_d, now_d, exp_retry, now_d, now_d),
            )

        # Spawn TWO independent worker instances simultaneously with a slight send delay to maximize contention!
        barrier = threading.Barrier(2)
        sent_urls_all: list[str] = []
        url_lock = threading.Lock()

        def worker_copy(_idx: int) -> None:
            w_db = Database(dual_db_url)
            w_store = EncryptedLocalStorage(dual_storage_dir, DocumentCipher(self.strong_enc))
            w_audit = AuditLedger(w_db)
            w_email = EmailService(dual_cfg, w_db)
            w_wh = WebhookDispatcher(w_db)
            orig = w_email.send_email

            def slow_send(*, org, to_email, template_type, context, **kwargs):
                time.sleep(0.08)
                res = orig(org=org, to_email=to_email, template_type=template_type, context=context, **kwargs)
                if context.get("signing_url"):
                    with url_lock:
                        sent_urls_all.append(str(context["signing_url"]))
                return res

            w_email.send_email = slow_send  # type: ignore[method-assign]
            barrier.wait(timeout=5)
            run_maintenance_cycle(settings=dual_cfg, db=w_db, storage=w_store, audit=w_audit, emailer=w_email, webhooks=w_wh)

        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(worker_copy, 1)
            f2 = pool.submit(worker_copy, 2)
            f1.result()
            f2.result()

        deliveries_d = app_d.state.container.db.fetchall(
            "SELECT recipient_email FROM email_deliveries WHERE request_id = ? AND template_type = 'invitation'",
            (rid_d,),
        )
        self.assertEqual(len(deliveries_d), 6, f"Two concurrent workers sent duplicates! Count={len(deliveries_d)}")
        self.assertEqual(len(sent_urls_all), 6)
        for u in sent_urls_all:
            tok = urlparse(u).path.rsplit("/", 1)[-1]
            self.assertEqual(requests.get(f"{base_d}/api/v1/public/sign/{tok}", timeout=5).status_code, 200)


if __name__ == "__main__":
    unittest.main()
