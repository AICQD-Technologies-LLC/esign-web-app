"""Sixth-audit regression tests covering Items 1 through 4:
1. Outbox resend human-only/failed-only/rate-limited + comprehensive API-key approval gate across ALL routes.
2. Failed reminder preserves active link, crash mid-reminder accepts both tokens, auto-reminder reschedules after failure.
3. Azure ZIP packaging (azure-startup.sh, psycopg, boto3), unpack+pip-install+run both web & worker, and Azure SQLite guard.
4. Retention never purges active requests and anchors on terminal date (completed/canceled/declined/expired), not upload.

Written BEFORE fixes to reproduce every bug on the current code,
and re-run AFTER fixes to confirm complete resolution on SQLite and PostgreSQL.
"""

from __future__ import annotations

import importlib.util
import io
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid
import venv
import zipfile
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
from app.database import utc_now_iso
from app.main import create_app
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


def _find_bash() -> str:
    if os.name == "nt":
        for candidate in (
            r"C:\Program Files\Git\bin\bash.exe",
            r"C:\Program Files\Git\usr\bin\bash.exe",
        ):
            if Path(candidate).is_file():
                return candidate
    found = shutil.which("bash")
    if found:
        return found
    raise RuntimeError("bash executable not found")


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


class TestSixthAuditRegressions(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmpdir.name)
        self.db_url = os.getenv("TEST_DATABASE_URL") or f"sqlite:///{self.tmp / 'audit6.db'}"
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
            admin_email="owner@audit6.example",
            admin_password="OwnerStrong!Password2026",
            admin_name="Audit6 Owner",
        )
        params.update(overrides)
        app, srv, th, base = _start_app(Settings(**params))
        self._servers.append((srv, th))
        return app, base

    def _login(self, base: str, email: str, password: str) -> dict:
        r = requests.post(f"{base}/api/v1/auth/login", json={"email": email, "password": password}, timeout=5)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def _upload_pdf(self, base: str, headers: dict, text: str = "AUDIT6 DOC") -> str:
        r = requests.post(
            f"{base}/api/v1/documents",
            headers=headers,
            files={"file": ("doc.pdf", _make_pdf(text), "application/pdf")},
            data={"title": text},
            timeout=5,
        )
        self.assertEqual(r.status_code, 201, r.text)
        return r.json()["document_id"]

    # --- Item 1: Resend gated, failed-only, rate-limited + ALL email/active-request routes blocked for API keys ---
    def test_audit6_01_resend_rules_and_all_email_or_active_routes_require_approval(self) -> None:
        app, base = self._spawn()
        oh = {"Authorization": f"Bearer {self._login(base, 'owner@audit6.example', 'OwnerStrong!Password2026')['access_token']}"}
        # Create a full-scope API key (including org:admin, requests:send, requests:cancel, requests:write, documents:write)
        full_scopes = [
            "documents:read",
            "documents:write",
            "requests:read",
            "requests:write",
            "requests:send",
            "requests:cancel",
            "templates:write",
            "audit:read",
            "org:admin",
        ]
        api_key = requests.post(
            f"{base}/api/v1/api-keys",
            headers=oh,
            json={"name": "full-agent", "scopes": full_scopes},
            timeout=5,
        ).json()["api_key"]
        ah = {"X-API-Key": api_key}

        doc_draft = self._upload_pdf(base, oh, "DRAFT ROUTE DOC")
        doc_active = self._upload_pdf(base, oh, "ACTIVE ROUTE DOC")

        draft_req = requests.post(
            f"{base}/api/v1/signature-requests",
            headers=oh,
            json={
                "document_id": doc_draft,
                "title": "Draft For API Key Gate",
                "workflow_mode": "sequential",
                "fields": [{"field_id": "s1", "field_type": "signature", "page": 1, "x": 100, "y": 150, "width": 160, "height": 30, "signer_role": "r1", "required": True}],
                "signers": [{"name": "D1", "email": "d1@audit6.example", "role": "r1"}],
            },
            timeout=5,
        ).json()["request_id"]

        active_req = requests.post(
            f"{base}/api/v1/signature-requests",
            headers=oh,
            json={
                "document_id": doc_active,
                "title": "Active For API Key Gate",
                "workflow_mode": "sequential",
                "fields": [{"field_id": "s1", "field_type": "signature", "page": 1, "x": 100, "y": 150, "width": 160, "height": 30, "signer_role": "r1", "required": True}],
                "signers": [{"name": "A1", "email": "a1@audit6.example", "role": "r1"}],
            },
            timeout=5,
        ).json()
        active_id = active_req["request_id"]
        requests.post(f"{base}/api/v1/signature-requests/{active_id}/send", headers=oh, json={}, timeout=5)

        sent_ob = app.state.container.db.fetchone(
            "SELECT id, signer_id, org_id FROM email_outbox WHERE request_id = ? AND status = 'sent' LIMIT 1",
            (active_id,),
        )
        self.assertIsNotNone(sent_ob)

        # Insert a 'failed' outbox row for resend testing
        failed_ob_id = f"ob_fail_{uuid.uuid4().hex[:10]}"
        now = utc_now_iso()
        app.state.container.db.execute(
            """
            INSERT INTO email_outbox (
                id, org_id, request_id, signer_id, recipient_email, template_type, send_key,
                status, attempt_count, max_attempts, next_attempt_at, first_enqueued_at, expires_retry_at, created_at, updated_at
            ) VALUES (?, ?, ?, ?, 'a1@audit6.example', 'reminder', 'failed_seed', 'failed', 5, 5, ?, ?, ?, ?, ?)
            """,
            (failed_ob_id, sent_ob["org_id"], active_id, sent_ob["signer_id"], now, now, now, now, now),
        )

        # 1a. Resend MUST refuse non-'failed' outbox rows even for a human owner (409)!
        r_sent = requests.post(f"{base}/api/v1/signature-requests/{active_id}/outbox/{sent_ob['id']}/resend", headers=oh, timeout=5)
        self.assertEqual(r_sent.status_code, 409, f"Resend on 'sent' row must return 409, got {r_sent.status_code}: {r_sent.text}")

        # 1b. EVERY route that can send email or modify an active request MUST return 403 or 428 for an API key without approval!
        routes_to_test = [
            ("POST", f"/api/v1/signature-requests/{draft_req}/send", {}),
            ("POST", f"/api/v1/signature-requests/{active_id}/remind", {}),
            ("POST", f"/api/v1/signature-requests/{active_id}/cancel", {"reason": "test"}),
            (
                "PUT",
                f"/api/v1/signature-requests/{active_id}/signers",
                {"workflow_mode": "sequential", "signers": [{"name": "New", "email": "new@audit6.example", "role": "r1"}]},
            ),
            (
                "PUT",
                f"/api/v1/documents/{doc_active}/fields",
                {
                    "replace_existing": True,
                    "fields": [{"field_id": "s1", "field_type": "signature", "page": 1, "x": 120, "y": 150, "width": 160, "height": 30, "signer_role": "r1", "required": True}],
                },
            ),
            ("POST", f"/api/v1/signature-requests/{active_id}/outbox/{failed_ob_id}/resend", None),
            ("POST", "/api/v1/maintenance/run", None),
        ]
        for method, path, payload in routes_to_test:
            resp = requests.request(method, f"{base}{path}", headers=ah, json=payload, timeout=5)
            self.assertIn(
                resp.status_code,
                (403, 428),
                f"API key without approval was NOT blocked on {method} {path}: got {resp.status_code} ({resp.text})",
            )

        # 1c. Resend MUST be rate-limited for EVERYONE (including human owners)!
        hit_429 = False
        for i in range(15):
            f_id = f"ob_rl_{uuid.uuid4().hex[:10]}"
            app.state.container.db.execute(
                """
                INSERT INTO email_outbox (
                    id, org_id, request_id, signer_id, recipient_email, template_type, send_key,
                    status, attempt_count, max_attempts, next_attempt_at, first_enqueued_at, expires_retry_at, created_at, updated_at
                ) VALUES (?, ?, ?, ?, 'a1@audit6.example', 'reminder', ?, 'failed', 5, 5, ?, ?, ?, ?, ?)
                """,
                (f_id, sent_ob["org_id"], active_id, sent_ob["signer_id"], f"rl_{i}", now, now, now, now, now),
            )
            r_rl = requests.post(f"{base}/api/v1/signature-requests/{active_id}/outbox/{f_id}/resend", headers=oh, timeout=5)
            if r_rl.status_code == 429:
                hit_429 = True
                break
        self.assertTrue(hit_429, "Outbox resend endpoint must be rate-limited for everyone (expected 429 within 15 calls)")

    # --- Item 2: Failed reminder preserves old link; crash accepts both; auto-reminder reschedules after failure ---
    def test_audit6_02_failed_reminder_preserves_link_crash_accepts_both_and_auto_reschedules(self) -> None:
        db_url = os.getenv("TEST_DATABASE_URL") or f"sqlite:///{self.tmp / 'audit6_rem.db'}"
        storage_dir = self.tmp / "audit6_rem_storage"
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
            admin_email="owner@rem6.example",
            admin_password="OwnerStrong!Password2026",
            admin_name="Rem6 Owner",
            email_outbox_lease_seconds=1,
        )
        app, srv, th, base = _start_app(cfg)
        self._servers.append((srv, th))
        oh = {"Authorization": f"Bearer {self._login(base, 'owner@rem6.example', 'OwnerStrong!Password2026')['access_token']}"}
        doc_id = self._upload_pdf(base, oh, "REMINDER SAFE LINK")

        req_id = requests.post(
            f"{base}/api/v1/signature-requests",
            headers=oh,
            json={
                "document_id": doc_id,
                "title": "Safe Reminder Rotation",
                "workflow_mode": "sequential",
                "reminder_policy": {"enabled": True, "first_reminder_days": 1, "repeat_interval_days": 1, "max_reminders": 3},
                "fields": [{"field_id": "s1", "field_type": "signature", "page": 1, "x": 100, "y": 150, "width": 160, "height": 30, "signer_role": "r1", "required": True}],
                "signers": [{"name": "R1", "email": "rem1@rem6.example", "role": "r1"}],
            },
            timeout=5,
        ).json()["request_id"]
        sent = requests.post(f"{base}/api/v1/signature-requests/{req_id}/send", headers=oh, json={}, timeout=5).json()
        old_tok = urlparse(sent["signing_links"]["rem1@rem6.example"]).path.rsplit("/", 1)[-1]
        self.assertEqual(requests.get(f"{base}/api/v1/public/sign/{old_tok}", timeout=5).status_code, 200)

        # 2a. Failed reminder MUST NOT break old_tok!
        mail_down = {"active": True}
        orig_send = app.state.container.emailer.send_email
        captured_retry_urls: list[str] = []

        def flaky_send(*, org, to_email, template_type, context, request_id=None, signer_id=None, override_subject=None):
            if mail_down["active"]:
                app.state.container.settings.email_provider = "webhook_api"
                app.state.container.settings.email_api_url = "http://127.0.0.1:1/rem-down"
                try:
                    return orig_send(org=org, to_email=to_email, template_type=template_type, context=context, request_id=request_id, signer_id=signer_id, override_subject=override_subject)
                finally:
                    app.state.container.settings.email_provider = "console"
                    app.state.container.settings.email_api_url = ""
            if template_type == "reminder" and context.get("signing_url"):
                captured_retry_urls.append(str(context["signing_url"]))
            return orig_send(org=org, to_email=to_email, template_type=template_type, context=context, request_id=request_id, signer_id=signer_id, override_subject=override_subject)

        app.state.container.emailer.send_email = flaky_send  # type: ignore[method-assign]
        try:
            rem_fail = requests.post(f"{base}/api/v1/signature-requests/{req_id}/remind", headers=oh, json={}, timeout=10)
            self.assertEqual(rem_fail.status_code, 200, rem_fail.text)
            self.assertEqual(len(rem_fail.json()["delivery_failures"]), 1)

            # Old link MUST STILL WORK after the failed reminder!
            check_old = requests.get(f"{base}/api/v1/public/sign/{old_tok}", timeout=5)
            self.assertEqual(check_old.status_code, 200, f"Failed reminder broke signer's active link! Got {check_old.status_code}")

            # Supersede that manual failed reminder row before testing crash-uncertain reminder
            app.state.container.db.execute(
                "UPDATE email_outbox SET status = 'superseded' WHERE request_id = ? AND template_type = 'reminder'",
                (req_id,),
            )
        finally:
            app.state.container.emailer.send_email = orig_send  # type: ignore[method-assign]

        # 2b. Process killed mid-reminder (uncertain delivery): BOTH old_tok and uncertain_tok MUST be accepted until retry finishes!
        child_port = _free_port()
        tok_marker = self.tmp / f"rem_tok_{uuid.uuid4().hex[:8]}.txt"
        child_script = self.tmp / f"child_rem_{uuid.uuid4().hex[:8]}.py"
        child_script.write_text(
            f"""
import os, sys, time, uvicorn
os.environ["ESIGN_SKIP_DEFAULT_APP"] = "1"
sys.path.insert(0, {str(ROOT / "backend")!r})
from pathlib import Path
from app.config import Settings
from app.main import create_app
import app.email_service as email_mod

TOK_FILE = Path({str(tok_marker)!r})
orig_send = email_mod.EmailService.send_email
def stall_reminder(self, *args, **kwargs):
    if kwargs.get("template_type") == "reminder":
        url = str((kwargs.get("context") or {{}}).get("signing_url") or "")
        TOK_FILE.write_text(url, encoding="utf-8")
        time.sleep(30)
    return orig_send(self, *args, **kwargs)
email_mod.EmailService.send_email = stall_reminder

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
        proc = subprocess.Popen([sys.executable, "-u", str(child_script)])
        try:
            cbase = f"http://127.0.0.1:{child_port}"
            dl = time.monotonic() + 10.0
            while time.monotonic() < dl and proc.poll() is None:
                try:
                    if requests.get(f"{cbase}/api/v1/health", timeout=0.5).status_code == 200:
                        break
                except Exception:
                    time.sleep(0.08)

            def _fire_remind() -> None:
                try:
                    requests.post(f"{cbase}/api/v1/signature-requests/{req_id}/remind", headers=oh, json={}, timeout=10)
                except Exception:
                    pass

            t = threading.Thread(target=_fire_remind, daemon=True)
            t.start()
            dl2 = time.monotonic() + 8.0
            while not tok_marker.is_file() and time.monotonic() < dl2:
                time.sleep(0.05)
            self.assertTrue(tok_marker.is_file(), "Child did not reach reminder stall point")
            uncertain_tok = urlparse(tok_marker.read_text(encoding="utf-8").strip()).path.rsplit("/", 1)[-1]
            proc.kill()
            proc.wait(timeout=5)
            t.join(timeout=3)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)

        # While crash left delivery uncertain: BOTH old_tok and uncertain_tok MUST return 200!
        self.assertEqual(requests.get(f"{base}/api/v1/public/sign/{old_tok}", timeout=5).status_code, 200, "Old link must stay valid during uncertain crash!")
        self.assertEqual(requests.get(f"{base}/api/v1/public/sign/{uncertain_tok}", timeout=5).status_code, 200, "Pending link must also be accepted during uncertain crash!")

        # After lease expires, worker retries & confirms delivery -> new link works and old link is cleanly superseded!
        time.sleep(1.3)
        mail_down["active"] = False
        app.state.container.emailer.send_email = flaky_send  # type: ignore[method-assign]
        try:
            run_maintenance_cycle(
                settings=cfg,
                db=app.state.container.db,
                storage=app.state.container.storage,
                audit=app.state.container.audit,
                emailer=app.state.container.emailer,
                webhooks=app.state.container.webhooks,
            )
            self.assertEqual(len(captured_retry_urls), 1)
            confirmed_tok = urlparse(captured_retry_urls[0]).path.rsplit("/", 1)[-1]
            self.assertEqual(requests.get(f"{base}/api/v1/public/sign/{confirmed_tok}", timeout=5).status_code, 200)
            self.assertEqual(requests.get(f"{base}/api/v1/public/sign/{old_tok}", timeout=5).status_code, 410)

            # 2c. Automatic reminder fails for good -> later automatic reminder MUST still be scheduled!
            two_days_ago = (datetime.now(timezone.utc) - timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
            app.state.container.db.execute(
                "UPDATE request_signers SET signing_link_sent_at = ?, last_reminded_at = ?, reminder_count = 0 WHERE request_id = ?",
                (two_days_ago, two_days_ago, req_id),
            )
            mail_down["active"] = True
            past_iso = (datetime.now(timezone.utc) - timedelta(seconds=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
            for _ in range(8):
                app.state.container.db.execute(
                    "UPDATE email_outbox SET next_attempt_at = ? WHERE request_id = ? AND send_key LIKE 'auto_rem:%%' AND status = 'pending'",
                    (past_iso, req_id),
                )
                run_maintenance_cycle(
                    settings=cfg,
                    db=app.state.container.db,
                    storage=app.state.container.storage,
                    audit=app.state.container.audit,
                    emailer=app.state.container.emailer,
                    webhooks=app.state.container.webhooks,
                )

            failed_auto = app.state.container.db.fetchall(
                "SELECT * FROM email_outbox WHERE request_id = ? AND send_key LIKE 'auto_rem:%%' AND status = 'failed'",
                (req_id,),
            )
            self.assertGreaterEqual(len(failed_auto), 1, "First auto reminder should have failed permanently")

            # Simulate next reminder interval passing + mail transport recovering -> later auto reminder MUST be scheduled & sent!
            mail_down["active"] = False
            app.state.container.db.execute(
                "UPDATE request_signers SET last_auto_reminded_at = ?, last_reminded_at = ? WHERE request_id = ?",
                (two_days_ago, two_days_ago, req_id),
            )
            captured_retry_urls.clear()
            run_maintenance_cycle(
                settings=cfg,
                db=app.state.container.db,
                storage=app.state.container.storage,
                audit=app.state.container.audit,
                emailer=app.state.container.emailer,
                webhooks=app.state.container.webhooks,
            )
            sent_auto = app.state.container.db.fetchall(
                "SELECT * FROM email_outbox WHERE request_id = ? AND send_key LIKE 'auto_rem:%%' AND status = 'sent'",
                (req_id,),
            )
            self.assertEqual(len(sent_auto), 1, f"Later automatic reminder was NOT scheduled after prior auto_rem failed! rows={sent_auto}")
        finally:
            app.state.container.emailer.send_email = orig_send  # type: ignore[method-assign]

    # --- Item 3: Azure ZIP package (azure-startup.sh, psycopg, boto3), unpack+install+start web&worker, SQLite /home guard ---
    def test_audit6_03_azure_zip_unpack_install_run_both_and_sqlite_guard(self) -> None:
        # 3a. Production guard: refuse SQLite on /home network share or Azure App Service
        with self.assertRaises(RuntimeError) as ctx1:
            Settings(
                env="production",
                database_url="sqlite:////home/site/esign-data/app.db",
                secret_key=self.strong_secret,
                storage_encryption_key=self.strong_enc,
                seed_demo=False,
            ).validate_production_security()
        self.assertIn("PostgreSQL", str(ctx1.exception))

        prev_site = os.environ.get("WEBSITE_SITE_NAME")
        os.environ["WEBSITE_SITE_NAME"] = "test-azure-site"
        try:
            with self.assertRaises(RuntimeError) as ctx2:
                Settings(
                    env="production",
                    database_url=f"sqlite:///{self.tmp / 'az.db'}",
                    secret_key=self.strong_secret,
                    storage_encryption_key=self.strong_enc,
                    seed_demo=False,
                ).validate_production_security()
            self.assertIn("PostgreSQL", str(ctx2.exception))

            # Seventh Audit Item 2: In production on Azure, refuse local storage outside /home!
            strong_pg = f"postgresql://user:{'P' * 40}@db.example.com:5432/esign"
            with self.assertRaises(RuntimeError) as ctx3:
                Settings(
                    env="production",
                    database_url=strong_pg,
                    storage_backend="local",
                    local_storage_dir=Path("./data/storage"),
                    secret_key=self.strong_secret,
                    storage_encryption_key=self.strong_enc,
                    seed_demo=False,
                ).validate_production_security()
            self.assertIn("/home", str(ctx3.exception))

            # Persistent /home path on Azure MUST be allowed!
            Settings(
                env="production",
                database_url=strong_pg,
                storage_backend="local",
                local_storage_dir=Path("/home/site/esign-data/storage"),
                secret_key=self.strong_secret,
                storage_encryption_key=self.strong_enc,
                seed_demo=False,
            ).validate_production_security()
        finally:
            if prev_site is None:
                os.environ.pop("WEBSITE_SITE_NAME", None)
            else:
                os.environ["WEBSITE_SITE_NAME"] = prev_site

        # 3b. Documentation check (Seventh Audit Items 1 & 2)
        docs = (ROOT / "docs" / "DEPLOYMENT.md").read_text(encoding="utf-8")
        self.assertIn("bash azure-startup.sh", docs)
        self.assertNotIn("/home/site/wwwroot/azure-startup.sh", docs)
        self.assertIn("PostgreSQL", docs)
        self.assertIn("LOCAL_STORAGE_DIR", docs)

        # 3c. Build Azure ZIP into TEMP folder, verify contents, unpack, pip install, start via azure-startup.sh, verify web+worker, delete zip!
        packager_path = ROOT / "deploy" / "package_azure_zip.py"
        self.assertTrue(packager_path.is_file(), f"Missing {packager_path}")
        spec = importlib.util.spec_from_file_location("package_azure_zip", str(packager_path))
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        real_dist = ROOT / "frontend" / "dist"
        if not (real_dist / "index.html").is_file():
            fallback_dist = self.tmp / "fallback_dist"
            fallback_dist.mkdir(parents=True, exist_ok=True)
            (fallback_dist / "index.html").write_text("<!doctype html><html><body>SPA</body></html>", encoding="utf-8")
            dist_arg = fallback_dist
        else:
            dist_arg = real_dist

        temp_zip = self.tmp / "temp-azure-deploy.zip"
        try:
            built = mod.build_zip(out_zip=temp_zip, frontend_dist=dist_arg)
            self.assertEqual(built, temp_zip)
            self.assertTrue(temp_zip.is_file())

            with zipfile.ZipFile(temp_zip, "r") as zf:
                names = set(zf.namelist())
                self.assertIn("azure-startup.sh", names, "ZIP must include azure-startup.sh!")
                self.assertIn("requirements.txt", names)
                self.assertIn("static/index.html", names)
                reqs_txt = zf.read("requirements.txt").decode("utf-8")
                self.assertIn("psycopg", reqs_txt, "Azure requirements.txt must include psycopg!")
                self.assertIn("boto3", reqs_txt, "Azure requirements.txt must include boto3 for S3 storage!")
                startup_bytes = zf.read("azure-startup.sh")
                self.assertNotIn(b"\r\n", startup_bytes, "azure-startup.sh must use Unix LF line endings!")
                startup_txt = startup_bytes.decode("utf-8")
                self.assertIn('cd "$(dirname "${BASH_SOURCE[0]}")"', startup_txt)
                self.assertIn("export ESIGN_LOCAL_STORAGE_DIR=", startup_txt)

            unpack_dir = self.tmp / "unpacked"
            with zipfile.ZipFile(temp_zip, "r") as zf:
                zf.extractall(unpack_dir)

            # Create isolated venv and install unpacked requirements.txt
            venv_dir = self.tmp / "venv"
            venv.EnvBuilder(with_pip=True).create(venv_dir)
            venv_python = venv_dir / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
            install_res = subprocess.run(
                [str(venv_python), "-m", "pip", "install", "--quiet", "-r", str(unpack_dir / "requirements.txt")],
                capture_output=True,
                text=True,
                timeout=240,
            )
            self.assertEqual(install_res.returncode, 0, f"pip install failed:\n{install_res.stdout}\n{install_res.stderr}")

            # Start unpacked package using the INCLUDED azure-startup.sh!
            port = _free_port()
            bash_bin = _find_bash()
            log_file = self.tmp / "azure_startup_run.log"
            env = os.environ.copy()
            env.update(
                {
                    "PORT": str(port),
                    "PYTHON_BIN": str(venv_python).replace("\\", "/"),
                    "DATABASE_URL": f"sqlite:///{(self.tmp / 'az_unpacked.db').as_posix()}",
                    "ESIGN_ENV": "development",
                    "ESIGN_ENV": "development",
                    "ESIGN_LOCAL_STORAGE_DIR": (self.tmp / "az_storage").as_posix(),
                    "ESIGN_LOCAL_STORAGE_DIR": (self.tmp / "az_storage").as_posix(),
                    "ESIGN_SECRET_KEY": self.strong_secret,
                    "ESIGN_SECRET_KEY": self.strong_secret,
                    "ESIGN_STORAGE_ENCRYPTION_KEY": self.strong_enc,
                    "ESIGN_STORAGE_ENCRYPTION_KEY": self.strong_enc,
                    "PYTHONUNBUFFERED": "1",
                }
            )
            env.pop("ESIGN_SKIP_DEFAULT_APP", None)
            env.pop("ESIGN_SKIP_DEFAULT_APP", None)

            # Start unpacked package by FULL PATH from a DIFFERENT working folder (Seventh Audit Item 1)!
            other_cwd = self.tmp / "different_working_dir"
            other_cwd.mkdir(parents=True, exist_ok=True)
            startup_full_path = (unpack_dir / "azure-startup.sh").as_posix()

            with log_file.open("wb") as lf:
                popen_kwargs = dict(
                    cwd=str(other_cwd),
                    env=env,
                    stdout=lf,
                    stderr=subprocess.STDOUT,
                )
                if os.name != "nt":
                    popen_kwargs["start_new_session"] = True
                proc = subprocess.Popen(
                    [bash_bin, startup_full_path],
                    **popen_kwargs,
                )
                try:
                    # Confirm web app responds 200 OK AND worker started!
                    web_ok = False
                    worker_ok = False
                    dl = time.monotonic() + 25.0
                    while time.monotonic() < dl and proc.poll() is None:
                        if not web_ok:
                            try:
                                r = requests.get(f"http://127.0.0.1:{port}/api/v1/health", timeout=1)
                                if r.status_code == 200:
                                    web_ok = True
                            except Exception:
                                pass
                        txt = log_file.read_text(encoding="utf-8", errors="ignore")
                        if "Started maintenance loop" in txt:
                            worker_ok = True
                        if web_ok and worker_ok:
                            break
                        time.sleep(0.25)

                    combined_log = log_file.read_text(encoding="utf-8", errors="ignore")
                    self.assertTrue(web_ok, f"Web app did not start via azure-startup.sh!\n{combined_log}")
                    self.assertTrue(worker_ok, f"Background worker did not start via azure-startup.sh!\n{combined_log}")
                finally:
                    # Kill the entire process tree BEFORE parent exits so child uvicorn/worker release all venv DLLs!
                    if os.name == "nt":
                        subprocess.run(
                            ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                            capture_output=True,
                        )
                    else:
                        try:
                            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                        except ProcessLookupError:
                            pass
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=5)
                    time.sleep(0.3)
        finally:
            if temp_zip.exists():
                temp_zip.unlink()

        self.assertFalse(temp_zip.exists())
        self.assertFalse((ROOT / "deploy-esign-azure.zip").exists())

    # --- Item 4: Retention never purges active requests and anchors on terminal date, NOT upload date ---
    def test_audit6_04_retention_skips_active_and_counts_from_terminal_date(self) -> None:
        storage_dir = self.tmp / "ret6_storage"
        app, base = self._spawn(local_storage_dir=storage_dir)
        oh = {"Authorization": f"Bearer {self._login(base, 'owner@audit6.example', 'OwnerStrong!Password2026')['access_token']}"}

        now_dt = datetime.now(timezone.utc)
        ts_90d = (now_dt - timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%SZ")
        ts_40d = (now_dt - timedelta(days=40)).strftime("%Y-%m-%dT%H:%M:%SZ")
        ts_5d = (now_dt - timedelta(days=5)).strftime("%Y-%m-%dT%H:%M:%SZ")

        def make_doc_and_req(label: str, req_status: str, *, terminal_ts: str | None = None) -> tuple[str, str]:
            did = self._upload_pdf(base, oh, label)
            rid = requests.post(
                f"{base}/api/v1/signature-requests",
                headers=oh,
                json={
                    "document_id": did,
                    "title": label,
                    "workflow_mode": "sequential",
                    "fields": [{"field_id": "s1", "field_type": "signature", "page": 1, "x": 100, "y": 150, "width": 160, "height": 30, "signer_role": "r1", "required": True}],
                    "signers": [{"name": "U", "email": f"{label.lower().replace(' ', '_')}@audit6.example", "role": "r1"}],
                },
                timeout=5,
            ).json()["request_id"]
            # Backdate document upload to 90 days ago!
            app.state.container.db.execute("UPDATE documents SET created_at = ? WHERE id = ?", (ts_90d, did))
            if req_status == "completed":
                app.state.container.db.execute(
                    "UPDATE signature_requests SET status = 'completed', completed_at = ?, updated_at = ? WHERE id = ?",
                    (terminal_ts, terminal_ts, rid),
                )
            elif req_status == "canceled":
                app.state.container.db.execute(
                    "UPDATE signature_requests SET status = 'canceled', canceled_at = ?, updated_at = ? WHERE id = ?",
                    (terminal_ts, terminal_ts, rid),
                )
            elif req_status == "declined":
                app.state.container.db.execute(
                    "UPDATE signature_requests SET status = 'declined', updated_at = ? WHERE id = ?",
                    (terminal_ts, rid),
                )
                app.state.container.db.execute(
                    "UPDATE request_signers SET status = 'declined', declined_at = ? WHERE request_id = ?",
                    (terminal_ts, rid),
                )
            elif req_status == "expired":
                app.state.container.db.execute(
                    "UPDATE signature_requests SET status = 'expired', expires_at = ?, updated_at = ? WHERE id = ?",
                    (terminal_ts, terminal_ts, rid),
                )
            else:
                app.state.container.db.execute(
                    "UPDATE signature_requests SET status = ?, updated_at = ? WHERE id = ?",
                    (req_status, ts_5d, rid),
                )
            return did, rid

        # Active requests (uploaded 90d ago): MUST NEVER be purged!
        d_sent, _ = make_doc_and_req("Active Sent", "sent")
        d_viewed, _ = make_doc_and_req("Active Viewed", "viewed")
        d_partial, _ = make_doc_and_req("Active Partial", "partially_signed")

        # Recently terminal requests (uploaded 90d ago, terminal 5d ago < 30d retention): MUST NOT be purged!
        d_comp_recent, _ = make_doc_and_req("Comp Recent", "completed", terminal_ts=ts_5d)
        d_canc_recent, _ = make_doc_and_req("Canc Recent", "canceled", terminal_ts=ts_5d)
        d_decl_recent, _ = make_doc_and_req("Decl Recent", "declined", terminal_ts=ts_5d)
        d_exp_recent, _ = make_doc_and_req("Exp Recent", "expired", terminal_ts=ts_5d)

        # Past-retention terminal requests (terminal 40d ago > 30d retention): MUST be purged!
        d_comp_old, _ = make_doc_and_req("Comp Old", "completed", terminal_ts=ts_40d)
        d_canc_old, _ = make_doc_and_req("Canc Old", "canceled", terminal_ts=ts_40d)
        d_decl_old, _ = make_doc_and_req("Decl Old", "declined", terminal_ts=ts_40d)
        d_exp_old, _ = make_doc_and_req("Exp Old", "expired", terminal_ts=ts_40d)

        org_id = app.state.container.db.fetchone("SELECT org_id FROM documents WHERE id = ?", (d_sent,))["org_id"]
        app.state.container.db.execute(
            "UPDATE organizations SET retention_days = 30, auto_delete_expired = 1 WHERE id = ?",
            (org_id,),
        )
        try:
            run_maintenance_cycle(
                settings=app.state.container.settings,
                db=app.state.container.db,
                storage=app.state.container.storage,
                audit=app.state.container.audit,
                emailer=app.state.container.emailer,
                webhooks=app.state.container.webhooks,
            )

            for label, did in [
                ("sent", d_sent),
                ("viewed", d_viewed),
                ("partially_signed", d_partial),
                ("completed 5d ago", d_comp_recent),
                ("canceled 5d ago", d_canc_recent),
                ("declined 5d ago", d_decl_recent),
                ("expired 5d ago", d_exp_recent),
            ]:
                row = app.state.container.db.fetchone("SELECT deleted_at FROM documents WHERE id = ?", (did,))
                self.assertIsNone(row["deleted_at"], f"Retention MUST NOT purge document ({label})!")

            for label, did in [
                ("completed 40d ago", d_comp_old),
                ("canceled 40d ago", d_canc_old),
                ("declined 40d ago", d_decl_old),
                ("expired 40d ago", d_exp_old),
            ]:
                row = app.state.container.db.fetchone("SELECT deleted_at FROM documents WHERE id = ?", (did,))
                self.assertIsNotNone(row["deleted_at"], f"Retention SHOULD purge document ({label})!")
        finally:
            app.state.container.db.execute("UPDATE organizations SET auto_delete_expired = 0 WHERE id = ?", (org_id,))


if __name__ == "__main__":
    unittest.main()
