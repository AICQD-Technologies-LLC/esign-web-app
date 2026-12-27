"""Re-audit regression tests covering Items 1 through 9.

Written BEFORE fixes to verify every remaining bug reproduces on the current code,
and re-run AFTER fixes to confirm complete resolution.
"""

from __future__ import annotations

import io
import logging
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlparse

import requests
import uvicorn
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas

# Prevent module-level app=create_app() from touching ./data/esign.db during imports
os.environ.setdefault("DATABASE_URL", "sqlite:///:memory:")

from app.config import Settings
from app.main import create_app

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


class TestReauditRegressions(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmpdir.name)
        self.db_url = os.getenv("TEST_DATABASE_URL") or f"sqlite:///{self.tmp / 'reaudit.db'}"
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
            login_rate_limit_per_minute=100,
            seed_demo=False,
            admin_email="owner@test.example",
            admin_password="OwnerStrong!Password2026",
            admin_name="Test Owner",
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

    def _upload_pdf(self, base: str, headers: dict, text: str = "REAUDIT DOC") -> str:
        r = requests.post(
            f"{base}/api/v1/documents",
            headers=headers,
            files={"file": ("doc.pdf", _make_pdf(text), "application/pdf")},
            data={"title": text},
            timeout=5,
        )
        self.assertEqual(r.status_code, 201, r.text)
        return r.json()["document_id"]

    # --- Item 1: Zero-signer orphan field rejected, every signer needs >=1 required signature field, finalize checks required values ---
    def test_reaudit_01_field_completeness_and_finalize_required_check(self) -> None:
        app, base = self._spawn()
        tok = self._login(base, "owner@test.example", "OwnerStrong!Password2026")["access_token"]
        h = {"Authorization": f"Bearer {tok}"}
        doc_id = self._upload_pdf(base, h)

        # 1a. Field assigned to nonexistent role (matches 0 signers) must be rejected before send
        req_orphan = requests.post(
            f"{base}/api/v1/signature-requests",
            headers=h,
            json={
                "document_id": doc_id,
                "title": "Orphan Field",
                "workflow_mode": "sequential",
                "fields": [
                    {"field_id": "s1", "field_type": "signature", "page": 1, "x": 100, "y": 150, "width": 160, "height": 30, "signer_role": "party_a", "required": True},
                    {"field_id": "orphan", "field_type": "text", "page": 1, "x": 100, "y": 210, "width": 160, "height": 24, "signer_role": "ghost_role", "required": True},
                ],
                "signers": [{"name": "A", "email": "a@test.example", "role": "party_a"}],
            },
            timeout=5,
        ).json()
        r_orphan = requests.post(f"{base}/api/v1/signature-requests/{req_orphan['request_id']}/send", headers=h, json={}, timeout=5)
        self.assertEqual(r_orphan.status_code, 400, f"Field matching 0 signers must be rejected: {r_orphan.text}")

        # 1b. Signer with NO required signature field (only optional or text) must be rejected before send
        req_nosig = requests.post(
            f"{base}/api/v1/signature-requests",
            headers=h,
            json={
                "document_id": doc_id,
                "title": "No Sig Field",
                "workflow_mode": "sequential",
                "fields": [
                    {"field_id": "t1", "field_type": "text", "page": 1, "x": 100, "y": 150, "width": 160, "height": 24, "signer_role": "party_a", "required": True},
                ],
                "signers": [{"name": "A", "email": "a2@test.example", "role": "party_a"}],
            },
            timeout=5,
        ).json()
        r_nosig = requests.post(f"{base}/api/v1/signature-requests/{req_nosig['request_id']}/send", headers=h, json={}, timeout=5)
        self.assertEqual(r_nosig.status_code, 400, f"Signer without a required signature field must be rejected: {r_nosig.text}")

        # 1c. Finalize must refuse if any required field has no value (simulate corrupted/missing field value in DB)
        req_ok = requests.post(
            f"{base}/api/v1/signature-requests",
            headers=h,
            json={
                "document_id": doc_id,
                "title": "Finalize Check",
                "workflow_mode": "parallel",
                "fields": [
                    {"field_id": "sig_a", "field_type": "signature", "page": 1, "x": 100, "y": 150, "width": 160, "height": 30, "signer_role": "party_a", "required": True},
                    {"field_id": "sig_b", "field_type": "signature", "page": 1, "x": 100, "y": 220, "width": 160, "height": 30, "signer_role": "party_b", "required": True},
                ],
                "signers": [
                    {"name": "A", "email": "fa@test.example", "role": "party_a"},
                    {"name": "B", "email": "fb@test.example", "role": "party_b"},
                ],
            },
            timeout=5,
        ).json()
        sent = requests.post(f"{base}/api/v1/signature-requests/{req_ok['request_id']}/send", headers=h, json={}, timeout=5).json()
        tok_a = urlparse(sent["signing_links"]["fa@test.example"]).path.rsplit("/", 1)[-1]
        tok_b = urlparse(sent["signing_links"]["fb@test.example"]).path.rsplit("/", 1)[-1]
        self.assertEqual(
            requests.post(f"{base}/api/v1/public/sign/{tok_a}/submit", json={"consent_accepted": True, "field_values": {"sig_a": {"mode": "type", "text": "A"}}}, timeout=5).status_code,
            200,
        )
        # Clear Signer A's stored value directly in DB to simulate missing required value before B completes
        app.state.container.db.execute(
            "UPDATE request_signers SET field_values_json = '{}' WHERE request_id = ? AND email = 'fa@test.example'",
            (req_ok["request_id"],),
        )
        sub_b = requests.post(
            f"{base}/api/v1/public/sign/{tok_b}/submit",
            json={"consent_accepted": True, "field_values": {"sig_b": {"mode": "type", "text": "B"}}},
            timeout=5,
        )
        self.assertGreaterEqual(sub_b.status_code, 400, f"Finalizing with missing required field value must fail: {sub_b.text}")

    # --- Item 2: Approval hash covers fields, require_otp, signer personal message, doc version/hash, message, order, expiry, reminders ---
    def test_reaudit_02_approval_hash_covers_every_result_affecting_attribute(self) -> None:
        app, base = self._spawn()
        htok = self._login(base, "owner@test.example", "OwnerStrong!Password2026")["access_token"]
        hh = {"Authorization": f"Bearer {htok}"}
        api_key = requests.post(f"{base}/api/v1/api-keys", headers=hh, json={"name": "k2"}, timeout=5).json()["api_key"]
        ah = {"X-API-Key": api_key}
        doc_id = self._upload_pdf(base, hh)

        def make_draft_and_approve():
            req = requests.post(
                f"{base}/api/v1/signature-requests",
                headers=ah,
                json={
                    "document_id": doc_id,
                    "title": "Full Hash Test",
                    "workflow_mode": "sequential",
                    "email_message": "Original msg",
                    "expires_at": "2027-02-01T00:00:00Z",
                    "reminder_policy": {"enabled": True, "first_reminder_days": 3, "repeat_interval_days": 3, "max_reminders": 2},
                    "fields": [
                        {"field_id": "s1", "field_type": "signature", "page": 1, "x": 100, "y": 150, "width": 160, "height": 30, "signer_role": "r1", "required": True},
                        {"field_id": "s2", "field_type": "signature", "page": 1, "x": 100, "y": 220, "width": 160, "height": 30, "signer_role": "r2", "required": True},
                    ],
                    "signers": [
                        {"name": "S1", "email": "s1@test.example", "role": "r1", "routing_order": 1, "require_otp": False, "message": "Hi S1"},
                        {"name": "S2", "email": "s2@test.example", "role": "r2", "routing_order": 2, "require_otp": False, "message": "Hi S2"},
                    ],
                },
                timeout=5,
            ).json()
            rid = req["request_id"]
            ap = requests.post(f"{base}/api/v1/approvals", headers=ah, json={"action": "send_signature_request", "request_id": rid, "payload": {}}, timeout=5).json()
            # Summary MUST expose fields, document_version, require_otp, personal_message
            self.assertIn("fields", ap["summary"])
            self.assertIn("document_version", ap["summary"])
            self.assertIn("require_otp", ap["summary"]["signers"][0])
            self.assertIn("personal_message", ap["summary"]["signers"][0])
            approved = requests.post(f"{base}/api/v1/approvals/{ap['approval_id']}/approve", headers=hh, timeout=5).json()
            return rid, approved["approval_token"]

        mutations = [
            ("fields", lambda rid: requests.patch(f"{base}/api/v1/signature-requests/{rid}", headers=ah, json={"fields": [{"field_id": "s1", "field_type": "signature", "page": 1, "x": 250, "y": 150, "width": 160, "height": 30, "signer_role": "r1", "required": True}, {"field_id": "s2", "field_type": "signature", "page": 1, "x": 100, "y": 220, "width": 160, "height": 30, "signer_role": "r2", "required": True}]}, timeout=5)),
            ("require_otp", lambda rid: requests.put(f"{base}/api/v1/signature-requests/{rid}/signers", headers=ah, json={"workflow_mode": "sequential", "signers": [{"name": "S1", "email": "s1@test.example", "role": "r1", "routing_order": 1, "require_otp": True, "message": "Hi S1"}, {"name": "S2", "email": "s2@test.example", "role": "r2", "routing_order": 2, "require_otp": False, "message": "Hi S2"}]}, timeout=5)),
            ("personal_message", lambda rid: requests.put(f"{base}/api/v1/signature-requests/{rid}/signers", headers=ah, json={"workflow_mode": "sequential", "signers": [{"name": "S1", "email": "s1@test.example", "role": "r1", "routing_order": 1, "require_otp": False, "message": "CHANGED MSG"}, {"name": "S2", "email": "s2@test.example", "role": "r2", "routing_order": 2, "require_otp": False, "message": "Hi S2"}]}, timeout=5)),
            ("document_version", lambda rid: app.state.container.db.execute("UPDATE signature_requests SET document_version = 2 WHERE id = ?", (rid,))),
            ("email_message", lambda rid: requests.patch(f"{base}/api/v1/signature-requests/{rid}", headers=ah, json={"email_message": "Altered email body"}, timeout=5)),
            ("order", lambda rid: requests.patch(f"{base}/api/v1/signature-requests/{rid}", headers=ah, json={"workflow_mode": "parallel"}, timeout=5)),
            ("expires_at", lambda rid: requests.patch(f"{base}/api/v1/signature-requests/{rid}", headers=ah, json={"expires_at": "2027-06-01T00:00:00Z"}, timeout=5)),
            ("reminders", lambda rid: requests.patch(f"{base}/api/v1/signature-requests/{rid}", headers=ah, json={"reminder_policy": {"enabled": False, "first_reminder_days": 7, "repeat_interval_days": 7, "max_reminders": 1}}, timeout=5)),
        ]
        for label, mutate in mutations:
            rid, atok = make_draft_and_approve()
            mutate(rid)
            res = requests.post(f"{base}/api/v1/signature-requests/{rid}/send", headers=ah, json={"confirmation_token": atok}, timeout=5)
            self.assertEqual(res.status_code, 409, f"Mutating {label} after approval MUST return 409, got {res.status_code}: {res.text}")

    # --- Item 3: Viewer cannot approve/reject (403); audit records both approver & requester ---
    def test_reaudit_03_approval_permissions_and_audit_actors(self) -> None:
        app, base = self._spawn()
        htok = self._login(base, "owner@test.example", "OwnerStrong!Password2026")["access_token"]
        hh = {"Authorization": f"Bearer {htok}"}
        # Create viewer
        viewer_email = f"viewer_{uuid.uuid4().hex[:8]}@test.example"
        requests.post(
            f"{base}/api/v1/users",
            headers=hh,
            json={"email": viewer_email, "full_name": "Viewer User", "password": "ViewerStrong!2026", "role": "viewer"},
            timeout=5,
        )
        vtok = self._login(base, viewer_email, "ViewerStrong!2026")["access_token"]
        vh = {"Authorization": f"Bearer {vtok}"}

        doc_id = self._upload_pdf(base, hh)
        req_id = requests.post(
            f"{base}/api/v1/signature-requests",
            headers=hh,
            json={
                "document_id": doc_id,
                "title": "Perm Test",
                "workflow_mode": "sequential",
                "fields": [{"field_id": "s1", "field_type": "signature", "page": 1, "x": 100, "y": 150, "width": 160, "height": 30, "signer_role": "r1", "required": True}],
                "signers": [{"name": "A", "email": "a@test.example", "role": "r1"}],
            },
            timeout=5,
        ).json()["request_id"]
        ap = requests.post(f"{base}/api/v1/approvals", headers=hh, json={"action": "send_signature_request", "request_id": req_id, "payload": {}}, timeout=5).json()
        aid = ap["approval_id"]

        # Viewer MUST get 403 on BOTH approve and reject!
        self.assertEqual(requests.post(f"{base}/api/v1/approvals/{aid}/approve", headers=vh, timeout=5).status_code, 403)
        self.assertEqual(requests.post(f"{base}/api/v1/approvals/{aid}/reject", headers=vh, timeout=5).status_code, 403)

        # Owner approves -> audit log must record both approver and requester
        self.assertEqual(requests.post(f"{base}/api/v1/approvals/{aid}/approve", headers=hh, timeout=5).status_code, 200)
        ev = app.state.container.db.fetchone("SELECT payload_json FROM audit_events WHERE event_type = 'approval.granted' ORDER BY seq DESC LIMIT 1")
        self.assertIn("approver_user_id", ev["payload_json"])
        self.assertIn("requester_user_id", ev["payload_json"])

    # --- Item 4: Simultaneous parallel signers finalize EXACTLY ONCE ---
    def test_reaudit_04_simultaneous_signers_finalize_exactly_once(self) -> None:
        app, base = self._spawn()
        htok = self._login(base, "owner@test.example", "OwnerStrong!Password2026")["access_token"]
        hh = {"Authorization": f"Bearer {htok}"}
        doc_id = self._upload_pdf(base, hh, "PARALLEL RACE")
        req_id = requests.post(
            f"{base}/api/v1/signature-requests",
            headers=hh,
            json={
                "document_id": doc_id,
                "title": "Parallel Race",
                "workflow_mode": "parallel",
                "fields": [
                    {"field_id": "s1", "field_type": "signature", "page": 1, "x": 100, "y": 150, "width": 160, "height": 30, "signer_role": "r1", "required": True},
                    {"field_id": "s2", "field_type": "signature", "page": 1, "x": 100, "y": 220, "width": 160, "height": 30, "signer_role": "r2", "required": True},
                ],
                "signers": [
                    {"name": "P1", "email": "p1@test.example", "role": "r1"},
                    {"name": "P2", "email": "p2@test.example", "role": "r2"},
                ],
            },
            timeout=5,
        ).json()["request_id"]
        sent = requests.post(f"{base}/api/v1/signature-requests/{req_id}/send", headers=hh, json={}, timeout=5).json()
        tok1 = urlparse(sent["signing_links"]["p1@test.example"]).path.rsplit("/", 1)[-1]
        tok2 = urlparse(sent["signing_links"]["p2@test.example"]).path.rsplit("/", 1)[-1]

        barrier = threading.Barrier(2)
        orig_dispatch = app.state.container.webhooks.dispatch

        def synced_dispatch(org_id: str, event_type: str, payload: dict):
            if event_type == "signer.signed":
                # Force both parallel signers to reach the finalization check at the exact same instant
                barrier.wait(timeout=5)
            return orig_dispatch(org_id, event_type, payload)

        app.state.container.webhooks.dispatch = synced_dispatch  # type: ignore[method-assign]

        captured_comp_urls: dict[str, str] = {}
        orig_email_send = app.state.container.emailer.send_email

        def spy_email_send(*, org, to_email, template_type, context, **kwargs):
            if template_type == "completed" and context.get("signing_url"):
                captured_comp_urls[to_email.lower()] = str(context["signing_url"])
            return orig_email_send(org=org, to_email=to_email, template_type=template_type, context=context, **kwargs)

        app.state.container.emailer.send_email = spy_email_send  # type: ignore[method-assign]

        def submit(tok: str, fid: str, name: str):
            return requests.post(
                f"{base}/api/v1/public/sign/{tok}/submit",
                json={"consent_accepted": True, "field_values": {fid: {"mode": "type", "text": name}}},
                timeout=15,
            )

        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(submit, tok1, "s1", "P1")
            f2 = pool.submit(submit, tok2, "s2", "P2")
            r1, r2 = f1.result(), f2.result()
        self.assertEqual(r1.status_code, 200, r1.text)
        self.assertEqual(r2.status_code, 200, r2.text)

        comp_events = app.state.container.db.fetchall("SELECT id FROM audit_events WHERE request_id = ? AND event_type = 'request.completed'", (req_id,))
        self.assertEqual(len(comp_events), 1, f"Expected exactly 1 request.completed event, got {len(comp_events)}")

        comp_emails = app.state.container.db.fetchall("SELECT recipient_email, body_preview FROM email_deliveries WHERE request_id = ? AND template_type = 'completed'", (req_id,))
        self.assertEqual(len(comp_emails), 2, f"Expected exactly 1 completion email per signer (2 total), got {len(comp_emails)}")
        self.assertEqual(len(captured_comp_urls), 2)
        # Every outbound completion email link must actually work, AND persisted body_preview MUST redact the token!
        for email_addr, url in captured_comp_urls.items():
            comp_tok = urlparse(url).path.rsplit("/", 1)[-1]
            dl = requests.get(f"{base}/api/v1/public/sign/{comp_tok}/completed-pdf", timeout=5)
            self.assertEqual(dl.status_code, 200, f"Completion link broken for {email_addr}")
            for em in comp_emails:
                self.assertNotIn(comp_tok, em["body_preview"], "Raw completion token leaked in email_deliveries!")

    # --- Item 5: Rejected signer edit leaves existing signers & links completely unchanged ---
    def test_reaudit_05_rejected_signer_edit_is_transactional_no_side_effects(self) -> None:
        _, base = self._spawn()
        htok = self._login(base, "owner@test.example", "OwnerStrong!Password2026")["access_token"]
        hh = {"Authorization": f"Bearer {htok}"}
        doc_id = self._upload_pdf(base, hh)
        req_id = requests.post(
            f"{base}/api/v1/signature-requests",
            headers=hh,
            json={
                "document_id": doc_id,
                "title": "Atomic Edit",
                "workflow_mode": "sequential",
                "fields": [
                    {"field_id": "s1", "field_type": "signature", "page": 1, "x": 100, "y": 150, "width": 160, "height": 30, "signer_role": "r1", "required": True},
                ],
                "signers": [{"name": "KeepMe", "email": "keep@test.example", "role": "r1"}],
            },
            timeout=5,
        ).json()["request_id"]
        sent = requests.post(f"{base}/api/v1/signature-requests/{req_id}/send", headers=hh, json={}, timeout=5).json()
        orig_tok = urlparse(sent["signing_links"]["keep@test.example"]).path.rsplit("/", 1)[-1]

        # Invalid edit 1: two signers sharing the same role 'r1' -> field s1 shared -> MUST fail (400) without mutating existing signer/link!
        bad_shared = requests.put(
            f"{base}/api/v1/signature-requests/{req_id}/signers",
            headers=hh,
            json={
                "workflow_mode": "sequential",
                "signers": [
                    {"name": "Dup1", "email": "dup1@test.example", "role": "r1"},
                    {"name": "Dup2", "email": "dup2@test.example", "role": "r1"},
                ],
            },
            timeout=5,
        )
        self.assertEqual(bad_shared.status_code, 400, f"Shared-role signer edit must fail: {bad_shared.text}")

        # Original signer and original signing link MUST remain untouched and working!
        st0 = requests.get(f"{base}/api/v1/signature-requests/{req_id}", headers=hh, timeout=5).json()
        self.assertEqual([s["email"] for s in st0["signers"]], ["keep@test.example"])
        self.assertEqual(requests.get(f"{base}/api/v1/public/sign/{orig_tok}", timeout=5).status_code, 200)

        # Invalid edit 2: replaces r1 with role 'wrong_role' -> field s1 matches 0 signers -> MUST fail (400)
        bad = requests.put(
            f"{base}/api/v1/signature-requests/{req_id}/signers",
            headers=hh,
            json={"workflow_mode": "sequential", "signers": [{"name": "Broken", "email": "bad@test.example", "role": "wrong_role"}]},
            timeout=5,
        )
        self.assertEqual(bad.status_code, 400, f"Invalid signer edit must fail: {bad.text}")

        # Original signer and original signing link MUST STILL remain untouched and working!
        st = requests.get(f"{base}/api/v1/signature-requests/{req_id}", headers=hh, timeout=5).json()
        self.assertEqual([s["email"] for s in st["signers"]], ["keep@test.example"])
        self.assertEqual(requests.get(f"{base}/api/v1/public/sign/{orig_tok}", timeout=5).status_code, 200)

    # --- Item 6: Real skill against real running server for ALL 5 approved actions ---
    def test_reaudit_06_real_skill_all_5_approved_actions_succeed(self) -> None:
        _, base = self._spawn()
        htok = self._login(base, "owner@test.example", "OwnerStrong!Password2026")["access_token"]
        hh = {"Authorization": f"Bearer {htok}"}
        api_key = requests.post(f"{base}/api/v1/api-keys", headers=hh, json={"name": "skill5"}, timeout=5).json()["api_key"]

        sample_pdf = self.tmp / "all5.pdf"
        sample_pdf.write_bytes(_make_pdf("ALL 5 APPROVED ACTIONS"))

        if not HAS_SKILL:
            # Standalone CI fallback when sibling skill repo is not checked out: test all 5 approved actions via REST
            ah = {"X-API-Key": api_key}
            doc_id = self._upload_pdf(base, hh, "ALL 5 STANDALONE")
            req_id = requests.post(
                f"{base}/api/v1/signature-requests",
                headers=ah,
                json={
                    "document_id": doc_id,
                    "title": "All 5",
                    "workflow_mode": "sequential",
                    "fields": [{"field_id": "s1", "field_type": "signature", "page": 1, "x": 100, "y": 150, "width": 160, "height": 30, "signer_role": "r1", "required": True}],
                    "signers": [{"name": "A", "email": "a@test.example", "role": "r1"}],
                },
                timeout=5,
            ).json()["request_id"]

            def _approve_rest(action: str, resource_id: str, payload: dict) -> str:
                ap = requests.post(f"{base}/api/v1/approvals", headers=ah, json={"action": action, "request_id": resource_id, "payload": payload}, timeout=5).json()
                return requests.post(f"{base}/api/v1/approvals/{ap['approval_id']}/approve", headers=hh, timeout=5).json()["approval_token"]

            t1 = _approve_rest("send_signature_request", req_id, {})
            self.assertEqual(requests.post(f"{base}/api/v1/signature-requests/{req_id}/send", headers=ah, json={"confirmation_token": t1}, timeout=5).status_code, 200)
            t2 = _approve_rest("send_reminder", req_id, {"message": "Friendly nudge", "only_pending": True})
            self.assertEqual(requests.post(f"{base}/api/v1/signature-requests/{req_id}/remind", headers=ah, json={"message": "Friendly nudge", "only_pending": True, "confirmation_token": t2}, timeout=5).status_code, 200)
            sig_payload = {"workflow_mode": "sequential", "signers": [{"name": "A Replaced", "email": "a2@test.example", "role": "r1", "routing_order": 1}]}
            t3 = _approve_rest("add_signers", req_id, sig_payload)
            self.assertEqual(requests.put(f"{base}/api/v1/signature-requests/{req_id}/signers", headers=ah, json={**sig_payload, "confirmation_token": t3}, timeout=5).status_code, 200)
            fld_payload = {"fields": [{"field_id": "s1", "field_type": "signature", "page": 1, "x": 140, "y": 160, "width": 180, "height": 34, "signer_role": "r1", "required": True}], "replace_existing": True}
            t4 = _approve_rest("configure_signature_fields", doc_id, fld_payload)
            self.assertEqual(requests.put(f"{base}/api/v1/documents/{doc_id}/fields", headers=ah, json={**fld_payload, "confirmation_token": t4}, timeout=5).status_code, 200)
            t5 = _approve_rest("cancel_signature_request", req_id, {"reason": "Done testing", "notify_signers": True})
            self.assertEqual(requests.post(f"{base}/api/v1/signature-requests/{req_id}/cancel", headers=ah, json={"reason": "Done testing", "notify_signers": True, "confirmation_token": t5}, timeout=5).status_code, 200)
            return

        tb = ESignToolbox(
            ESignClient(
                ESignConfig(
                    api_base_url=f"{base}/api/v1",
                    auth_mode="api_key",
                    api_key=api_key,
                    allowed_upload_dir=self.tmp,
                    allow_private_urls=True,
                )
            )
        )

        def approve_in_webapp(gate_res: dict) -> str:
            self.assertFalse(gate_res["ok"], gate_res)
            self.assertTrue(gate_res["confirmation_required"], gate_res)
            aid = gate_res["data"]["approval_id"]
            ap = requests.post(f"{base}/api/v1/approvals/{aid}/approve", headers=hh, timeout=5)
            self.assertEqual(ap.status_code, 200, ap.text)
            return ap.json()["approval_token"]

        doc_id = tb.call_tool("upload_document", {"source": str(sample_pdf), "title": "All 5"})["data"]["document_id"]
        fields = [{"field_id": "s1", "field_type": "signature", "page": 1, "x": 100, "y": 150, "width": 160, "height": 30, "signer_role": "r1", "required": True}]
        self.assertTrue(tb.call_tool("configure_signature_fields", {"document_id": doc_id, "fields": fields})["ok"])
        req_id = tb.call_tool(
            "create_signature_request",
            {"document_id": doc_id, "title": "All 5", "workflow_mode": "sequential", "signers": [{"name": "A", "email": "a@test.example", "role": "r1"}]},
        )["data"]["request_id"]

        # Action 1: send_signature_request
        tok1 = approve_in_webapp(tb.call_tool("send_signature_request", {"request_id": req_id}))
        r1 = tb.call_tool("send_signature_request", {"request_id": req_id, "confirmed": True, "confirmation_token": tok1})
        self.assertTrue(r1["ok"], f"Approved send failed: {r1}")

        # Action 2: send_reminder
        tok2 = approve_in_webapp(tb.call_tool("send_reminder", {"request_id": req_id, "message": "Friendly nudge"}))
        r2 = tb.call_tool("send_reminder", {"request_id": req_id, "message": "Friendly nudge", "confirmed": True, "confirmation_token": tok2})
        self.assertTrue(r2["ok"], f"Approved remind failed: {r2}")

        # Action 3: add_signers (on active request!)
        new_signers = [{"name": "A Replaced", "email": "a2@test.example", "role": "r1", "routing_order": 1}]
        tok3 = approve_in_webapp(tb.call_tool("add_signers", {"request_id": req_id, "workflow_mode": "sequential", "signers": new_signers}))
        r3 = tb.call_tool("add_signers", {"request_id": req_id, "workflow_mode": "sequential", "signers": new_signers, "confirmed": True, "confirmation_token": tok3})
        self.assertTrue(r3["ok"], f"Approved add_signers failed: {r3}")

        # Action 4: configure_signature_fields (on document with active request!)
        upd_fields = [{"field_id": "s1", "field_type": "signature", "page": 1, "x": 140, "y": 160, "width": 180, "height": 34, "signer_role": "r1", "required": True}]
        tok4 = approve_in_webapp(tb.call_tool("configure_signature_fields", {"document_id": doc_id, "fields": upd_fields}))
        r4 = tb.call_tool("configure_signature_fields", {"document_id": doc_id, "fields": upd_fields, "confirmed": True, "confirmation_token": tok4})
        self.assertTrue(r4["ok"], f"Approved configure_signature_fields failed: {r4}")

        # Action 5: cancel_signature_request
        tok5 = approve_in_webapp(tb.call_tool("cancel_signature_request", {"request_id": req_id, "reason": "Done testing"}))
        r5 = tb.call_tool("cancel_signature_request", {"request_id": req_id, "reason": "Done testing", "confirmed": True, "confirmation_token": tok5})
        self.assertTrue(r5["ok"], f"Approved cancel failed: {r5}")

    # --- Item 7: Atomic idempotency (8 parallel identical requests + retry before consuming approval) ---
    def test_reaudit_07_atomic_idempotency_8_parallel_and_retry_with_approval(self) -> None:
        app, base = self._spawn()
        htok = self._login(base, "owner@test.example", "OwnerStrong!Password2026")["access_token"]
        hh = {"Authorization": f"Bearer {htok}"}
        api_key = requests.post(f"{base}/api/v1/api-keys", headers=hh, json={"name": "idem"}, timeout=5).json()["api_key"]
        ah = {"X-API-Key": api_key}
        doc_id = self._upload_pdf(base, hh)

        # 7a. 8 parallel identical POST /signature-requests with same Idempotency-Key -> 1 row, identical request_id!
        barrier = threading.Barrier(8)
        payload = {
            "document_id": doc_id,
            "title": "Parallel Idem",
            "workflow_mode": "sequential",
            "fields": [{"field_id": "s1", "field_type": "signature", "page": 1, "x": 100, "y": 150, "width": 160, "height": 30, "signer_role": "r1", "required": True}],
            "signers": [{"name": "A", "email": "a@test.example", "role": "r1"}],
        }

        idem_parallel = f"parallel-8-{uuid.uuid4().hex[:8]}"
        idem_send = f"send-retry-{uuid.uuid4().hex[:8]}"

        def fire():
            barrier.wait()
            return requests.post(
                f"{base}/api/v1/signature-requests",
                headers={**ah, "Idempotency-Key": idem_parallel},
                json=payload,
                timeout=15,
            )

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = [f.result() for f in [pool.submit(fire) for _ in range(8)]]
        for r in results:
            self.assertEqual(r.status_code, 201, r.text)
        ids = {r.json()["request_id"] for r in results}
        self.assertEqual(len(ids), 1, f"8 parallel identical requests created multiple rows: {ids}")
        req_id = next(iter(ids))

        # 7b. Retry an approved send with same Idempotency-Key -> replays 200 without failing on consumed approval!
        ap = requests.post(f"{base}/api/v1/approvals", headers=ah, json={"action": "send_signature_request", "request_id": req_id, "payload": {}}, timeout=5).json()
        atok = requests.post(f"{base}/api/v1/approvals/{ap['approval_id']}/approve", headers=hh, timeout=5).json()["approval_token"]
        send_h = {**ah, "Idempotency-Key": idem_send}
        s1 = requests.post(f"{base}/api/v1/signature-requests/{req_id}/send", headers=send_h, json={"confirmation_token": atok}, timeout=5)
        s2 = requests.post(f"{base}/api/v1/signature-requests/{req_id}/send", headers=send_h, json={"confirmation_token": atok}, timeout=5)
        self.assertEqual(s1.status_code, 200, s1.text)
        self.assertEqual(s2.status_code, 200, f"Idempotent retry of approved send failed: {s2.status_code} {s2.text}")

    # --- Item 8: Trusted proxies forward real client IP to audit & rate limiter, reject wildcard, warn in prod ---
    def test_reaudit_08_trusted_proxies_real_ip_and_prod_warning(self) -> None:
        # 8a. Reject wildcard trusted proxies
        with self.assertRaises(ValueError):
            Settings(trusted_proxies=["*"]).validate_trusted_proxies()
        with self.assertRaises(ValueError):
            Settings(trusted_proxies=["0.0.0.0/0"]).validate_trusted_proxies()

        # 8b. Production startup warns if trusted_proxies is empty
        with self.assertLogs("app.main", level="WARNING") as cm:
            create_app(
                Settings(
                    env="production",
                    database_url=f"sqlite:///{self.tmp / 'prod_warn.db'}",
                    local_storage_dir=self.tmp / "pw_store",
                    secret_key=self.strong_secret,
                    storage_encryption_key=self.strong_enc,
                    seed_demo=False,
                    trusted_proxies=[],
                )
            )
        self.assertTrue(any("trusted_proxies" in msg.lower() for msg in cm.output), cm.output)

        # 8c. Configured trusted proxy forwards real client IP to audit log & per-client rate limiter
        app, base = self._spawn(trusted_proxies=["127.0.0.1"], rate_limit_per_minute=4)
        self._login(base, "owner@test.example", "OwnerStrong!Password2026", headers={"X-Forwarded-For": "198.51.100.42"})
        ev = app.state.container.db.fetchone("SELECT ip_address FROM audit_events WHERE event_type = 'auth.login' ORDER BY seq DESC LIMIT 1")
        self.assertEqual(ev["ip_address"], "198.51.100.42")

        # Exhaust rate limit for 198.51.100.42 -> 429, while 198.51.100.43 still gets 200!
        got_429 = False
        for _ in range(5):
            r = requests.get(f"{base}/api/v1/health", headers={"X-Forwarded-For": "198.51.100.42"}, timeout=5)
            if r.status_code == 429:
                got_429 = True
                break
        self.assertTrue(got_429)
        r_other = requests.get(f"{base}/api/v1/health", headers={"X-Forwarded-For": "198.51.100.43"}, timeout=5)
        self.assertEqual(r_other.status_code, 200)

    # --- Item 9: API keys cannot create users or other API keys; worker storage matches API in docker-compose ---
    def test_reaudit_09_api_key_escalation_blocked_and_compose_worker_storage(self) -> None:
        _, base = self._spawn()
        htok = self._login(base, "owner@test.example", "OwnerStrong!Password2026")["access_token"]
        hh = {"Authorization": f"Bearer {htok}"}
        # Create an API key with admin scopes to ensure auth_type check blocks it regardless of scopes!
        api_key = requests.post(
            f"{base}/api/v1/api-keys",
            headers=hh,
            json={"name": "broad", "scopes": ["users:manage", "apikeys:manage", "documents:read"]},
            timeout=5,
        ).json()["api_key"]
        ah = {"X-API-Key": api_key}

        r_user = requests.post(
            f"{base}/api/v1/users",
            headers=ah,
            json={"email": "escalated@test.example", "full_name": "Esc", "password": "Escalated!Pass2026", "role": "owner"},
            timeout=5,
        )
        self.assertEqual(r_user.status_code, 403, f"API key must NOT create users: {r_user.text}")

        r_key = requests.post(f"{base}/api/v1/api-keys", headers=ah, json={"name": "nested-key"}, timeout=5)
        self.assertEqual(r_key.status_code, 403, f"API key must NOT create other API keys: {r_key.text}")

        # Check worker storage default matches API in docker-compose.yml
        compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        worker_section = compose.split("  worker:", 1)[1].split("  frontend:", 1)[0]
        self.assertIn(":-s3}", worker_section, "Worker default storage backend must match API (s3) in docker-compose.yml")
        seed_txt = (ROOT / "backend" / "app" / "seed.py").read_text(encoding="utf-8")
        self.assertNotIn("org_aicqd", seed_txt, "Public copy must not contain org_aicqd")


if __name__ == "__main__":
    unittest.main()
