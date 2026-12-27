"""End-to-end HTTP integration tests for Open E-Sign Web App & REAL Universal AI Agent Skill flow."""

from __future__ import annotations

import hashlib
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from urllib.parse import urlparse

import requests
import uvicorn

from app.config import Settings
from app.main import create_app
from app.security import generate_totp_code

ROOT = Path(__file__).resolve().parents[2]
SAMPLES_DIR = ROOT / "sample_documents"
SKILL_ROOT = ROOT.parent / "esign-agent-skill"
for p in (SAMPLES_DIR, SKILL_ROOT):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from generate_samples import build_sample_nda_pdf  # type: ignore[import-not-found]
try:
    from esign_skill import ESignClient, ESignConfig, ESignToolbox  # type: ignore[import-not-found]
    HAS_SKILL = True
except ImportError:
    HAS_SKILL = False


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class TestEndToEndSigningWorkflow(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmpdir = tempfile.TemporaryDirectory()
        tmp = Path(cls._tmpdir.name)
        port = _free_port()
        cls.base_url = f"http://127.0.0.1:{port}"
        cls.api_url = f"{cls.base_url}/api/v1"

        settings = Settings(
            env="development",
            public_base_url=cls.base_url,
            database_url=f"sqlite:///{tmp / 'e2e.db'}",
            local_storage_dir=tmp / "storage",
            storage_backend="local",
            email_provider="console",
            rate_limit_per_minute=1000,
            login_rate_limit_per_minute=50,
            seed_demo=True,
        )
        cls.app = create_app(settings)

        # Capture outbound OTP codes in-memory at the email transport layer for E2E verification
        # (OTP codes are NEVER exposed in API responses or stored in email_deliveries).
        cls.captured_otps: dict[str, str] = {}
        orig_send = cls.app.state.container.emailer.send_email

        def _spy_send_email(*, org, to_email, template_type, context, **kwargs):
            if template_type == "otp" and context.get("otp_code"):
                cls.captured_otps[to_email.lower()] = str(context["otp_code"])
            return orig_send(org=org, to_email=to_email, template_type=template_type, context=context, **kwargs)

        cls.app.state.container.emailer.send_email = _spy_send_email  # type: ignore[method-assign]

        cls.server = uvicorn.Server(
            uvicorn.Config(cls.app, host="127.0.0.1", port=port, log_level="warning", proxy_headers=False)
        )
        cls.thread = threading.Thread(target=cls.server.run, daemon=True)
        cls.thread.start()

        for _ in range(50):
            try:
                r = requests.get(f"{cls.api_url}/health", timeout=1)
                if r.status_code == 200:
                    break
            except Exception:
                time.sleep(0.1)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.should_exit = True
        cls.thread.join(timeout=5)
        cls._tmpdir.cleanup()

    def _login(self, email: str, password: str, totp_code: str | None = None) -> dict:
        r = requests.post(
            f"{self.api_url}/auth/login",
            json={"email": email, "password": password, "totp_code": totp_code},
            timeout=5,
        )
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def test_01_auth_mfa_rbac_and_dashboard(self) -> None:
        viewer = self._login("viewer@demo.example.com", "DemoViewer!2026")
        viewer_headers = {"Authorization": f"Bearer {viewer['access_token']}"}
        up = requests.post(
            f"{self.api_url}/documents",
            headers=viewer_headers,
            files={"file": ("test.pdf", build_sample_nda_pdf(), "application/pdf")},
            timeout=5,
        )
        self.assertEqual(up.status_code, 403)

        admin = self._login("admin@demo.example.com", "DemoAdmin!2026")
        headers = {"Authorization": f"Bearer {admin['access_token']}"}
        setup = requests.post(f"{self.api_url}/auth/mfa/setup", headers=headers, timeout=5).json()
        code = generate_totp_code(setup["secret"])
        en = requests.post(f"{self.api_url}/auth/mfa/enable", headers=headers, json={"code": code}, timeout=5)
        self.assertEqual(en.status_code, 200)

        no_mfa = self._login("admin@demo.example.com", "DemoAdmin!2026")
        self.assertTrue(no_mfa.get("mfa_required"))
        with_mfa = self._login("admin@demo.example.com", "DemoAdmin!2026", totp_code=generate_totp_code(setup["secret"]))
        self.assertIn("access_token", with_mfa)
        self.__class__.admin_totp_secret = setup["secret"]

        dash = requests.get(f"{self.api_url}/dashboard/summary", headers=headers, timeout=5).json()
        self.assertGreaterEqual(dash["metrics"]["total_documents"], 2)
        self.assertTrue(dash["audit_chain"]["verified"])

    def test_02_sequential_two_signer_otp_consent_completion_and_downloads(self) -> None:
        member = self._login("member@demo.example.com", "DemoMember!2026")
        headers = {"Authorization": f"Bearer {member['access_token']}"}

        pdf_bytes = build_sample_nda_pdf()
        up = requests.post(
            f"{self.api_url}/documents",
            headers=headers,
            files={"file": ("e2e_nda.pdf", pdf_bytes, "application/pdf")},
            data={"title": "E2E Sequential NDA", "folder": "Legal"},
            timeout=10,
        )
        self.assertEqual(up.status_code, 201, up.text)
        doc_id = up.json()["document_id"]

        v2 = requests.post(
            f"{self.api_url}/documents/{doc_id}/versions",
            headers=headers,
            files={"file": ("e2e_nda_v2.pdf", pdf_bytes, "application/pdf")},
            data={"change_note": "Clarified term clause"},
            timeout=10,
        )
        self.assertEqual(v2.status_code, 201)
        self.assertEqual(v2.json()["version_number"], 2)

        fields = [
            {"field_id": "s1_sig", "field_type": "signature", "page": 2, "x": 120, "y": 162, "width": 180, "height": 34, "signer_role": "party_a", "required": True},
            {"field_id": "s2_sig", "field_type": "signature", "page": 2, "x": 120, "y": 388, "width": 180, "height": 34, "signer_role": "party_b", "required": True},
            {"field_id": "s2_ack", "field_type": "checkbox", "page": 2, "x": 205, "y": 570, "width": 18, "height": 18, "signer_role": "party_b", "required": True},
        ]
        cf = requests.put(f"{self.api_url}/documents/{doc_id}/fields", headers=headers, json={"fields": fields}, timeout=5)
        self.assertEqual(cf.status_code, 200)

        req = requests.post(
            f"{self.api_url}/signature-requests",
            headers=headers,
            json={
                "document_id": doc_id,
                "title": "E2E Sequential NDA",
                "workflow_mode": "sequential",
                "signers": [
                    {"name": "Alice PartyA", "email": "alice.e2e@example.com", "role": "party_a", "routing_order": 1, "require_otp": False},
                    {"name": "Bob PartyB", "email": "bob.e2e@example.com", "role": "party_b", "routing_order": 2, "require_otp": True},
                ],
                "reminder_policy": {"enabled": True, "first_reminder_days": 3, "repeat_interval_days": 3, "max_reminders": 2},
            },
            timeout=5,
        )
        self.assertEqual(req.status_code, 201, req.text)
        req_id = req.json()["request_id"]

        sent = requests.post(f"{self.api_url}/signature-requests/{req_id}/send", headers=headers, json={}, timeout=5).json()
        self.assertEqual(sent["status"], "sent")
        self.assertIn("alice.e2e@example.com", sent["signing_links"])
        self.assertNotIn("bob.e2e@example.com", sent["signing_links"])
        token_1 = urlparse(sent["signing_links"]["alice.e2e@example.com"]).path.rsplit("/", 1)[-1]

        sess1 = requests.get(f"{self.api_url}/public/sign/{token_1}", timeout=5).json()
        self.assertEqual(sess1["signer"]["email"], "alice.e2e@example.com")
        bad_sub = requests.post(
            f"{self.api_url}/public/sign/{token_1}/submit",
            json={"consent_accepted": False, "field_values": {"s1_sig": {"mode": "type", "text": "Alice PartyA"}}},
            timeout=5,
        )
        self.assertEqual(bad_sub.status_code, 400)

        sub1 = requests.post(
            f"{self.api_url}/public/sign/{token_1}/submit",
            json={"consent_accepted": True, "field_values": {"s1_sig": {"mode": "type", "text": "Alice PartyA"}}},
            timeout=5,
        ).json()
        self.assertEqual(sub1["request_status"], "partially_signed")
        token_2 = urlparse(sub1["dev_next_signing_links"]["bob.e2e@example.com"]).path.rsplit("/", 1)[-1]

        # Signer 2 hits OTP gate -> PDF blocked before OTP verification
        self.assertEqual(requests.get(f"{self.api_url}/public/sign/{token_2}/pdf", timeout=5).status_code, 403)
        otp_req = requests.post(f"{self.api_url}/public/sign/{token_2}/otp/request", timeout=5)
        self.assertEqual(otp_req.status_code, 200)
        self.assertNotIn("dev_otp_code", otp_req.json())

        real_code = self.captured_otps["bob.e2e@example.com"]
        otp_ver = requests.post(f"{self.api_url}/public/sign/{token_2}/otp/verify", json={"code": real_code}, timeout=5)
        self.assertEqual(otp_ver.status_code, 200)

        self.assertEqual(requests.get(f"{self.api_url}/public/sign/{token_2}/pdf", timeout=5).status_code, 200)
        sub2 = requests.post(
            f"{self.api_url}/public/sign/{token_2}/submit",
            json={
                "consent_accepted": True,
                "field_values": {"s2_sig": {"mode": "type", "text": "Bob PartyB"}, "s2_ack": True},
            },
            timeout=10,
        ).json()
        self.assertEqual(sub2["request_status"], "completed")

        doc_resp = requests.get(f"{self.api_url}/signature-requests/{req_id}/document", headers=headers, timeout=10)
        self.assertEqual(doc_resp.status_code, 200)
        self.assertEqual(hashlib.sha256(doc_resp.content).hexdigest(), doc_resp.headers["X-Content-SHA256"])

        cert_resp = requests.get(f"{self.api_url}/signature-requests/{req_id}/audit-certificate", headers=headers, timeout=10)
        self.assertEqual(cert_resp.status_code, 200)
        self.assertEqual(hashlib.sha256(cert_resp.content).hexdigest(), cert_resp.headers["X-Content-SHA256"])

        ver = requests.get(f"{self.api_url}/audit/verify", headers=headers, timeout=5).json()
        self.assertTrue(ver["verified"])

    def test_03_full_two_signer_flow_using_real_skill_against_real_webapp(self) -> None:
        """Full two-signer sequential workflow driven by REAL ESignToolbox + API key + human web approval."""
        totp = generate_totp_code(self.admin_totp_secret) if hasattr(self, "admin_totp_secret") else None
        admin = self._login("admin@demo.example.com", "DemoAdmin!2026", totp_code=totp)
        human_headers = {"Authorization": f"Bearer {admin['access_token']}"}

        # Create real API key for the AI agent
        api_key = requests.post(
            f"{self.api_url}/api-keys",
            headers=human_headers,
            json={"name": "Real Skill E2E Key"},
            timeout=5,
        ).json()["api_key"]

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            sample_path = tmp_dir / "real_skill_two_signer_nda.pdf"
            sample_path.write_bytes(build_sample_nda_pdf())

            fields = [
                {"field_id": "p1_sig", "field_type": "signature", "page": 2, "x": 120, "y": 162, "width": 180, "height": 34, "signer_role": "party_a", "required": True},
                {"field_id": "p2_sig", "field_type": "signature", "page": 2, "x": 120, "y": 388, "width": 180, "height": 34, "signer_role": "party_b", "required": True},
            ]

            if not HAS_SKILL:
                # Standalone CI fallback (when sibling skill repo is not checked out beside web app)
                ah = {"X-API-Key": api_key}
                doc_id = requests.post(
                    f"{self.api_url}/documents",
                    headers=ah,
                    files={"file": ("nda.pdf", sample_path.read_bytes(), "application/pdf")},
                    data={"title": "Real Skill 2-Signer NDA"},
                    timeout=5,
                ).json()["document_id"]
                self.assertEqual(
                    requests.put(f"{self.api_url}/documents/{doc_id}/fields", headers=ah, json={"fields": fields, "replace_existing": True}, timeout=5).status_code,
                    200,
                )
                req_id = requests.post(
                    f"{self.api_url}/signature-requests",
                    headers=ah,
                    json={
                        "document_id": doc_id,
                        "title": "Real Skill 2-Signer NDA",
                        "workflow_mode": "sequential",
                        "signers": [
                            {"name": "Clara First", "email": "clara.skill@example.com", "role": "party_a", "routing_order": 1},
                            {"name": "David Second", "email": "david.skill@example.com", "role": "party_b", "routing_order": 2},
                        ],
                    },
                    timeout=5,
                ).json()["request_id"]
                ap = requests.post(f"{self.api_url}/approvals", headers=ah, json={"action": "send_signature_request", "request_id": req_id, "payload": {}}, timeout=5).json()
                self.assertEqual(requests.post(f"{self.api_url}/approvals/{ap['approval_id']}/approve", headers=ah, timeout=5).status_code, 403)
                atok = requests.post(f"{self.api_url}/approvals/{ap['approval_id']}/approve", headers=human_headers, timeout=5).json()["approval_token"]
                sent_data = requests.post(f"{self.api_url}/signature-requests/{req_id}/send", headers=ah, json={"confirmation_token": atok}, timeout=5).json()
                self.assertTrue(all(s["require_otp"] for s in sent_data["signers"]))
                tok1 = urlparse(sent_data["signing_links"]["clara.skill@example.com"]).path.rsplit("/", 1)[-1]
                self.assertEqual(requests.post(f"{self.api_url}/public/sign/{tok1}/otp/request", timeout=5).status_code, 200)
                self.assertEqual(requests.post(f"{self.api_url}/public/sign/{tok1}/otp/verify", json={"code": self.captured_otps["clara.skill@example.com"]}, timeout=5).status_code, 200)
                sub1 = requests.post(f"{self.api_url}/public/sign/{tok1}/submit", json={"consent_accepted": True, "field_values": {"p1_sig": {"mode": "type", "text": "Clara First"}}}, timeout=5).json()
                tok2 = urlparse(sub1["dev_next_signing_links"]["david.skill@example.com"]).path.rsplit("/", 1)[-1]
                self.assertEqual(requests.post(f"{self.api_url}/public/sign/{tok2}/otp/request", timeout=5).status_code, 200)
                self.assertEqual(requests.post(f"{self.api_url}/public/sign/{tok2}/otp/verify", json={"code": self.captured_otps["david.skill@example.com"]}, timeout=5).status_code, 200)
                sub2 = requests.post(f"{self.api_url}/public/sign/{tok2}/submit", json={"consent_accepted": True, "field_values": {"p2_sig": {"mode": "type", "text": "David Second"}}}, timeout=10).json()
                self.assertEqual(sub2["request_status"], "completed")
                return

            toolbox = ESignToolbox(
                ESignClient(
                    ESignConfig(
                        api_base_url=self.api_url,
                        auth_mode="api_key",
                        api_key=api_key,
                        allowed_upload_dir=tmp_dir,
                        allow_private_urls=True,
                    )
                )
            )

            # 1. Agent uploads & analyzes PDF
            up = toolbox.call_tool("upload_document", {"source": str(sample_path), "title": "Real Skill 2-Signer NDA"})
            self.assertTrue(up["ok"], up)
            doc_id = up["data"]["document_id"]

            an = toolbox.call_tool("analyze_document", {"document_id": doc_id})
            self.assertTrue(an["ok"], an)
            self.assertTrue(an["untrusted_content"])

            # 2. Agent configures fields for 2 signers & creates draft request
            cf = toolbox.call_tool("configure_signature_fields", {"document_id": doc_id, "fields": fields})
            self.assertTrue(cf["ok"], cf)

            cr = toolbox.call_tool(
                "create_signature_request",
                {
                    "document_id": doc_id,
                    "title": "Real Skill 2-Signer NDA",
                    "workflow_mode": "sequential",
                    "signers": [
                        {"name": "Clara First", "email": "clara.skill@example.com", "role": "party_a", "routing_order": 1},
                        {"name": "David Second", "email": "david.skill@example.com", "role": "party_b", "routing_order": 2},
                    ],
                },
            )
            self.assertTrue(cr["ok"], cr)
            req_id = cr["data"]["request_id"]

            # 3. Agent attempts send -> server requires human approval in web app!
            gate = toolbox.call_tool("send_signature_request", {"request_id": req_id})
            self.assertFalse(gate["ok"])
            self.assertTrue(gate["confirmation_required"])
            self.assertIsNone(gate["confirmation_token"])
            approval_id = gate["data"]["approval_id"]
            self.assertIn("document_sha256", gate["data"]["summary"])

            # 4. Signed-in human approves in the web app (API key cannot approve!)
            self.assertEqual(
                requests.post(f"{self.api_url}/approvals/{approval_id}/approve", headers={"X-API-Key": api_key}, timeout=5).status_code,
                403,
            )
            approved = requests.post(f"{self.api_url}/approvals/{approval_id}/approve", headers=human_headers, timeout=5)
            self.assertEqual(approved.status_code, 200, approved.text)
            approval_token = approved.json()["approval_token"]

            # 5. Agent sends using the single-use human approval token
            sent = toolbox.call_tool(
                "send_signature_request",
                {"request_id": req_id, "confirmed": True, "confirmation_token": approval_token},
            )
            self.assertTrue(sent["ok"], sent)
            self.assertEqual(sent["data"]["status"], "sent")

            # 6. API-key requests default require_otp=True; Signer 1 verifies OTP & signs -> Signer 2 verifies OTP & signs -> completed!
            self.assertTrue(all(s["require_otp"] for s in sent["data"]["signers"]), "API-key request must default require_otp=True")
            tok1 = urlparse(sent["data"]["signing_links"]["clara.skill@example.com"]).path.rsplit("/", 1)[-1]
            self.assertEqual(requests.post(f"{self.api_url}/public/sign/{tok1}/otp/request", timeout=5).status_code, 200)
            self.assertEqual(
                requests.post(
                    f"{self.api_url}/public/sign/{tok1}/otp/verify",
                    json={"code": self.captured_otps["clara.skill@example.com"]},
                    timeout=5,
                ).status_code,
                200,
            )
            sub1 = requests.post(
                f"{self.api_url}/public/sign/{tok1}/submit",
                json={"consent_accepted": True, "field_values": {"p1_sig": {"mode": "type", "text": "Clara First"}}},
                timeout=5,
            ).json()
            self.assertEqual(sub1["request_status"], "partially_signed")

            tok2 = urlparse(sub1["dev_next_signing_links"]["david.skill@example.com"]).path.rsplit("/", 1)[-1]
            self.assertEqual(requests.post(f"{self.api_url}/public/sign/{tok2}/otp/request", timeout=5).status_code, 200)
            self.assertEqual(
                requests.post(
                    f"{self.api_url}/public/sign/{tok2}/otp/verify",
                    json={"code": self.captured_otps["david.skill@example.com"]},
                    timeout=5,
                ).status_code,
                200,
            )
            sub2 = requests.post(
                f"{self.api_url}/public/sign/{tok2}/submit",
                json={"consent_accepted": True, "field_values": {"p2_sig": {"mode": "type", "text": "David Second"}}},
                timeout=10,
            ).json()
            self.assertEqual(sub2["request_status"], "completed")

            # 7. Agent verifies status and downloads signed PDF + audit certificate into allowed_upload_dir
            st = toolbox.call_tool("get_signature_status", {"request_id": req_id})
            self.assertEqual(st["data"]["status"], "completed")

            out_pdf = tmp_dir / "completed_nda.pdf"
            out_cert = tmp_dir / "completed_audit.pdf"
            dl1 = toolbox.call_tool("download_signed_document", {"request_id": req_id, "output_path": str(out_pdf)})
            dl2 = toolbox.call_tool("download_audit_certificate", {"request_id": req_id, "output_path": str(out_cert)})
            self.assertTrue(dl1["ok"] and dl1["data"]["integrity_verified"] and out_pdf.is_file(), dl1)
            self.assertTrue(dl2["ok"] and dl2["data"]["integrity_verified"] and out_cert.is_file(), dl2)


if __name__ == "__main__":
    unittest.main()
