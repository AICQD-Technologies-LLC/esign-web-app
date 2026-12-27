"""Unit tests for commercial-safe PDF engine (pypdf + reportlab + Pillow)."""

from __future__ import annotations

import base64
import io
import sys
import unittest
from pathlib import Path

from PIL import Image
from pypdf import PdfReader

from app.pdf_engine import (
    analyze_pdf_fields,
    generate_audit_certificate_pdf,
    inspect_pdf,
    stamp_signed_pdf,
)

SAMPLES_DIR = Path(__file__).resolve().parents[2] / "sample_documents"
if str(SAMPLES_DIR) not in sys.path:
    sys.path.insert(0, str(SAMPLES_DIR))
from generate_samples import build_sample_nda_pdf  # type: ignore[import-not-found]


def _make_drawn_signature_data_url() -> str:
    img = Image.new("RGBA", (180, 48), (255, 255, 255, 0))
    for x in range(12, 160):
        img.putpixel((x, 24), (15, 76, 129, 255))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode("ascii")


class TestPdfEngine(unittest.TestCase):
    def test_inspect_and_analyze_multipage_sample_pdf(self) -> None:
        pdf_bytes = build_sample_nda_pdf()
        info = inspect_pdf(pdf_bytes)
        self.assertEqual(info["page_count"], 2)

        analysis = analyze_pdf_fields(pdf_bytes, document_id="doc_nda")
        self.assertTrue(analysis["untrusted_content"])
        self.assertEqual(analysis["page_count"], 2)
        ftypes = {f["field_type"] for f in analysis["suggested_fields"]}
        self.assertIn("signature", ftypes)
        self.assertIn("date", ftypes)
        self.assertIn("name", ftypes)

    def test_stamp_typed_drawn_and_checkbox_fields_and_audit_certificate(self) -> None:
        pdf_bytes = build_sample_nda_pdf()
        fields = [
            {"field_id": "sig_typed", "field_type": "signature", "page": 2, "x": 120, "y": 162, "width": 180, "height": 34},
            {"field_id": "sig_drawn", "field_type": "signature", "page": 2, "x": 120, "y": 388, "width": 180, "height": 34},
            {"field_id": "name_1", "field_type": "name", "page": 2, "x": 140, "y": 208, "width": 160, "height": 24},
            {"field_id": "ack_1", "field_type": "checkbox", "page": 2, "x": 205, "y": 570, "width": 18, "height": 18},
        ]
        values = {
            "sig_typed": {"mode": "type", "text": "Alice Chen"},
            "sig_drawn": {"mode": "draw", "image_data_url": _make_drawn_signature_data_url()},
            "name_1": "Alice Chen",
            "ack_1": True,
        }
        signed_pdf = stamp_signed_pdf(pdf_bytes, fields, values, footer_stamp="Completed via Open E-Sign")
        reader = PdfReader(io.BytesIO(signed_pdf))
        self.assertEqual(len(reader.pages), 2)
        page2_text = reader.pages[1].extract_text() or ""
        self.assertIn("Alice Chen", page2_text)

        cert_pdf = generate_audit_certificate_pdf(
            org_name="Open E-Sign Demo Workspace",
            request_record={
                "id": "req_demo",
                "title": "Sample NDA",
                "document_version": 1,
                "workflow_mode": "sequential",
                "status": "completed",
                "signed_document_sha256": "deadbeef" * 8,
                "created_at": "2026-12-26T00:00:00Z",
                "completed_at": "2026-12-26T00:05:00Z",
            },
            document_record={"id": "doc_nda", "sha256": "cafebabe" * 8},
            signers=[
                {
                    "name": "Alice Chen",
                    "email": "alice@example.com",
                    "role": "party_a",
                    "routing_order": 1,
                    "status": "signed",
                    "consent_accepted": 1,
                    "consent_text_version": "esign-ueta-v1.0",
                    "consent_at": "2026-12-26T00:04:00Z",
                    "consent_ip": "127.0.0.1",
                    "consent_user_agent": "TestBrowser/1.0",
                    "signed_at": "2026-12-26T00:04:00Z",
                }
            ],
            audit_events=[
                {
                    "seq": 1,
                    "created_at": "2026-12-26T00:04:00Z",
                    "event_type": "signer.signed",
                    "actor_email": "alice@example.com",
                    "ip_address": "127.0.0.1",
                    "event_hash": "a" * 64,
                    "prev_hash": "0" * 64,
                }
            ],
            chain_verified=True,
        )
        cert_reader = PdfReader(io.BytesIO(cert_pdf))
        cert_text = cert_reader.pages[0].extract_text() or ""
        self.assertIn("CERTIFICATE OF COMPLETION", cert_text)
        self.assertIn("VERIFIED", cert_text)
        self.assertIn("Alice Chen", cert_text)


if __name__ == "__main__":
    unittest.main()
