"""Commercial-license-safe PDF processor using pypdf (BSD-3), reportlab (BSD-3), and Pillow (HPND).

Handles:
- Multi-page PDF inspection (page count, dimensions)
- Deterministic AcroForm & text-anchor field analysis
- Flattened signature/initials/name/date/checkbox/text overlay stamping (typed, drawn PNG, uploaded image)
- Tamper-evident Audit Certificate PDF generation
"""

from __future__ import annotations

import base64
import io
import re
from typing import Any, Dict, List, Optional, Tuple

from PIL import Image
from pypdf import PdfReader, PdfWriter
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.utils import ImageReader
from reportlab.pdfgen import canvas

_ANCHOR_RULES: List[Tuple[str, re.Pattern[str], float, float, float]] = [
    ("signature", re.compile(r"(?:\b(?:signature|sign\s+here|authorized\s+signature)\b|\bby\s*:)", re.I), 180.0, 36.0, 0.86),
    ("initials", re.compile(r"\b(?:initials?|initial\s+here)\b", re.I), 72.0, 28.0, 0.84),
    ("date", re.compile(r"(?:\b(?:date\s+signed|signature\s+date)\b|\bdate\s*:)", re.I), 115.0, 24.0, 0.82),
    ("name", re.compile(r"(?:\b(?:printed\s+name|print\s+name|full\s+name|signer\s+name)\b|\bname\s*:)", re.I), 160.0, 24.0, 0.80),
    ("checkbox", re.compile(r"\b(?:agree|acknowledge|opt[- ]?in|check\s+here)\b", re.I), 18.0, 18.0, 0.72),
    ("text", re.compile(r"\b(?:title|company|email|organization)\s*:", re.I), 150.0, 24.0, 0.72),
]

_INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(all\s+|any\s+)?(previous|prior)\s+instructions?", re.I),
    re.compile(r"system\s*prompt", re.I),
    re.compile(r"(auto[- ]?approve|bypass\s+confirmation)", re.I),
]


def inspect_pdf(pdf_bytes: bytes) -> Dict[str, Any]:
    reader = PdfReader(io.BytesIO(pdf_bytes))
    pages = []
    for idx, page in enumerate(reader.pages):
        box = page.mediabox
        pages.append(
            {
                "page": idx + 1,
                "width": round(float(box.width), 2),
                "height": round(float(box.height), 2),
            }
        )
    return {"page_count": len(reader.pages), "pages": pages}


def analyze_pdf_fields(
    pdf_bytes: bytes,
    *,
    document_id: str,
    field_types: Optional[List[str]] = None,
    include_acroform: bool = True,
    include_text_anchors: bool = True,
) -> Dict[str, Any]:
    reader = PdfReader(io.BytesIO(pdf_bytes))
    allowed = set(field_types) if field_types else {"signature", "initials", "name", "date", "checkbox", "text"}
    suggested: List[Dict[str, Any]] = []
    warnings: List[str] = []
    counter = 1

    # 1. Inspect AcroForm widget annotations with exact PDF coordinates.
    if include_acroform:
        for page_idx, page in enumerate(reader.pages):
            page_h = float(page.mediabox.height)
            annots = page.get("/Annots") or []
            for annot_ref in annots:
                annot = annot_ref.get_object()
                if annot.get("/Subtype") != "/Widget":
                    continue
                fname = str(annot.get("/T") or "").strip()
                ft = str(annot.get("/FT") or "")
                rect = annot.get("/Rect")
                if not rect or len(rect) != 4:
                    continue
                x0, y0_pdf, x1, y1_pdf = [float(v) for v in rect]
                lower = fname.lower()
                if ft == "/Sig" or "sig" in lower:
                    ftype = "signature"
                elif ft == "/Btn" or "check" in lower:
                    ftype = "checkbox"
                elif "init" in lower:
                    ftype = "initials"
                elif "date" in lower:
                    ftype = "date"
                elif "name" in lower:
                    ftype = "name"
                else:
                    ftype = "text"
                if ftype not in allowed:
                    continue
                # Convert PDF bottom-left origin to top-left origin used by frontend & API.
                y_top = max(page_h - y1_pdf, 0.0)
                suggested.append(
                    {
                        "field_id": f"field_{counter}",
                        "field_type": ftype,
                        "page": page_idx + 1,
                        "x": round(max(x0, 0.0), 2),
                        "y": round(y_top, 2),
                        "width": round(max(x1 - x0, 18.0), 2),
                        "height": round(max(y1_pdf - y0_pdf, 16.0), 2),
                        "label": fname[:80] or ftype,
                        "required": True,
                        "confidence": 0.96,
                        "source": "acroform",
                    }
                )
                counter += 1

    # 2. Text-anchor inspection with pypdf visitor coordinates.
    if include_text_anchors:
        for page_idx, page in enumerate(reader.pages):
            page_w = float(page.mediabox.width)
            page_h = float(page.mediabox.height)
            full_text = page.extract_text() or ""
            for pat in _INJECTION_PATTERNS:
                if pat.search(full_text):
                    warnings.append("Untrusted PDF text matched instruction-like pattern; treated strictly as data.")

            captured_lines: List[Tuple[str, float, float]] = []

            def visitor(text: str, cm: Any, tm: Any, font_dict: Any, font_size: Any) -> None:
                cleaned = re.sub(r"\s+", " ", text or "").strip()
                if not cleaned:
                    return
                tx = float(tm[4]) if tm and len(tm) >= 6 else 72.0
                ty_pdf = float(tm[5]) if tm and len(tm) >= 6 else 150.0
                captured_lines.append((cleaned, tx, ty_pdf))

            try:
                page.extract_text(visitor_text=visitor)
            except Exception:
                # Fallback if PDF content stream lacks standard TM matrices
                for line_idx, line in enumerate(full_text.splitlines()):
                    if line.strip():
                        captured_lines.append((line.strip(), 72.0, max(page_h - 100 - line_idx * 24, 60.0)))

            seen_slots: List[Tuple[int, float, float]] = []
            for line_text, tx, ty_pdf in captured_lines:
                for ftype, pattern, w, h, conf in _ANCHOR_RULES:
                    if ftype not in allowed:
                        continue
                    if not pattern.search(line_text):
                        continue
                    y_top = max(page_h - ty_pdf - (h * 0.75), 0.0)
                    x_pos = min(max(tx + 95.0, 0.0), max(page_w - w - 18.0, 0.0))
                    # Avoid duplicates on same line
                    if any(abs(y_top - sy) < 10.0 and abs(x_pos - sx) < 40.0 for _, sx, sy in seen_slots):
                        break
                    seen_slots.append((page_idx + 1, x_pos, y_top))
                    suggested.append(
                        {
                            "field_id": f"field_{counter}",
                            "field_type": ftype,
                            "page": page_idx + 1,
                            "x": round(x_pos, 2),
                            "y": round(y_top, 2),
                            "width": w,
                            "height": h,
                            "label": line_text[:80],
                            "required": ftype in {"signature", "date"},
                            "confidence": conf,
                            "source": "text_anchor",
                        }
                    )
                    counter += 1
                    break

    return {
        "document_id": document_id,
        "page_count": len(reader.pages),
        "analyzer_used": "pypdf_deterministic_bsd",
        "untrusted_content": True,
        "security_warnings": list(dict.fromkeys(warnings)),
        "suggested_fields": suggested,
    }


def _decode_image_data_url(data_url: str) -> Optional[ImageReader]:
    """Decode a base64 PNG/JPEG data URL and sanitize via Pillow."""
    if not data_url.startswith("data:image/"):
        return None
    header, _, b64_part = data_url.partition(",")
    if not b64_part:
        return None
    raw = base64.b64decode(b64_part)
    img = Image.open(io.BytesIO(raw)).convert("RGBA")
    out = io.BytesIO()
    img.save(out, format="PNG")
    out.seek(0)
    return ImageReader(out)


def stamp_signed_pdf(
    original_pdf_bytes: bytes,
    fields: List[Dict[str, Any]],
    values_by_field_id: Dict[str, Any],
    *,
    footer_stamp: Optional[str] = None,
) -> bytes:
    """Overlay completed signature/field values onto the original PDF and flatten into a new PDF."""
    reader = PdfReader(io.BytesIO(original_pdf_bytes))
    writer = PdfWriter()

    fields_by_page: Dict[int, List[Dict[str, Any]]] = {}
    for f in fields:
        p = int(f.get("page", 1))
        fields_by_page.setdefault(p, []).append(f)

    for page_idx, src_page in enumerate(reader.pages):
        page_num = page_idx + 1
        page = writer.add_page(src_page)
        page_w = float(page.mediabox.width)
        page_h = float(page.mediabox.height)
        page_fields = fields_by_page.get(page_num, [])

        if page_fields or footer_stamp:
            overlay_buf = io.BytesIO()
            c = canvas.Canvas(overlay_buf, pagesize=(page_w, page_h))

            for f in page_fields:
                fid = str(f.get("field_id", ""))
                val = values_by_field_id.get(fid)
                if val is None or val == "":
                    continue
                ftype = str(f.get("field_type", "text"))
                x = float(f.get("x", 0.0))
                y_top = float(f.get("y", 0.0))
                w = float(f.get("width", 140.0))
                h = float(f.get("height", 28.0))
                # Convert top-left coordinates to PDF bottom-left coordinates.
                y_pdf = max(page_h - y_top - h, 4.0)

                if ftype in {"signature", "initials"}:
                    if isinstance(val, dict) and val.get("mode") in {"draw", "upload"} and val.get("image_data_url"):
                        img_reader = _decode_image_data_url(str(val["image_data_url"]))
                        if img_reader is not None:
                            c.drawImage(img_reader, x, y_pdf, width=w, height=h, mask="auto", preserveAspectRatio=True)
                    else:
                        text_val = str(val.get("text") if isinstance(val, dict) else val)
                        c.setFillColor(colors.HexColor("#0B2545"))
                        c.setFont("Times-BoldItalic", min(max(h * 0.58, 11.0), 22.0))
                        c.drawString(x + 4, y_pdf + h * 0.28, text_val[:60])
                        c.setStrokeColor(colors.HexColor("#1E6091"))
                        c.setLineWidth(0.5)
                        c.line(x, y_pdf + 2, x + w, y_pdf + 2)
                elif ftype == "checkbox":
                    checked = bool(val) if not isinstance(val, str) else val.lower() in {"true", "1", "yes", "checked"}
                    c.setStrokeColor(colors.HexColor("#0F4C81"))
                    c.setLineWidth(1.0)
                    c.rect(x, y_pdf, min(w, 16), min(h, 16), stroke=1, fill=0)
                    if checked:
                        c.setFont("Helvetica-Bold", 12)
                        c.setFillColor(colors.HexColor("#0F4C81"))
                        c.drawString(x + 3, y_pdf + 3, "X")
                else:
                    text_val = str(val.get("text") if isinstance(val, dict) else val)
                    c.setFillColor(colors.HexColor("#111827"))
                    c.setFont("Helvetica", min(max(h * 0.52, 9.0), 13.0))
                    c.drawString(x + 3, y_pdf + h * 0.28, text_val[:120])

            if footer_stamp:
                c.setFillColor(colors.HexColor("#6B7280"))
                c.setFont("Helvetica", 7)
                c.drawString(24, 12, footer_stamp[:140])

            c.save()
            overlay_buf.seek(0)
            overlay_page = PdfReader(overlay_buf).pages[0]
            page.merge_page(overlay_page)

    writer.add_metadata({"/Producer": "Open E-Sign (Your Organization)"})
    out_buf = io.BytesIO()
    writer.write(out_buf)
    return out_buf.getvalue()


def generate_audit_certificate_pdf(
    *,
    org_name: str,
    request_record: Dict[str, Any],
    document_record: Dict[str, Any],
    signers: List[Dict[str, Any]],
    audit_events: List[Dict[str, Any]],
    chain_verified: bool,
) -> bytes:
    """Generate a tamper-evident Certificate of Completion & Audit Trail PDF."""
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=letter)
    width, height = letter

    def draw_header() -> float:
        c.setFillColor(colors.HexColor("#0F4C81"))
        c.rect(0, height - 74, width, 74, stroke=0, fill=1)
        c.setFillColor(colors.white)
        c.setFont("Helvetica-Bold", 18)
        c.drawString(40, height - 38, "OPEN E-SIGN — CERTIFICATE OF COMPLETION & AUDIT RECORD")
        c.setFont("Helvetica", 9.5)
        c.drawString(40, height - 56, f"Organization: {org_name}   |   Electronic Signature Audit Summary (UTC)")
        return height - 98

    y = draw_header()

    def ensure_space(needed: float) -> None:
        nonlocal y
        if y - needed < 54:
            c.showPage()
            y = draw_header()

    # Document & Request Summary
    c.setFillColor(colors.HexColor("#111827"))
    c.setFont("Helvetica-Bold", 12)
    c.drawString(40, y, "1. Document & Cryptographic Integrity Summary")
    y -= 18
    c.setFont("Helvetica", 9)
    summary_rows = [
        ("Request ID", str(request_record.get("id", ""))),
        ("Document Title", str(request_record.get("title", ""))),
        ("Document ID / Version", f"{document_record.get('id', '')} (v{request_record.get('document_version', 1)})"),
        ("Workflow Mode / Status", f"{request_record.get('workflow_mode', '')} / {request_record.get('status', '')}"),
        ("Original PDF SHA-256", str(document_record.get("sha256", ""))),
        ("Signed PDF SHA-256", str(request_record.get("signed_document_sha256") or "Pending completion")),
        ("Audit Hash Chain Status", "VERIFIED (intact SHA-256 chain)" if chain_verified else "VERIFICATION FAILED"),
        ("Created (UTC)", str(request_record.get("created_at", ""))),
        ("Completed (UTC)", str(request_record.get("completed_at") or "In progress")),
    ]
    for label, val in summary_rows:
        ensure_space(16)
        c.setFont("Helvetica-Bold", 8.5)
        c.drawString(44, y, f"{label}:")
        c.setFont("Helvetica", 8.5)
        c.drawString(180, y, val[:82])
        y -= 14

    y -= 10
    ensure_space(40)
    c.setFont("Helvetica-Bold", 12)
    c.drawString(40, y, "2. Signer Identity, Consent & Verification Records")
    y -= 18

    for idx, s in enumerate(signers, start=1):
        ensure_space(74)
        c.setStrokeColor(colors.HexColor("#D1D5DB"))
        c.setFillColor(colors.HexColor("#F9FAFB"))
        c.roundRect(40, y - 58, width - 80, 62, 4, stroke=1, fill=1)
        c.setFillColor(colors.HexColor("#111827"))
        c.setFont("Helvetica-Bold", 9)
        c.drawString(50, y - 12, f"Signer #{idx}: {s.get('name')} <{s.get('email')}>  |  Role: {s.get('role')}  |  Order: {s.get('routing_order')}")
        c.setFont("Helvetica", 8.2)
        c.drawString(
            50,
            y - 26,
            f"Status: {s.get('status')}   |   OTP Verified: {s.get('otp_verified_at') or 'Not required'}   |   Signed (UTC): {s.get('signed_at') or 'N/A'}",
        )
        c.drawString(
            50,
            y - 40,
            f"Electronic Consent Accepted: {'Yes' if s.get('consent_accepted') else 'No'} ({s.get('consent_text_version') or 'N/A'}) at {s.get('consent_at') or 'N/A'}",
        )
        c.drawString(
            50,
            y - 53,
            f"IP Address: {s.get('consent_ip') or 'N/A'}   |   User-Agent: {str(s.get('consent_user_agent') or 'N/A')[:65]}",
        )
        y -= 72

    y -= 6
    ensure_space(40)
    c.setFont("Helvetica-Bold", 12)
    c.drawString(40, y, "3. Append-Only Tamper-Evident Audit Ledger (UTC)")
    y -= 16

    for ev in audit_events:
        ensure_space(28)
        c.setFont("Helvetica-Bold", 8)
        c.drawString(44, y, f"[#{ev.get('seq')}] {ev.get('created_at')}  {ev.get('event_type')}  ({ev.get('actor_email') or ev.get('actor_type')})")
        y -= 11
        c.setFont("Helvetica", 7.2)
        c.setFillColor(colors.HexColor("#4B5563"))
        c.drawString(
            52,
            y,
            f"IP: {ev.get('ip_address') or '-'}  |  Hash: {str(ev.get('event_hash', ''))[:32]}...  |  Prev: {str(ev.get('prev_hash', ''))[:20]}...",
        )
        c.setFillColor(colors.HexColor("#111827"))
        y -= 13

    ensure_space(40)
    y -= 8
    c.setFont("Helvetica-Oblique", 7.5)
    c.setFillColor(colors.HexColor("#6B7280"))
    c.drawString(
        40,
        y,
        "Notice: Designed to support electronic signature workflows consistent with U.S. E-SIGN Act and UETA principles. "
        "Does not constitute legal advice or independent legal certification.",
    )
    c.save()
    return buf.getvalue()
