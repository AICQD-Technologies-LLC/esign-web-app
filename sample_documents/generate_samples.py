"""Generate fictional sample PDF documents for Open E-Sign demonstrations and tests."""

from __future__ import annotations

import io
from pathlib import Path
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas


def build_sample_nda_pdf() -> bytes:
    """Create a 2-page fictional Mutual Non-Disclosure Agreement PDF with signature blocks."""
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=letter)
    w, h = letter

    # Page 1
    c.setFillColor(colors.HexColor("#0F4C81"))
    c.rect(0, h - 68, w, 68, stroke=0, fill=1)
    c.setFillColor(colors.white)
    c.setFont("Helvetica-Bold", 18)
    c.drawString(54, h - 42, "MUTUAL NON-DISCLOSURE AGREEMENT (FICTIONAL SAMPLE)")
    c.setFillColor(colors.HexColor("#111827"))
    c.setFont("Helvetica", 10.5)

    y = h - 104
    paragraphs = [
        "This Mutual Non-Disclosure Agreement ('Agreement') is entered into between:",
        "Party A: Horizon BioLabs Demo Corp (Fictional Entity), 100 Innovation Way, Ankeny, IA 50023",
        "Party B: Recipient / Counterparty (Fictional Demo Signer)",
        "",
        "1. Confidential Information. Each party may disclose non-public technical, business, or",
        "   product information marked or reasonably understood to be confidential.",
        "",
        "2. Obligations. Receiving Party shall use Confidential Information solely to evaluate a",
        "   potential commercial collaboration and protect it with reasonable care.",
        "",
        "3. Term. Confidentiality obligations survive for three (3) years from the Effective Date.",
        "",
        "4. Electronic Execution. This Agreement may be executed electronically and in counterparts.",
    ]
    for line in paragraphs:
        c.drawString(54, y, line)
        y -= 20

    c.setFont("Helvetica-Bold", 10)
    c.drawString(54, 110, "Initials: ____________")
    c.setFont("Helvetica", 8.5)
    c.setFillColor(colors.HexColor("#6B7280"))
    c.drawString(54, 36, "Open E-Sign Sample Document — Page 1 of 2 (Fictional Demonstration Data)")
    c.showPage()

    # Page 2: Execution & Signature Block
    c.setFillColor(colors.HexColor("#111827"))
    c.setFont("Helvetica-Bold", 14)
    c.drawString(54, h - 72, "IN WITNESS WHEREOF — EXECUTION BLOCK")
    c.setFont("Helvetica", 10)
    c.drawString(54, h - 100, "By signing below, the parties agree to all terms of this sample agreement.")

    # Party A
    c.setFont("Helvetica-Bold", 11)
    c.drawString(54, h - 150, "PARTY A (Disclosing Party)")
    c.setFont("Helvetica", 10)
    c.drawString(54, h - 185, "Signature: ___________________________________")
    c.drawString(54, h - 225, "Printed Name: ________________________________")
    c.drawString(54, h - 265, "Title: _______________________________________")
    c.drawString(54, h - 305, "Date: ________________________________________")

    # Party B
    c.setFont("Helvetica-Bold", 11)
    c.drawString(54, h - 375, "PARTY B (Receiving Party)")
    c.setFont("Helvetica", 10)
    c.drawString(54, h - 410, "Signature: ___________________________________")
    c.drawString(54, h - 450, "Printed Name: ________________________________")
    c.drawString(54, h - 490, "Title: _______________________________________")
    c.drawString(54, h - 530, "Date: ________________________________________")

    c.drawString(54, h - 585, "Acknowledge electronic terms [  ]")
    c.setFont("Helvetica", 8.5)
    c.setFillColor(colors.HexColor("#6B7280"))
    c.drawString(54, 36, "Open E-Sign Sample Document — Page 2 of 2 (Fictional Demonstration Data)")
    c.save()
    return buf.getvalue()


def build_sample_consulting_pdf() -> bytes:
    """Create a 1-page fictional Consulting Statement of Work PDF."""
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=letter)
    w, h = letter
    c.setFillColor(colors.HexColor("#1E3A5F"))
    c.rect(0, h - 62, w, 62, stroke=0, fill=1)
    c.setFillColor(colors.white)
    c.setFont("Helvetica-Bold", 16)
    c.drawString(54, h - 38, "STATEMENT OF WORK — DEMO CONSULTING AGREEMENT")
    c.setFillColor(colors.HexColor("#111827"))
    c.setFont("Helvetica", 10.5)
    c.drawString(54, h - 100, "Client: Horizon BioLabs Demo Corp (Fictional)")
    c.drawString(54, h - 124, "Consultant: Elena Vance Consulting LLC (Fictional)")
    c.drawString(54, h - 154, "Scope: Architecture review and quality assurance advisory (40 hours).")
    c.drawString(54, h - 178, "Deliverables: Written architecture report and verification checklist.")
    c.drawString(54, h - 240, "Signature: ___________________________________")
    c.drawString(54, h - 280, "Printed Name: ________________________________")
    c.drawString(54, h - 320, "Date: ________________________________________")
    c.save()
    return buf.getvalue()


if __name__ == "__main__":
    out_dir = Path(__file__).resolve().parent
    (out_dir / "sample_mutual_nda.pdf").write_bytes(build_sample_nda_pdf())
    (out_dir / "sample_consulting_sow.pdf").write_bytes(build_sample_consulting_pdf())
    print(f"Generated sample PDFs in {out_dir}")
