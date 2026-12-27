"""Seed fictional demonstration organization, accounts, sample PDFs, and template."""

from __future__ import annotations

import json
import sys
import uuid
from pathlib import Path

from .audit import AuditLedger
from .database import Database, utc_now_iso
from .pdf_engine import inspect_pdf
from .security import hash_password
from .storage import ObjectStorage

# Allow importing sample PDF generator cleanly
_SAMPLES_DIR = Path(__file__).resolve().parent.parent.parent / "sample_documents"
if str(_SAMPLES_DIR) not in sys.path:
    sys.path.insert(0, str(_SAMPLES_DIR))


def ensure_production_admin(
    db: Database,
    audit: AuditLedger,
    *,
    org_name: str,
    admin_email: str,
    admin_password: str,
    admin_name: str,
) -> dict:
    """Idempotently bootstrap the primary organization and owner account in production."""
    email_clean = admin_email.strip().lower()
    existing = db.fetchone("SELECT id, org_id FROM users WHERE email = ?", (email_clean,))
    if existing:
        return {"bootstrapped": False, "org_id": existing["org_id"], "user_id": existing["id"]}

    now = utc_now_iso()
    org_id = "org_primary"
    if not db.fetchone("SELECT id FROM organizations WHERE id = ?", (org_id,)):
        db.execute(
            """
            INSERT INTO organizations (
                id, name, brand_color, logo_url, email_footer, email_templates_json,
                retention_days, auto_delete_expired, created_at, updated_at
            ) VALUES (?, ?, '#0F4C81', NULL, ?, '{}', 2555, 0, ?, ?)
            """,
            (org_id, org_name, f"Sent securely via {org_name} — Open E-Sign (sign.example.com)", now, now),
        )
    uid = f"usr_owner_{uuid.uuid4().hex[:10]}"
    db.execute(
        """
        INSERT INTO users (
            id, org_id, email, full_name, role, password_hash, mfa_enabled,
            mfa_secret, locale, is_active, created_at, updated_at
        ) VALUES (?, ?, ?, ?, 'owner', ?, 0, NULL, 'en', 1, ?, ?)
        """,
        (uid, org_id, email_clean, admin_name, hash_password(admin_password), now, now),
    )
    audit.record(
        org_id=org_id,
        actor_type="system",
        actor_id=uid,
        actor_email=email_clean,
        event_type="workspace.bootstrapped",
        payload={"org_name": org_name, "mode": "production"},
    )
    return {"bootstrapped": True, "org_id": org_id, "user_id": uid}


def seed_demo_data(db: Database, storage: ObjectStorage, audit: AuditLedger) -> dict:
    """Idempotently populate fictional demo org, users, sample documents, and a reusable template."""
    existing_org = db.fetchone("SELECT * FROM organizations WHERE id = 'org_demo'")
    if existing_org:
        return {"seeded": False, "org_id": "org_demo"}

    now = utc_now_iso()
    db.execute(
        """
        INSERT INTO organizations (
            id, name, brand_color, logo_url, email_footer, email_templates_json,
            retention_days, auto_delete_expired, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            "org_demo",
            "Open E-Sign Demo Workspace",
            "#0F4C81",
            None,
            "Sent securely via Open E-Sign (sign.example.com)",
            "{}",
            2555,
            0,
            now,
            now,
        ),
    )

    demo_users = [
        ("usr_admin", "admin@demo.example.com", "Alex Rivera (Demo Admin)", "owner", "DemoAdmin!2026", "en"),
        ("usr_member", "member@demo.example.com", "Lin Wei (Demo Member)", "member", "DemoMember!2026", "zh-CN"),
        ("usr_viewer", "viewer@demo.example.com", "Jordan Patel (Demo Viewer)", "viewer", "DemoViewer!2026", "en"),
    ]
    for uid, email, name, role, pwd, locale in demo_users:
        db.execute(
            """
            INSERT INTO users (
                id, org_id, email, full_name, role, password_hash, mfa_enabled,
                mfa_secret, locale, is_active, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, 0, NULL, ?, 1, ?, ?)
            """,
            (uid, "org_demo", email, name, role, hash_password(pwd), locale, now, now),
        )

    from generate_samples import build_sample_consulting_pdf, build_sample_nda_pdf  # type: ignore[import-not-found]

    nda_bytes = build_sample_nda_pdf()
    sow_bytes = build_sample_consulting_pdf()

    nda_info = inspect_pdf(nda_bytes)
    sow_info = inspect_pdf(sow_bytes)

    nda_key = "org_demo/documents/doc_demo_nda/v1.pdf.enc"
    sow_key = "org_demo/documents/doc_demo_sow/v1.pdf.enc"
    nda_sha = storage.put_encrypted(nda_key, nda_bytes)
    sow_sha = storage.put_encrypted(sow_key, sow_bytes)

    for doc_id, title, fname, folder, tags, sha, pcount, fsize, skey in [
        ("doc_demo_nda", "Mutual Non-Disclosure Agreement (Sample)", "sample_mutual_nda.pdf", "Legal", ["nda", "sample"], nda_sha, nda_info["page_count"], len(nda_bytes), nda_key),
        ("doc_demo_sow", "Consulting Statement of Work (Sample)", "sample_consulting_sow.pdf", "Vendors", ["sow", "sample"], sow_sha, sow_info["page_count"], len(sow_bytes), sow_key),
    ]:
        db.execute(
            """
            INSERT INTO documents (
                id, org_id, owner_user_id, title, filename, folder, tags_json,
                current_version, sha256, page_count, file_size_bytes, storage_key,
                malware_scan_status, malware_scan_details, metadata_json, created_at, updated_at
            ) VALUES (?, 'org_demo', 'usr_admin', ?, ?, ?, ?, 1, ?, ?, ?, ?, 'clean', '{"engine":"structural"}', '{}', ?, ?)
            """,
            (doc_id, title, fname, folder, json.dumps(tags), sha, pcount, fsize, skey, now, now),
        )
        db.execute(
            """
            INSERT INTO document_versions (
                id, document_id, version_number, sha256, page_count, file_size_bytes,
                storage_key, change_note, created_by, created_at
            ) VALUES (?, ?, 1, ?, ?, ?, ?, 'Initial sample upload', 'usr_admin', ?)
            """,
            (f"ver_{uuid.uuid4().hex[:12]}", doc_id, sha, pcount, fsize, skey, now),
        )

    nda_fields = [
        {"field_id": "party_a_init", "field_type": "initials", "page": 1, "x": 115, "y": 664, "width": 72, "height": 28, "signer_role": "party_a", "label": "Party A Initials", "required": True, "source": "user"},
        {"field_id": "party_a_sig", "field_type": "signature", "page": 2, "x": 120, "y": 162, "width": 180, "height": 34, "signer_role": "party_a", "label": "Party A Signature", "required": True, "source": "user"},
        {"field_id": "party_a_name", "field_type": "name", "page": 2, "x": 140, "y": 208, "width": 160, "height": 24, "signer_role": "party_a", "label": "Party A Printed Name", "required": True, "source": "user"},
        {"field_id": "party_a_date", "field_type": "date", "page": 2, "x": 110, "y": 288, "width": 115, "height": 24, "signer_role": "party_a", "label": "Party A Date", "required": True, "source": "user"},
        {"field_id": "party_b_sig", "field_type": "signature", "page": 2, "x": 120, "y": 388, "width": 180, "height": 34, "signer_role": "party_b", "label": "Party B Signature", "required": True, "source": "user"},
        {"field_id": "party_b_name", "field_type": "name", "page": 2, "x": 140, "y": 434, "width": 160, "height": 24, "signer_role": "party_b", "label": "Party B Printed Name", "required": True, "source": "user"},
        {"field_id": "party_b_date", "field_type": "date", "page": 2, "x": 110, "y": 514, "width": 115, "height": 24, "signer_role": "party_b", "label": "Party B Date", "required": True, "source": "user"},
        {"field_id": "party_b_ack", "field_type": "checkbox", "page": 2, "x": 205, "y": 570, "width": 18, "height": 18, "signer_role": "party_b", "label": "Acknowledge Electronic Terms", "required": True, "source": "user"},
    ]
    for f in nda_fields:
        db.execute(
            """
            INSERT INTO document_fields (
                id, document_id, field_id, field_type, page, x, y, width, height,
                signer_role, signer_id, label, required, confidence, source
            ) VALUES (?, 'doc_demo_nda', ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, 1.0, 'user')
            """,
            (
                f"df_{uuid.uuid4().hex[:12]}",
                f["field_id"],
                f["field_type"],
                f["page"],
                f["x"],
                f["y"],
                f["width"],
                f["height"],
                f["signer_role"],
                f["label"],
                1 if f["required"] else 0,
            ),
        )

    db.execute(
        """
        INSERT INTO templates (
            id, org_id, created_by, name, description, document_id, default_workflow_mode,
            roles_json, fields_json, default_reminder_policy_json, default_expiration_days, created_at, updated_at
        ) VALUES (?, 'org_demo', 'usr_admin', ?, ?, 'doc_demo_nda', 'sequential', ?, ?, ?, 14, ?, ?)
        """,
        (
            "tpl_demo_nda",
            "Standard Two-Party Mutual NDA",
            "Reusable sequential NDA template with Party A and Party B signature blocks.",
            json.dumps(["party_a", "party_b"]),
            json.dumps(nda_fields),
            json.dumps({"enabled": True, "first_reminder_days": 3, "repeat_interval_days": 3, "max_reminders": 3}),
            now,
            now,
        ),
    )

    audit.record(
        org_id="org_demo",
        document_id="doc_demo_nda",
        actor_type="system",
        actor_email="admin@demo.example.com",
        event_type="workspace.seeded",
        document_sha256=nda_sha,
        payload={"demo_accounts": ["admin@demo.example.com", "member@demo.example.com", "viewer@demo.example.com"]},
    )
    return {"seeded": True, "org_id": "org_demo"}
