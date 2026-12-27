"""Shared atomic request finalization used by both the API server and crash-recovery worker."""

from __future__ import annotations

import json
from typing import Any, Dict, List

from fastapi import HTTPException

from .audit import AuditLedger
from .config import Settings
from .database import Database, utc_now_iso
from .email_service import EmailService
from .pdf_engine import generate_audit_certificate_pdf, stamp_signed_pdf
from .security import generate_secure_token, hash_token, sha256_bytes, validate_field_value
from .storage import ObjectStorage
from .webhooks import WebhookDispatcher


def assigned_fields_for_signer(
    all_fields: List[Dict[str, Any]],
    signer: Dict[str, Any],
    total_signers: int,
) -> List[Dict[str, Any]]:
    """Return ONLY the fields explicitly assigned to this signer (never shared across signers)."""
    result: List[Dict[str, Any]] = []
    for f in all_fields:
        fid_signer = f.get("signer_id")
        f_role = f.get("signer_role")
        if fid_signer:
            if fid_signer == signer["id"]:
                result.append(f)
        elif f_role:
            if f_role == signer["role"]:
                result.append(f)
        elif total_signers == 1:
            result.append(f)
    return result


def finalize_completed_request(
    *,
    settings: Settings,
    db: Database,
    storage: ObjectStorage,
    audit: AuditLedger,
    emailer: EmailService,
    webhooks: WebhookDispatcher,
    org: Dict[str, Any],
    req_row: Dict[str, Any],
) -> bool:
    """Stamp signed PDF, transition status -> 'completed' atomically under DB lock, generate audit cert, and email signers.

    Returns True iff this caller won the conditional transition to 'completed'.
    """
    doc = db.fetchone("SELECT * FROM documents WHERE id = ?", (req_row["document_id"],))
    if not doc:
        raise HTTPException(status_code=404, detail="Pinned document not found for finalization")

    pinned_key = req_row.get("pinned_storage_key") or doc["storage_key"]
    pinned_sha = req_row.get("pinned_document_sha256") or doc["sha256"]
    original_pdf = storage.get_decrypted(pinned_key)

    actual_sha = sha256_bytes(original_pdf)
    if actual_sha != pinned_sha:
        raise HTTPException(
            status_code=500,
            detail="Document integrity check failed: pinned PDF SHA-256 mismatch before finalization.",
        )

    fields = json.loads(req_row.get("fields_json") or "[]")
    signers = db.fetchall(
        "SELECT * FROM request_signers WHERE request_id = ? ORDER BY routing_order ASC, created_at ASC",
        (req_row["id"],),
    )

    merged_values: Dict[str, Any] = {}
    for s in signers:
        allowed_ids = {f["field_id"] for f in assigned_fields_for_signer(fields, s, len(signers))}
        vals = json.loads(s.get("field_values_json") or "{}")
        for fid, val in vals.items():
            if fid in allowed_ids:
                merged_values[fid] = val

    # Refuse to finalize if ANY required field is missing or invalid
    for f in fields:
        if bool(f.get("required", True)):
            fid = str(f.get("field_id", ""))
            try:
                validate_field_value(
                    str(f.get("field_type", "text")),
                    merged_values.get(fid),
                    required=True,
                    label=str(f.get("label") or fid),
                )
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=f"Cannot finalize request: {exc}") from exc

    completed_at = utc_now_iso()
    footer = f"Completed electronically via {settings.app_name} | Request {req_row['id']} | {completed_at}"
    signed_pdf = stamp_signed_pdf(original_pdf, fields, merged_values, footer_stamp=footer)
    signed_key = f"{org['id']}/requests/{req_row['id']}/signed.pdf.enc"
    signed_sha = storage.put_encrypted(signed_key, signed_pdf)

    # Conditional atomic status transition under the shared per-org DB lock
    with db.locked_org_transaction(org["id"]) as conn:
        updated = db.execute_in_conn(
            conn,
            """
            UPDATE signature_requests
            SET status = 'completed', completed_at = ?, signed_storage_key = ?,
                signed_document_sha256 = ?, finalizing_lease_until = NULL, updated_at = ?
            WHERE id = ? AND status IN ('sent', 'viewed', 'partially_signed')
            """,
            (completed_at, signed_key, signed_sha, completed_at, req_row["id"]),
        )
    if updated != 1:
        return False

    audit.record(
        org_id=org["id"],
        request_id=req_row["id"],
        document_id=req_row["document_id"],
        actor_type="system",
        event_type="request.completed",
        document_sha256=signed_sha,
        payload={"pinned_document_sha256": pinned_sha, "signed_document_sha256": signed_sha},
    )

    updated_req = db.fetchone("SELECT * FROM signature_requests WHERE id = ?", (req_row["id"],))
    assert updated_req is not None
    events = audit.list_for_request(org["id"], req_row["id"])
    chain_ok, _, _ = audit.verify_org_chain(org["id"])
    pinned_doc_meta = {**doc, "sha256": pinned_sha}
    cert_pdf = generate_audit_certificate_pdf(
        org_name=org["name"],
        request_record=updated_req,
        document_record=pinned_doc_meta,
        signers=signers,
        audit_events=events,
        chain_verified=chain_ok,
    )
    cert_key = f"{org['id']}/requests/{req_row['id']}/audit_certificate.pdf.enc"
    cert_sha = storage.put_encrypted(cert_key, cert_pdf)
    db.execute(
        "UPDATE signature_requests SET audit_cert_storage_key = ?, audit_certificate_sha256 = ? WHERE id = ?",
        (cert_key, cert_sha, req_row["id"]),
    )

    # Issue accountless completion download token links ONLY AFTER status='completed' is committed
    for s in signers:
        comp_token = generate_secure_token(32)
        db.execute(
            "UPDATE request_signers SET completion_token_hash = ? WHERE id = ?",
            (hash_token(comp_token), s["id"]),
        )
        emailer.send_email(
            org=org,
            to_email=s["email"],
            template_type="completed",
            context={
                "signer_name": s["name"],
                "title": req_row["title"],
                "signing_url": f"{settings.public_base_url}/sign/{comp_token}",
            },
            request_id=req_row["id"],
            signer_id=s["id"],
        )

    webhooks.dispatch(
        org["id"],
        "request.completed",
        {
            "request_id": req_row["id"],
            "title": req_row["title"],
            "signed_document_sha256": signed_sha,
            "audit_certificate_sha256": cert_sha,
        },
    )
    return True
