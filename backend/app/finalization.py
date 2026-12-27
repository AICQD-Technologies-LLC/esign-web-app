"""Shared atomic request finalization & idempotent post-completion artifact recovery.

Each finalization attempt writes to a unique storage path; only the winner's path and SHA-256
are committed in the database, and any slower loser immediately deletes its unused blob.
Completion emails are enqueued in email_outbox in the SAME transaction as status='completed'
and delivered with exclusive leases so API and worker can never duplicate or break links.
"""

from __future__ import annotations

import json
import uuid
from typing import Any, Dict, List

from fastapi import HTTPException

from . import outbox
from .audit import AuditLedger
from .config import Settings
from .database import Database, utc_now_iso
from .email_service import EmailService
from .pdf_engine import generate_audit_certificate_pdf, stamp_signed_pdf
from .security import sha256_bytes, validate_field_value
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


def complete_post_finalization_artifacts(
    *,
    settings: Settings,
    db: Database,
    storage: ObjectStorage,
    audit: AuditLedger,
    emailer: EmailService,
    webhooks: WebhookDispatcher,
    org: Dict[str, Any],
    req_row: Dict[str, Any],
    dispatch_webhook: bool = False,
) -> bool:
    """Idempotently ensure a completed (non-purged) request has:
    1. Its `request.completed` audit event (recorded at most once).
    2. Its encrypted Audit Certificate PDF (written to a unique path; loser deleted).
    3. Any due `completed` email_outbox rows delivered with exclusive leases (never guessed from email_deliveries).

    Returns True if any missing artifact, audit event, or outbox email was created/repaired.
    """
    repaired = False
    req_id = req_row["id"]
    doc = db.fetchone("SELECT * FROM documents WHERE id = ?", (req_row["document_id"],))
    # Fifth Audit Item 2: NEVER touch or recreate artifacts for retention-purged documents!
    if not doc or doc.get("deleted_at") is not None:
        return False

    pinned_sha = req_row.get("pinned_document_sha256") or doc["sha256"]
    signed_sha = req_row.get("signed_document_sha256") or ""

    # 1. Ensure `request.completed` audit event exists (at most once)
    existing_comp_ev = db.fetchone(
        "SELECT id FROM audit_events WHERE request_id = ? AND event_type = 'request.completed' LIMIT 1",
        (req_id,),
    )
    if not existing_comp_ev:
        audit.record(
            org_id=org["id"],
            request_id=req_id,
            document_id=req_row["document_id"],
            actor_type="system",
            event_type="request.completed",
            document_sha256=signed_sha or None,
            payload={"pinned_document_sha256": pinned_sha, "signed_document_sha256": signed_sha},
        )
        repaired = True

    signers = db.fetchall(
        "SELECT * FROM request_signers WHERE request_id = ? ORDER BY routing_order ASC, created_at ASC",
        (req_id,),
    )

    # 2. Ensure Audit Certificate PDF exists (unique storage key; conditional UPDATE; loser deleted)
    fresh_req = db.fetchone("SELECT * FROM signature_requests WHERE id = ?", (req_id,))
    assert fresh_req is not None
    cert_sha = fresh_req.get("audit_certificate_sha256")
    if not fresh_req.get("audit_cert_storage_key"):
        events = audit.list_for_request(org["id"], req_id)
        chain_ok, _, _ = audit.verify_org_chain(org["id"])
        pinned_doc_meta = {**doc, "sha256": pinned_sha}
        cert_pdf = generate_audit_certificate_pdf(
            org_name=org["name"],
            request_record=fresh_req,
            document_record=pinned_doc_meta,
            signers=signers,
            audit_events=events,
            chain_verified=chain_ok,
        )
        cert_attempt = uuid.uuid4().hex[:16]
        cert_key = f"{org['id']}/requests/{req_id}/audit_certificate_{cert_attempt}.pdf.enc"
        cert_sha_new = storage.put_encrypted(cert_key, cert_pdf)
        with db.locked_org_transaction(org["id"]) as conn:
            # Re-verify document was not purged concurrently before recording cert key
            doc_live = db.fetchone_in_conn(conn, "SELECT deleted_at FROM documents WHERE id = ?", (req_row["document_id"],))
            if doc_live and doc_live.get("deleted_at") is None:
                updated_cert = db.execute_in_conn(
                    conn,
                    """
                    UPDATE signature_requests
                    SET audit_cert_storage_key = ?, audit_certificate_sha256 = ?
                    WHERE id = ? AND audit_cert_storage_key IS NULL
                    """,
                    (cert_key, cert_sha_new, req_id),
                )
            else:
                updated_cert = 0
        if updated_cert == 1:
            cert_sha = cert_sha_new
            repaired = True
        else:
            try:
                storage.delete(cert_key)
            except Exception:
                pass

    # 3. Deliver ONLY tracked completion emails from email_outbox (with exclusive leases!)
    ob_stats = outbox.process_due_outbox(
        settings=settings,
        db=db,
        audit=audit,
        emailer=emailer,
        request_id=req_id,
        template_type="completed",
    )
    if ob_stats["sent"] > 0:
        repaired = True

    if dispatch_webhook and repaired:
        webhooks.dispatch(
            org["id"],
            "request.completed",
            {
                "request_id": req_id,
                "title": req_row["title"],
                "signed_document_sha256": signed_sha,
                "audit_certificate_sha256": cert_sha,
            },
        )
    return repaired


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
    """Stamp signed PDF to a unique attempt path, conditionally transition status -> 'completed'
    and enqueue completion outbox rows + request.completed audit event in ONE atomic transaction,
    delete the blob immediately if another attempt won, and generate post-completion artifacts.

    Returns True iff this caller won the conditional transition to 'completed'.
    """
    doc = db.fetchone("SELECT * FROM documents WHERE id = ?", (req_row["document_id"],))
    if not doc or doc.get("deleted_at") is not None:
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

    # Fourth Audit Item 3: Write each finalization attempt to a UNIQUE storage key!
    completed_at = utc_now_iso()
    attempt_id = uuid.uuid4().hex[:16]
    footer = f"Completed electronically via {settings.app_name} | Request {req_row['id']} | {completed_at}"
    signed_pdf = stamp_signed_pdf(original_pdf, fields, merged_values, footer_stamp=footer)
    signed_key = f"{org['id']}/requests/{req_row['id']}/signed_{attempt_id}.pdf.enc"
    signed_sha = storage.put_encrypted(signed_key, signed_pdf)

    # Atomic conditional transition + request.completed audit + completion outbox rows in ONE transaction!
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
        if updated == 1:
            # Cancel any obsolete pending invitation/reminder outbox rows for this now-completed request
            db.execute_in_conn(
                conn,
                """
                UPDATE email_outbox
                SET status = 'canceled', lease_owner = NULL, lease_expires_at = NULL, updated_at = ?
                WHERE request_id = ? AND template_type IN ('invitation', 'reminder') AND status IN ('pending', 'sending')
                """,
                (completed_at, req_row["id"]),
            )
            audit.record(
                org_id=org["id"],
                request_id=req_row["id"],
                document_id=req_row["document_id"],
                actor_type="system",
                event_type="request.completed",
                document_sha256=signed_sha,
                payload={"pinned_document_sha256": pinned_sha, "signed_document_sha256": signed_sha},
                conn=conn,
            )
            for s in signers:
                outbox.enqueue_email_in_conn(
                    db,
                    conn,
                    org_id=org["id"],
                    request_id=req_row["id"],
                    signer_id=s["id"],
                    recipient_email=s["email"],
                    template_type="completed",
                    send_key="final",
                    max_attempts=settings.email_max_attempts,
                    retry_window_hours=settings.email_retry_window_hours,
                )
    if updated != 1:
        # Another attempt won the race (e.g. after our lease expired) — delete our loser file immediately!
        try:
            storage.delete(signed_key)
        except Exception:
            pass
        return False

    updated_req = db.fetchone("SELECT * FROM signature_requests WHERE id = ?", (req_row["id"],))
    assert updated_req is not None
    complete_post_finalization_artifacts(
        settings=settings,
        db=db,
        storage=storage,
        audit=audit,
        emailer=emailer,
        webhooks=webhooks,
        org=org,
        req_row=updated_req,
        dispatch_webhook=True,
    )
    return True
