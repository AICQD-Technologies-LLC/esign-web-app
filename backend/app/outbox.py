"""Transactional Email Outbox engine with leased claiming, exponential backoff,
strict attempt/window caps, and zero persisted raw signing tokens.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from .audit import AuditLedger
from .config import Settings
from .database import Database, utc_now_iso
from .email_service import EmailService
from .security import generate_secure_token, hash_token

# Increasing retry delays across failures (up to 5 attempts within 24 hours):
# Failure 1 -> 1 min, Failure 2 -> 5 min, Failure 3 -> 30 min, Failure 4 -> 2 hours, Failure 5 -> failed.
RETRY_BACKOFF_SECONDS: Tuple[int, ...] = (60, 300, 1800, 7200)


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(ts: Optional[str]) -> Optional[datetime]:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None


def enqueue_email_in_conn(
    db: Database,
    conn: Any,
    *,
    org_id: str,
    request_id: str,
    signer_id: str,
    recipient_email: str,
    template_type: str,
    send_key: str,
    subject_override: Optional[str] = None,
    personal_message: Optional[str] = None,
    max_attempts: int = 5,
    retry_window_hours: int = 24,
) -> str:
    """Enqueue an email outbox row inside the SAME transaction as the state transition.

    Enforced unique per (request_id, signer_id, template_type, send_key).
    NEVER stores raw signing or completion tokens.
    """
    now_dt = datetime.now(timezone.utc)
    now_iso = _iso(now_dt)
    expires_retry_iso = _iso(now_dt + timedelta(hours=retry_window_hours))
    outbox_id = f"ob_{uuid.uuid4().hex[:14]}"
    inserted = db.execute_in_conn(
        conn,
        """
        INSERT INTO email_outbox (
            id, org_id, request_id, signer_id, recipient_email, template_type, send_key,
            subject_override, personal_message, status, attempt_count, max_attempts,
            next_attempt_at, lease_owner, lease_expires_at, last_error, delivery_id,
            first_enqueued_at, expires_retry_at, sent_at, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', 0, ?, ?, NULL, NULL, NULL, NULL, ?, ?, NULL, ?, ?)
        ON CONFLICT (request_id, signer_id, template_type, send_key) DO NOTHING
        """,
        (
            outbox_id,
            org_id,
            request_id,
            signer_id,
            recipient_email,
            template_type,
            send_key,
            subject_override,
            personal_message,
            max_attempts,
            now_iso,
            now_iso,
            expires_retry_iso,
            now_iso,
            now_iso,
        ),
    )
    if inserted == 1:
        return outbox_id
    existing = db.fetchone_in_conn(
        conn,
        """
        SELECT id FROM email_outbox
        WHERE request_id = ? AND signer_id = ? AND template_type = ? AND send_key = ?
        """,
        (request_id, signer_id, template_type, send_key),
    )
    assert existing is not None
    return str(existing["id"])


def deliver_outbox_row(
    *,
    settings: Settings,
    db: Database,
    audit: AuditLedger,
    emailer: EmailService,
    outbox_id: str,
    lease_owner: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Atomically claim one due outbox row with a lease, generate a fresh token for this attempt,
    send the email outside the DB lock, and commit the result (sent / backoff retry / failed).

    Returns None if another process already holds the lease, already sent the row, or the row is ineligible.
    """
    owner = lease_owner or f"lease_{uuid.uuid4().hex[:12]}"
    seed_row = db.fetchone("SELECT org_id FROM email_outbox WHERE id = ?", (outbox_id,))
    if not seed_row:
        return None
    org_id = str(seed_row["org_id"])

    claimed_ctx: Optional[Dict[str, Any]] = None
    with db.locked_org_transaction(org_id) as conn:
        now_dt = datetime.now(timezone.utc)
        now_iso = _iso(now_dt)
        ob = db.fetchone_in_conn(conn, "SELECT * FROM email_outbox WHERE id = ?", (outbox_id,))
        if not ob:
            return None

        # Check eligibility for claiming (pending & due, OR stale sending lease)
        is_pending_due = ob["status"] == "pending" and ob["next_attempt_at"] <= now_iso
        is_stale_sending = (
            ob["status"] == "sending"
            and ob.get("lease_expires_at") is not None
            and ob["lease_expires_at"] <= now_iso
        )
        if not (is_pending_due or is_stale_sending):
            return None

        req = db.fetchone_in_conn(conn, "SELECT * FROM signature_requests WHERE id = ?", (ob["request_id"],))
        signer = db.fetchone_in_conn(conn, "SELECT * FROM request_signers WHERE id = ?", (ob["signer_id"],))
        org = db.fetchone_in_conn(conn, "SELECT * FROM organizations WHERE id = ?", (org_id,))
        doc = db.fetchone_in_conn(conn, "SELECT id, deleted_at FROM documents WHERE id = ?", (req["document_id"],)) if req else None

        # Retention / deleted document guard (Fifth Audit Item 2)
        if not req or not signer or not org or not doc or doc.get("deleted_at") is not None:
            db.execute_in_conn(
                conn,
                "UPDATE email_outbox SET status = 'canceled', lease_owner = NULL, lease_expires_at = NULL, updated_at = ? WHERE id = ?",
                (now_iso, outbox_id),
            )
            return None

        # Skip obsolete invitations/reminders on already-terminal requests or already-signed signers
        tpl = str(ob["template_type"])
        if tpl in {"invitation", "reminder"} and (
            req["status"] in {"completed", "canceled", "declined", "expired"}
            or signer["status"] in {"signed", "declined"}
        ):
            db.execute_in_conn(
                conn,
                "UPDATE email_outbox SET status = 'canceled', lease_owner = NULL, lease_expires_at = NULL, updated_at = ? WHERE id = ?",
                (now_iso, outbox_id),
            )
            return None

        # Hard attempt & 24h retry-window cap (Fifth Audit Item 1)
        attempt_count = int(ob.get("attempt_count") or 0)
        max_attempts = int(ob.get("max_attempts") or settings.email_max_attempts)
        expires_retry_at = str(ob.get("expires_retry_at") or now_iso)
        if attempt_count >= max_attempts or now_iso >= expires_retry_at:
            db.execute_in_conn(
                conn,
                """
                UPDATE email_outbox
                SET status = 'failed', lease_owner = NULL, lease_expires_at = NULL,
                    last_error = COALESCE(last_error, 'Retry limit or 24-hour retry window exceeded'),
                    updated_at = ?
                WHERE id = ?
                """,
                (now_iso, outbox_id),
            )
            return None

        lease_until = _iso(now_dt + timedelta(seconds=settings.email_outbox_lease_seconds))
        claimed_rows = db.execute_in_conn(
            conn,
            """
            UPDATE email_outbox
            SET status = 'sending',
                attempt_count = attempt_count + 1,
                lease_owner = ?,
                lease_expires_at = ?,
                updated_at = ?
            WHERE id = ?
              AND (
                  (status = 'pending' AND next_attempt_at <= ?)
                  OR (status = 'sending' AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?)
              )
            """,
            (owner, lease_until, now_iso, outbox_id, now_iso, now_iso),
        )
        if claimed_rows != 1:
            return None

        # Create fresh raw token ONLY when claimed; store as pending_token_hash so a failed reminder NEVER breaks
        # the signer's current active token_hash! During an uncertain crash, BOTH old and pending hashes are accepted.
        raw_token: Optional[str] = None
        expires_at = req.get("expires_at") or _iso(now_dt + timedelta(days=settings.signing_link_ttl_days))
        if tpl in {"invitation", "reminder"}:
            raw_token = generate_secure_token(32)
            # Item 4 & Sixth Audit Item 2: Do NOT overwrite token_hash or mark 'invited' until send succeeds!
            db.execute_in_conn(
                conn,
                """
                UPDATE request_signers
                SET pending_token_hash = ?, pending_token_expires_at = ?, token_revoked_at = NULL
                WHERE id = ?
                """,
                (hash_token(raw_token), expires_at, signer["id"]),
            )
        elif tpl == "completed":
            raw_token = generate_secure_token(32)
            db.execute_in_conn(
                conn,
                "UPDATE request_signers SET completion_token_hash = ? WHERE id = ?",
                (hash_token(raw_token), signer["id"]),
            )

        claimed_ctx = {
            "org": org,
            "req": req,
            "signer": signer,
            "ob": ob,
            "template_type": tpl,
            "raw_token": raw_token,
            "expires_at": expires_at,
            "attempt_num": attempt_count + 1,
            "max_attempts": max_attempts,
            "expires_retry_at": expires_retry_at,
        }

    if claimed_ctx is None:
        return None

    # --- Send email OUTSIDE the DB transaction while holding our exclusive lease ---
    org = claimed_ctx["org"]
    req = claimed_ctx["req"]
    signer = claimed_ctx["signer"]
    ob = claimed_ctx["ob"]
    tpl = claimed_ctx["template_type"]
    raw_token = claimed_ctx["raw_token"]
    signing_url = f"{settings.public_base_url}/sign/{raw_token}" if raw_token else ""

    personal_msg = ob.get("personal_message")
    if personal_msg is None:
        if tpl == "canceled":
            personal_msg = req.get("cancel_reason") or "Canceled by sender"
        else:
            personal_msg = signer.get("personal_message") or req.get("email_message") or ""

    context: Dict[str, Any] = {
        "signer_name": signer["name"],
        "title": req["title"],
        "personal_message": personal_msg,
        "signing_url": signing_url,
        "expires_at": claimed_ctx["expires_at"],
    }
    override_subject = ob.get("subject_override") if tpl in {"invitation", "reminder"} else None
    if override_subject is None and tpl == "invitation":
        override_subject = req.get("email_subject")

    delivery = emailer.send_email(
        org=org,
        to_email=signer["email"],
        template_type=tpl,
        context=context,
        request_id=req["id"],
        signer_id=signer["id"],
        override_subject=override_subject,
    )

    # --- Commit outcome under per-org lock (only if we still own the lease) ---
    outbox_final_status = "sent"
    with db.locked_org_transaction(org_id) as conn:
        done_dt = datetime.now(timezone.utc)
        done_iso = _iso(done_dt)

        if delivery["status"] == "sent":
            updated_done = db.execute_in_conn(
                conn,
                """
                UPDATE email_outbox
                SET status = 'sent', sent_at = ?, delivery_id = ?, last_error = NULL,
                    lease_owner = NULL, lease_expires_at = NULL, updated_at = ?
                WHERE id = ? AND lease_owner = ? AND status = 'sending'
                """,
                (done_iso, delivery["id"], done_iso, outbox_id, owner),
            )
            if updated_done == 1:
                if tpl in {"invitation", "reminder"}:
                    # Item 4 & Sixth Audit Item 2: Promote pending_token_hash -> token_hash ONLY on confirmed send,
                    # and mark signer 'invited' ONLY when the outbox row says 'sent'!
                    db.execute_in_conn(
                        conn,
                        """
                        UPDATE request_signers
                        SET token_hash = COALESCE(pending_token_hash, token_hash),
                            token_expires_at = COALESCE(pending_token_expires_at, token_expires_at),
                            pending_token_hash = NULL,
                            pending_token_expires_at = NULL,
                            token_revoked_at = NULL,
                            status = CASE WHEN status = 'pending' THEN 'invited' ELSE status END,
                            signing_link_sent_at = COALESCE(signing_link_sent_at, ?)
                        WHERE id = ?
                        """,
                        (done_iso, signer["id"]),
                    )
                    if tpl == "reminder":
                        db.execute_in_conn(
                            conn,
                            "UPDATE request_signers SET last_reminded_at = ?, reminder_count = reminder_count + 1 WHERE id = ?",
                            (done_iso, signer["id"]),
                        )
                    audit.record(
                        org_id=org["id"],
                        request_id=req["id"],
                        document_id=req["document_id"],
                        actor_type="system",
                        actor_email=signer["email"],
                        event_type="signer.reminded" if tpl == "reminder" else "signer.invited",
                        document_sha256=req.get("pinned_document_sha256"),
                        payload={
                            "signer_id": signer["id"],
                            "routing_order": signer["routing_order"],
                            "email_status": "sent",
                            "outbox_id": outbox_id,
                        },
                        conn=conn,
                    )
        else:
            attempt_num = int(claimed_ctx["attempt_num"])
            max_attempts = int(claimed_ctx["max_attempts"])
            exp_retry_dt = _parse_iso(claimed_ctx["expires_retry_at"]) or done_dt
            if attempt_num >= max_attempts:
                outbox_final_status = "failed"
                next_iso = done_iso
            else:
                delay_idx = min(attempt_num - 1, len(RETRY_BACKOFF_SECONDS) - 1)
                next_dt = done_dt + timedelta(seconds=RETRY_BACKOFF_SECONDS[delay_idx])
                if next_dt >= exp_retry_dt:
                    outbox_final_status = "failed"
                    next_iso = done_iso
                else:
                    outbox_final_status = "pending"
                    next_iso = _iso(next_dt)

            updated_fail = db.execute_in_conn(
                conn,
                """
                UPDATE email_outbox
                SET status = ?, next_attempt_at = ?, delivery_id = ?, last_error = ?,
                    lease_owner = NULL, lease_expires_at = NULL, updated_at = ?
                WHERE id = ? AND lease_owner = ? AND status = 'sending'
                """,
                (outbox_final_status, next_iso, delivery["id"], delivery.get("error_message"), done_iso, outbox_id, owner),
            )
            if updated_fail == 1 and tpl in {"invitation", "reminder"}:
                # Clear the failed attempt's pending token hash so old token_hash stays intact & valid!
                db.execute_in_conn(
                    conn,
                    "UPDATE request_signers SET pending_token_hash = NULL, pending_token_expires_at = NULL WHERE id = ?",
                    (signer["id"],),
                )

    return {
        "outbox_id": outbox_id,
        "signer_id": signer["id"],
        "email": signer["email"],
        "template_type": tpl,
        "delivery_id": delivery["id"],
        "status": delivery["status"],
        "outbox_status": outbox_final_status,
        "attempt_count": claimed_ctx["attempt_num"],
        "error_message": delivery.get("error_message"),
        "sent_at": delivery.get("sent_at"),
        "raw_token": raw_token,
        "routing_order": int(signer["routing_order"]),
        "workflow_mode": req["workflow_mode"],
    }


def process_due_outbox(
    *,
    settings: Settings,
    db: Database,
    audit: AuditLedger,
    emailer: EmailService,
    request_id: Optional[str] = None,
    template_type: Optional[str] = None,
    limit: int = 100,
) -> Dict[str, Any]:
    """Process all due email_outbox rows (pending & due, or stale sending leases),
    skipping any request whose document has deleted_at set.
    """
    now_iso = utc_now_iso()

    # Cancel any pending/stale outbox rows for retention-purged (deleted) documents
    db.execute(
        """
        UPDATE email_outbox
        SET status = 'canceled', lease_owner = NULL, lease_expires_at = NULL, updated_at = ?
        WHERE status IN ('pending', 'sending')
          AND request_id IN (
              SELECT sr.id FROM signature_requests sr
              JOIN documents d ON d.id = sr.document_id
              WHERE d.deleted_at IS NOT NULL
          )
        """,
        (now_iso,),
    )

    # Mark rows that exhausted max_attempts or the 24-hour retry window as 'failed'
    db.execute(
        """
        UPDATE email_outbox
        SET status = 'failed', lease_owner = NULL, lease_expires_at = NULL,
            last_error = COALESCE(last_error, 'Retry limit or 24-hour retry window exceeded'),
            updated_at = ?
        WHERE (
            (status = 'pending' AND (attempt_count >= max_attempts OR expires_retry_at <= ?))
            OR (status = 'sending' AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?
                AND (attempt_count >= max_attempts OR expires_retry_at <= ?))
        )
        """,
        (now_iso, now_iso, now_iso, now_iso),
    )

    clauses = [
        "d.deleted_at IS NULL",
        "((eo.status = 'pending' AND eo.next_attempt_at <= ?) OR (eo.status = 'sending' AND eo.lease_expires_at IS NOT NULL AND eo.lease_expires_at <= ?))",
    ]
    params: List[Any] = [now_iso, now_iso]
    if request_id:
        clauses.append("eo.request_id = ?")
        params.append(request_id)
    if template_type:
        clauses.append("eo.template_type = ?")
        params.append(template_type)

    due_rows = db.fetchall(
        f"""
        SELECT eo.id
        FROM email_outbox eo
        JOIN signature_requests sr ON sr.id = eo.request_id
        JOIN documents d ON d.id = sr.document_id
        WHERE {' AND '.join(clauses)}
        ORDER BY eo.created_at ASC
        LIMIT ?
        """,
        [*params, limit],
    )

    sent_count = 0
    failed_count = 0
    requeued_count = 0
    results: List[Dict[str, Any]] = []
    for row in due_rows:
        res = deliver_outbox_row(
            settings=settings,
            db=db,
            audit=audit,
            emailer=emailer,
            outbox_id=str(row["id"]),
        )
        if res is None:
            continue
        results.append(res)
        if res["status"] == "sent":
            sent_count += 1
        elif res["outbox_status"] == "failed":
            failed_count += 1
        else:
            requeued_count += 1

    return {
        "sent": sent_count,
        "failed": failed_count,
        "requeued": requeued_count,
        "results": results,
    }
