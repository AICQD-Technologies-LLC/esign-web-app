"""Background worker for outbox email delivery/retries, crash recovery, atomic expirations,
automated reminders, and full retention purges (never recreating purged artifacts).
"""

from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone
from typing import Dict, Set

from . import finalization, outbox
from .audit import AuditLedger
from .config import Settings
from .database import Database, utc_now_iso
from .email_service import EmailService
from .storage import ObjectStorage, build_storage
from .webhooks import WebhookDispatcher


def _parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None


def run_maintenance_cycle(
    *,
    settings: Settings,
    db: Database,
    storage: ObjectStorage,
    audit: AuditLedger,
    emailer: EmailService,
    webhooks: WebhookDispatcher,
) -> Dict[str, int]:
    """Execute one idempotent maintenance & crash-recovery pass:
    1. Recover stale idempotency reservations (expired leases).
    2. Repair legacy signed signers missing `signer.signed` (skipping purged documents).
    3. Repair completed requests missing audit certificate (skipping purged documents; never re-emails v1.0.0 rows).
    4. Recover crashed/unfinished finalizations where all signers signed (skipping purged documents).
    5. Atomically expire overdue requests and enqueue expiration emails in the SAME transaction.
    6. Enqueue scheduled automatic reminders into email_outbox.
    7. Deliver all due email_outbox rows with exclusive leases, exponential backoff, and 5-attempt/24h cap.
    8. Purge documents past retention policy (all versions, signed PDFs, audit certs, pending outbox).
    """
    now = datetime.now(timezone.utc)
    now_iso = utc_now_iso()
    expired_count = 0
    reminded_count = 0
    purged_count = 0
    recovered_finalizations = 0
    recovered_completed_artifacts = 0
    recovered_sequential_invites = 0
    recovered_signer_audits = 0

    # 1. Clear stale in-flight idempotency reservations whose short lease expired
    recovered_idempotency = db.execute(
        "DELETE FROM idempotency_records WHERE status_code = 0 AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?",
        (now_iso,),
    )

    # 2. Repair legacy signed signers missing `signer.signed` audit event (skip deleted/purged docs!)
    missing_signed_audits = db.fetchall(
        """
        SELECT rs.*, sr.org_id AS req_org_id, sr.document_id AS req_document_id,
               sr.pinned_document_sha256 AS req_pinned_sha
        FROM request_signers rs
        JOIN signature_requests sr ON sr.id = rs.request_id
        JOIN documents d ON d.id = sr.document_id
        WHERE rs.status = 'signed'
          AND d.deleted_at IS NULL
          AND NOT EXISTS (
              SELECT 1 FROM audit_events ae
              WHERE ae.request_id = rs.request_id
                AND ae.actor_id = rs.id
                AND ae.event_type = 'signer.signed'
          )
        """
    )
    for ms in missing_signed_audits:
        vals = json.loads(ms.get("field_values_json") or "{}")
        with db.locked_org_transaction(ms["req_org_id"]) as conn:
            still_missing = db.fetchone_in_conn(
                conn,
                "SELECT id FROM audit_events WHERE request_id = ? AND actor_id = ? AND event_type = 'signer.signed' LIMIT 1",
                (ms["request_id"], ms["id"]),
            )
            if not still_missing:
                audit.record(
                    org_id=ms["req_org_id"],
                    request_id=ms["request_id"],
                    document_id=ms["req_document_id"],
                    actor_type="signer",
                    actor_id=ms["id"],
                    actor_email=ms["email"],
                    event_type="signer.signed",
                    ip_address=ms.get("consent_ip"),
                    user_agent=ms.get("consent_user_agent"),
                    document_sha256=ms.get("req_pinned_sha"),
                    payload={
                        "field_count": len(vals),
                        "consent_text_version": ms.get("consent_text_version"),
                        "recovered_by_worker": True,
                    },
                    conn=conn,
                )
                recovered_signer_audits += 1

    # 3. Repair completed requests missing audit cert (Fifth Audit Item 2: SKIP purged documents with deleted_at IS NOT NULL!)
    completed_missing_cert = db.fetchall(
        """
        SELECT sr.*
        FROM signature_requests sr
        JOIN documents d ON d.id = sr.document_id
        WHERE sr.status = 'completed'
          AND sr.audit_cert_storage_key IS NULL
          AND d.deleted_at IS NULL
        """
    )
    for creq in completed_missing_cert:
        org = db.fetchone("SELECT * FROM organizations WHERE id = ?", (creq["org_id"],))
        if not org:
            continue
        if finalization.complete_post_finalization_artifacts(
            settings=settings,
            db=db,
            storage=storage,
            audit=audit,
            emailer=emailer,
            webhooks=webhooks,
            org=org,
            req_row=creq,
            dispatch_webhook=False,
        ):
            recovered_completed_artifacts += 1

    # 4. Active requests (SKIP any request whose document has deleted_at set!)
    active_requests = db.fetchall(
        """
        SELECT sr.*
        FROM signature_requests sr
        JOIN documents d ON d.id = sr.document_id
        WHERE sr.status IN ('sent', 'viewed', 'partially_signed')
          AND d.deleted_at IS NULL
        """
    )
    for req in active_requests:
        org = db.fetchone("SELECT * FROM organizations WHERE id = ?", (req["org_id"],))
        if not org:
            continue

        signers_all = db.fetchall(
            "SELECT * FROM request_signers WHERE request_id = ? ORDER BY routing_order ASC, created_at ASC",
            (req["id"],),
        )
        all_signed = bool(signers_all) and all(s["status"] == "signed" for s in signers_all)
        lease_until = req.get("finalizing_lease_until")
        lease_expired = lease_until is None or lease_until <= now_iso

        # 4a. Crash recovery: finish contracts where ALL signers signed and no active lease is held
        if all_signed and lease_expired:
            new_lease = (datetime.now(timezone.utc) + timedelta(seconds=settings.finalization_lease_seconds)).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            )
            claimed = False
            with db.locked_org_transaction(org["id"]) as conn:
                updated = db.execute_in_conn(
                    conn,
                    """
                    UPDATE signature_requests
                    SET finalizing_lease_until = ?, updated_at = ?
                    WHERE id = ? AND status IN ('sent', 'viewed', 'partially_signed')
                      AND (finalizing_lease_until IS NULL OR finalizing_lease_until <= ?)
                    """,
                    (new_lease, now_iso, req["id"], now_iso),
                )
                claimed = updated == 1
            if claimed:
                try:
                    fresh_req = db.fetchone("SELECT * FROM signature_requests WHERE id = ?", (req["id"],))
                    if fresh_req and finalization.finalize_completed_request(
                        settings=settings,
                        db=db,
                        storage=storage,
                        audit=audit,
                        emailer=emailer,
                        webhooks=webhooks,
                        org=org,
                        req_row=fresh_req,
                    ):
                        recovered_finalizations += 1
                except Exception:
                    db.execute(
                        "UPDATE signature_requests SET finalizing_lease_until = NULL WHERE id = ? AND status != 'completed'",
                        (req["id"],),
                    )
            continue
        elif not all_signed and lease_until is not None and lease_until <= now_iso:
            db.execute(
                "UPDATE signature_requests SET finalizing_lease_until = NULL WHERE id = ? AND finalizing_lease_until <= ?",
                (req["id"], now_iso),
            )

        # 5. Check expiration atomically under shared per-org lock & enqueue expired outbox rows in SAME tx!
        exp_dt = _parse_iso(req.get("expires_at"))
        if exp_dt is not None and exp_dt <= now:
            ts_iso = utc_now_iso()
            won_expire = False
            with db.locked_org_transaction(org["id"]) as conn:
                updated = db.execute_in_conn(
                    conn,
                    """
                    UPDATE signature_requests
                    SET status = 'expired', updated_at = ?
                    WHERE id = ? AND status IN ('sent', 'viewed', 'partially_signed')
                      AND (finalizing_lease_until IS NULL OR finalizing_lease_until <= ?)
                    """,
                    (ts_iso, req["id"], ts_iso),
                )
                if updated == 1:
                    db.execute_in_conn(
                        conn,
                        "UPDATE request_signers SET token_revoked_at = ?, pending_token_hash = NULL, pending_token_expires_at = NULL WHERE request_id = ? AND status != 'signed'",
                        (ts_iso, req["id"]),
                    )
                    db.execute_in_conn(
                        conn,
                        """
                        UPDATE email_outbox
                        SET status = 'canceled', lease_owner = NULL, lease_expires_at = NULL, updated_at = ?
                        WHERE request_id = ? AND template_type IN ('invitation', 'reminder') AND status IN ('pending', 'sending')
                        """,
                        (ts_iso, req["id"]),
                    )
                    audit.record(
                        org_id=req["org_id"],
                        request_id=req["id"],
                        document_id=req["document_id"],
                        actor_type="system",
                        event_type="request.expired",
                        payload={"expires_at": req["expires_at"]},
                        conn=conn,
                    )
                    signers_exp = db.fetchall_in_conn(conn, "SELECT * FROM request_signers WHERE request_id = ?", (req["id"],))
                    for s in signers_exp:
                        if s["status"] != "signed":
                            outbox.enqueue_email_in_conn(
                                db,
                                conn,
                                org_id=org["id"],
                                request_id=req["id"],
                                signer_id=s["id"],
                                recipient_email=s["email"],
                                template_type="expired",
                                send_key="expire",
                                max_attempts=settings.email_max_attempts,
                                retry_window_hours=settings.email_retry_window_hours,
                            )
                    won_expire = True
            if won_expire:
                webhooks.dispatch(req["org_id"], "request.expired", {"request_id": req["id"], "title": req["title"]})
                expired_count += 1
            continue

        # 6. Check automatic reminders — use monotonic auto_reminder_seq so permanent failure NEVER blocks future reminders!
        policy = json.loads(req.get("reminder_policy_json") or "{}")
        if policy.get("enabled"):
            first_days = int(policy.get("first_reminder_days", 3))
            repeat_days = int(policy.get("repeat_interval_days", 3))
            max_rem = int(policy.get("max_reminders", 3))

            signers_rem = db.fetchall(
                "SELECT * FROM request_signers WHERE request_id = ? AND status IN ('invited', 'viewed')",
                (req["id"],),
            )
            for s in signers_rem:
                rem_cnt = int(s.get("reminder_count") or 0)
                if rem_cnt >= max_rem:
                    continue
                # Skip while an automatic/manual reminder is currently pending or in-flight
                in_flight = db.fetchone(
                    """
                    SELECT id FROM email_outbox
                    WHERE request_id = ? AND signer_id = ? AND template_type = 'reminder' AND status IN ('pending', 'sending')
                    LIMIT 1
                    """,
                    (req["id"], s["id"]),
                )
                if in_flight:
                    continue
                auto_seq = int(s.get("auto_reminder_seq") or 0)
                ref_dt = _parse_iso(
                    s.get("last_auto_reminded_at")
                    or s.get("last_reminded_at")
                    or s.get("signing_link_sent_at")
                    or req.get("sent_at")
                )
                if ref_dt is None:
                    continue
                wait_days = first_days if auto_seq == 0 else repeat_days
                if now - ref_dt >= timedelta(days=wait_days):
                    with db.locked_org_transaction(org["id"]) as conn:
                        still_in_flight = db.fetchone_in_conn(
                            conn,
                            """
                            SELECT id FROM email_outbox
                            WHERE request_id = ? AND signer_id = ? AND template_type = 'reminder' AND status IN ('pending', 'sending')
                            LIMIT 1
                            """,
                            (req["id"], s["id"]),
                        )
                        if still_in_flight:
                            continue
                        cur_s = db.fetchone_in_conn(conn, "SELECT auto_reminder_seq FROM request_signers WHERE id = ?", (s["id"],))
                        next_seq = int((cur_s or {}).get("auto_reminder_seq") or 0) + 1
                        ts_rem = utc_now_iso()
                        db.execute_in_conn(
                            conn,
                            "UPDATE request_signers SET auto_reminder_seq = ?, last_auto_reminded_at = ? WHERE id = ?",
                            (next_seq, ts_rem, s["id"]),
                        )
                        outbox.enqueue_email_in_conn(
                            db,
                            conn,
                            org_id=org["id"],
                            request_id=req["id"],
                            signer_id=s["id"],
                            recipient_email=s["email"],
                            template_type="reminder",
                            send_key=f"auto_rem:{next_seq}",
                            max_attempts=settings.email_max_attempts,
                            retry_window_hours=settings.email_retry_window_hours,
                        )

    # 7. Deliver all due email_outbox rows (leased, idempotent, capped at 5 attempts / 24h)
    ob_stats = outbox.process_due_outbox(
        settings=settings,
        db=db,
        audit=audit,
        emailer=emailer,
    )
    for res in ob_stats["results"]:
        if res["status"] == "sent":
            if res["template_type"] == "reminder":
                reminded_count += 1
            elif res["template_type"] == "invitation" and res.get("workflow_mode") == "sequential":
                recovered_sequential_invites += 1

    # 8. Full retention policy purge (Sixth Audit Item 4):
    #    - NEVER purge a document with ANY active request (sent, viewed, partially_signed).
    #    - Count retention from terminal date (completed, canceled, declined, expired), NOT from upload!
    orgs = db.fetchall("SELECT * FROM organizations WHERE auto_delete_expired = 1")
    for org in orgs:
        retention_days = int(org.get("retention_days") or settings.default_retention_days)
        cutoff = now - timedelta(days=retention_days)
        old_docs = db.fetchall(
            "SELECT * FROM documents WHERE org_id = ? AND deleted_at IS NULL",
            (org["id"],),
        )
        for doc in old_docs:
            reqs = db.fetchall(
                """
                SELECT id, status, completed_at, canceled_at, expires_at, updated_at,
                       pinned_storage_key, signed_storage_key, audit_cert_storage_key
                FROM signature_requests
                WHERE document_id = ?
                """,
                (doc["id"],),
            )
            # NEVER purge a document that has any active request in sent, viewed, or partially_signed status
            if any(r["status"] in {"sent", "viewed", "partially_signed"} for r in reqs):
                continue

            # Determine latest terminal timestamp across completed/canceled/declined/expired requests
            terminal_dates: list[datetime] = []
            for r in reqs:
                st = r["status"]
                if st == "completed":
                    dt = _parse_iso(r.get("completed_at")) or _parse_iso(r.get("updated_at"))
                    if dt:
                        terminal_dates.append(dt)
                elif st == "canceled":
                    dt = _parse_iso(r.get("canceled_at")) or _parse_iso(r.get("updated_at"))
                    if dt:
                        terminal_dates.append(dt)
                elif st == "declined":
                    dec_row = db.fetchone(
                        "SELECT MAX(declined_at) AS d_at FROM request_signers WHERE request_id = ? AND declined_at IS NOT NULL",
                        (r["id"],),
                    )
                    dt = _parse_iso((dec_row or {}).get("d_at")) or _parse_iso(r.get("updated_at"))
                    if dt:
                        terminal_dates.append(dt)
                elif st == "expired":
                    dt = _parse_iso(r.get("expires_at")) or _parse_iso(r.get("updated_at"))
                    if dt:
                        terminal_dates.append(dt)

            if not terminal_dates:
                continue
            anchor_dt = max(terminal_dates)
            if anchor_dt >= cutoff:
                continue

            keys_to_delete: Set[str] = set()
            if doc.get("storage_key"):
                keys_to_delete.add(doc["storage_key"])

            versions = db.fetchall(
                "SELECT storage_key FROM document_versions WHERE document_id = ?",
                (doc["id"],),
            )
            for v in versions:
                if v.get("storage_key"):
                    keys_to_delete.add(v["storage_key"])

            for r in reqs:
                for col in ("pinned_storage_key", "signed_storage_key", "audit_cert_storage_key"):
                    if r.get(col):
                        keys_to_delete.add(r[col])

            for key in keys_to_delete:
                try:
                    storage.delete(key)
                except Exception:
                    pass

            ts_iso = utc_now_iso()
            with db.locked_org_transaction(org["id"]) as conn:
                db.execute_in_conn(
                    conn,
                    "UPDATE documents SET deleted_at = ?, updated_at = ? WHERE id = ?",
                    (ts_iso, ts_iso, doc["id"]),
                )
                db.execute_in_conn(
                    conn,
                    """
                    UPDATE signature_requests
                    SET signed_storage_key = NULL, audit_cert_storage_key = NULL, updated_at = ?
                    WHERE document_id = ?
                    """,
                    (ts_iso, doc["id"]),
                )
                db.execute_in_conn(
                    conn,
                    """
                    UPDATE email_outbox
                    SET status = 'canceled', lease_owner = NULL, lease_expires_at = NULL, updated_at = ?
                    WHERE status IN ('pending', 'sending')
                      AND request_id IN (SELECT id FROM signature_requests WHERE document_id = ?)
                    """,
                    (ts_iso, doc["id"]),
                )
                audit.record(
                    org_id=org["id"],
                    document_id=doc["id"],
                    actor_type="system",
                    event_type="document.retention_purged",
                    payload={
                        "retention_days": retention_days,
                        "retention_anchor_at": anchor_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "deleted_blob_count": len(keys_to_delete),
                    },
                    conn=conn,
                )
            purged_count += 1

    return {
        "expired": expired_count,
        "reminded": reminded_count,
        "purged": purged_count,
        "recovered_finalizations": recovered_finalizations,
        "recovered_idempotency": recovered_idempotency,
        "recovered_completed_artifacts": recovered_completed_artifacts,
        "recovered_sequential_invites": recovered_sequential_invites,
        "recovered_signer_audits": recovered_signer_audits,
        "outbox_sent": ob_stats["sent"],
        "outbox_failed": ob_stats["failed"],
        "outbox_requeued": ob_stats["requeued"],
    }


def main() -> None:
    settings = Settings.from_env()
    settings.validate_production_security()
    db = Database(settings.database_url)
    db.run_migrations()
    storage = build_storage(settings)
    audit = AuditLedger(db)
    emailer = EmailService(settings, db)
    webhooks = WebhookDispatcher(db, allow_private_webhooks=settings.allow_private_webhooks)

    print(f"[esign-worker] Started maintenance loop (interval=30s, db={settings.database_url.split(':')[0]})", flush=True)
    while True:
        try:
            stats = run_maintenance_cycle(
                settings=settings,
                db=db,
                storage=storage,
                audit=audit,
                emailer=emailer,
                webhooks=webhooks,
            )
            if any(stats.values()):
                print(f"[esign-worker] Maintenance cycle: {stats}", flush=True)
        except Exception as exc:
            print(f"[esign-worker] Error: {exc}", flush=True)
        time.sleep(30)


if __name__ == "__main__":
    main()
