"""Background worker for crash recovery, atomic expirations, automated reminders, and full retention purges."""

from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone
from typing import Dict, Set

from . import finalization
from .audit import AuditLedger
from .config import Settings
from .database import Database, utc_now_iso
from .email_service import EmailService
from .security import generate_secure_token, hash_token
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
    """Execute one idempotent maintenance pass:
    1. Recover stale idempotency reservations (expired leases).
    2. Recover crashed/unfinished finalizations where all signers have signed.
    3. Atomically expire overdue requests under the shared per-org lock.
    4. Dispatch scheduled automatic reminders with rotated signing links.
    5. Purge documents past retention policy (all versions, signed PDFs, audit certs).
    """
    now = datetime.now(timezone.utc)
    now_iso = utc_now_iso()
    expired_count = 0
    reminded_count = 0
    purged_count = 0
    recovered_finalizations = 0

    # 1. Clear stale in-flight idempotency reservations whose short lease expired
    recovered_idempotency = db.execute(
        "DELETE FROM idempotency_records WHERE status_code = 0 AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?",
        (now_iso,),
    )

    active_requests = db.fetchall(
        "SELECT * FROM signature_requests WHERE status IN ('sent', 'viewed', 'partially_signed')"
    )
    for req in active_requests:
        org = db.fetchone("SELECT * FROM organizations WHERE id = ?", (req["org_id"],))
        if not org:
            continue

        # 2. Crash recovery: finish contracts where ALL signers signed and no active lease is held
        signers_all = db.fetchall("SELECT * FROM request_signers WHERE request_id = ?", (req["id"],))
        all_signed = bool(signers_all) and all(s["status"] == "signed" for s in signers_all)
        lease_until = req.get("finalizing_lease_until")
        lease_expired = lease_until is None or lease_until <= now_iso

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

        # 3. Check expiration atomically under the shared per-org DB lock (Item 2)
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
                        "UPDATE request_signers SET token_revoked_at = ? WHERE request_id = ? AND status != 'signed'",
                        (ts_iso, req["id"]),
                    )
                    won_expire = True
            if won_expire:
                audit.record(
                    org_id=req["org_id"],
                    request_id=req["id"],
                    document_id=req["document_id"],
                    actor_type="system",
                    event_type="request.expired",
                    payload={"expires_at": req["expires_at"]},
                )
                signers = db.fetchall("SELECT * FROM request_signers WHERE request_id = ?", (req["id"],))
                for s in signers:
                    if s["status"] != "signed":
                        emailer.send_email(
                            org=org,
                            to_email=s["email"],
                            template_type="expired",
                            context={"signer_name": s["name"], "title": req["title"]},
                            request_id=req["id"],
                            signer_id=s["id"],
                        )
                webhooks.dispatch(req["org_id"], "request.expired", {"request_id": req["id"], "title": req["title"]})
                expired_count += 1
            continue

        # 4. Check automatic reminders — rotate signing token so reminder contains a working link!
        policy = json.loads(req.get("reminder_policy_json") or "{}")
        if not policy.get("enabled"):
            continue
        first_days = int(policy.get("first_reminder_days", 3))
        repeat_days = int(policy.get("repeat_interval_days", 3))
        max_rem = int(policy.get("max_reminders", 3))

        signers = db.fetchall(
            "SELECT * FROM request_signers WHERE request_id = ? AND status IN ('invited', 'viewed')",
            (req["id"],),
        )
        for s in signers:
            if int(s.get("reminder_count") or 0) >= max_rem:
                continue
            ref_dt = _parse_iso(s.get("last_reminded_at") or s.get("signing_link_sent_at") or req.get("sent_at"))
            if ref_dt is None:
                continue
            wait_days = first_days if int(s.get("reminder_count") or 0) == 0 else repeat_days
            if now - ref_dt >= timedelta(days=wait_days):
                ts_iso = utc_now_iso()
                new_token = generate_secure_token(32)
                db.execute(
                    """
                    UPDATE request_signers
                    SET token_hash = ?, token_revoked_at = NULL, last_reminded_at = ?,
                        reminder_count = reminder_count + 1
                    WHERE id = ?
                    """,
                    (hash_token(new_token), ts_iso, s["id"]),
                )
                emailer.send_email(
                    org=org,
                    to_email=s["email"],
                    template_type="reminder",
                    context={
                        "signer_name": s["name"],
                        "title": req["title"],
                        "signing_url": f"{settings.public_base_url}/sign/{new_token}",
                    },
                    request_id=req["id"],
                    signer_id=s["id"],
                )
                audit.record(
                    org_id=req["org_id"],
                    request_id=req["id"],
                    document_id=req["document_id"],
                    actor_type="system",
                    event_type="signer.auto_reminded",
                    payload={"signer_id": s["id"], "email": s["email"]},
                )
                reminded_count += 1

    # 5. Full retention policy purge: delete ALL document versions + signed PDFs + audit certificates!
    orgs = db.fetchall("SELECT * FROM organizations WHERE auto_delete_expired = 1")
    for org in orgs:
        retention_days = int(org.get("retention_days") or settings.default_retention_days)
        cutoff = now - timedelta(days=retention_days)
        old_docs = db.fetchall(
            "SELECT * FROM documents WHERE org_id = ? AND deleted_at IS NULL",
            (org["id"],),
        )
        for doc in old_docs:
            created = _parse_iso(doc.get("created_at"))
            if created and created < cutoff:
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

                reqs = db.fetchall(
                    "SELECT id, pinned_storage_key, signed_storage_key, audit_cert_storage_key FROM signature_requests WHERE document_id = ?",
                    (doc["id"],),
                )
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
                db.execute(
                    "UPDATE documents SET deleted_at = ?, updated_at = ? WHERE id = ?",
                    (ts_iso, ts_iso, doc["id"]),
                )
                db.execute(
                    """
                    UPDATE signature_requests
                    SET signed_storage_key = NULL, audit_cert_storage_key = NULL, updated_at = ?
                    WHERE document_id = ?
                    """,
                    (ts_iso, doc["id"]),
                )
                audit.record(
                    org_id=org["id"],
                    document_id=doc["id"],
                    actor_type="system",
                    event_type="document.retention_purged",
                    payload={"retention_days": retention_days, "deleted_blob_count": len(keys_to_delete)},
                )
                purged_count += 1

    return {
        "expired": expired_count,
        "reminded": reminded_count,
        "purged": purged_count,
        "recovered_finalizations": recovered_finalizations,
        "recovered_idempotency": recovered_idempotency,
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

    print(f"[esign-worker] Started maintenance loop (interval=30s, db={settings.database_url.split(':')[0]})")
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
                print(f"[esign-worker] Maintenance cycle: {stats}")
        except Exception as exc:
            print(f"[esign-worker] Error: {exc}")
        time.sleep(30)


if __name__ == "__main__":
    main()
