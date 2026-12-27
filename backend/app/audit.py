"""Append-only, SHA-256 hash-chained audit ledger with cross-process DB locking."""

from __future__ import annotations

import hashlib
import json
import uuid
from typing import Any, Dict, List, Optional, Tuple

from .database import Database, utc_now_iso

GENESIS_HASH = "0" * 64


def _compute_event_hash(
    *,
    event_id: str,
    org_id: str,
    request_id: Optional[str],
    document_id: Optional[str],
    actor_type: str,
    actor_id: Optional[str],
    actor_email: Optional[str],
    event_type: str,
    ip_address: Optional[str],
    user_agent: Optional[str],
    document_sha256: Optional[str],
    payload_json: str,
    created_at: str,
    prev_hash: str,
) -> str:
    canonical = json.dumps(
        {
            "id": event_id,
            "org_id": org_id,
            "request_id": request_id,
            "document_id": document_id,
            "actor_type": actor_type,
            "actor_id": actor_id,
            "actor_email": actor_email,
            "event_type": event_type,
            "ip_address": ip_address,
            "user_agent": user_agent,
            "document_sha256": document_sha256,
            "payload_json": payload_json,
            "created_at": created_at,
            "prev_hash": prev_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class AuditLedger:
    """Append-only audit log serialized per organization via database locks."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def record_in_conn(
        self,
        conn: Any,
        *,
        org_id: str,
        event_type: str,
        actor_type: str,
        actor_id: Optional[str] = None,
        actor_email: Optional[str] = None,
        request_id: Optional[str] = None,
        document_id: Optional[str] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        document_sha256: Optional[str] = None,
        payload: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Append a hash-chained audit event inside an ALREADY-LOCKED organization transaction."""
        event_id = f"evt_{uuid.uuid4().hex[:16]}"
        created_at = utc_now_iso()
        payload_json = json.dumps(payload or {}, sort_keys=True, separators=(",", ":"))

        last = self.db.fetchone_in_conn(
            conn,
            "SELECT event_hash FROM audit_events WHERE org_id = ? ORDER BY seq DESC LIMIT 1",
            (org_id,),
        )
        prev_hash = str(last["event_hash"]) if last else GENESIS_HASH

        event_hash = _compute_event_hash(
            event_id=event_id,
            org_id=org_id,
            request_id=request_id,
            document_id=document_id,
            actor_type=actor_type,
            actor_id=actor_id,
            actor_email=actor_email,
            event_type=event_type,
            ip_address=ip_address,
            user_agent=user_agent,
            document_sha256=document_sha256,
            payload_json=payload_json,
            created_at=created_at,
            prev_hash=prev_hash,
        )

        self.db.execute_in_conn(
            conn,
            """
            INSERT INTO audit_events (
                id, org_id, request_id, document_id, actor_type, actor_id, actor_email,
                event_type, ip_address, user_agent, document_sha256, payload_json,
                created_at, prev_hash, event_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_id,
                org_id,
                request_id,
                document_id,
                actor_type,
                actor_id,
                actor_email,
                event_type,
                ip_address,
                user_agent,
                document_sha256,
                payload_json,
                created_at,
                prev_hash,
                event_hash,
            ),
        )
        return {
            "id": event_id,
            "event_type": event_type,
            "created_at": created_at,
            "prev_hash": prev_hash,
            "event_hash": event_hash,
        }

    def record(
        self,
        *,
        org_id: str,
        event_type: str,
        actor_type: str,
        actor_id: Optional[str] = None,
        actor_email: Optional[str] = None,
        request_id: Optional[str] = None,
        document_id: Optional[str] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        document_sha256: Optional[str] = None,
        payload: Optional[Dict[str, Any]] = None,
        conn: Any = None,
    ) -> Dict[str, Any]:
        if conn is not None:
            return self.record_in_conn(
                conn,
                org_id=org_id,
                event_type=event_type,
                actor_type=actor_type,
                actor_id=actor_id,
                actor_email=actor_email,
                request_id=request_id,
                document_id=document_id,
                ip_address=ip_address,
                user_agent=user_agent,
                document_sha256=document_sha256,
                payload=payload,
            )
        with self.db.locked_org_transaction(org_id) as tx_conn:
            return self.record_in_conn(
                tx_conn,
                org_id=org_id,
                event_type=event_type,
                actor_type=actor_type,
                actor_id=actor_id,
                actor_email=actor_email,
                request_id=request_id,
                document_id=document_id,
                ip_address=ip_address,
                user_agent=user_agent,
                document_sha256=document_sha256,
                payload=payload,
            )

    def list_for_request(self, org_id: str, request_id: str) -> List[Dict[str, Any]]:
        return self.db.fetchall(
            "SELECT * FROM audit_events WHERE org_id = ? AND request_id = ? ORDER BY seq ASC",
            (org_id, request_id),
        )

    def verify_org_chain(self, org_id: str) -> Tuple[bool, int, Optional[str]]:
        """Recompute SHA-256 links across every audit event for an organization."""
        rows = self.db.fetchall(
            "SELECT * FROM audit_events WHERE org_id = ? ORDER BY seq ASC",
            (org_id,),
        )
        expected_prev = GENESIS_HASH
        for row in rows:
            if row["prev_hash"] != expected_prev:
                return False, len(rows), f"Broken prev_hash link at seq={row['seq']} (id={row['id']})"
            recomputed = _compute_event_hash(
                event_id=row["id"],
                org_id=row["org_id"],
                request_id=row["request_id"],
                document_id=row["document_id"],
                actor_type=row["actor_type"],
                actor_id=row["actor_id"],
                actor_email=row["actor_email"],
                event_type=row["event_type"],
                ip_address=row["ip_address"],
                user_agent=row["user_agent"],
                document_sha256=row["document_sha256"],
                payload_json=row["payload_json"],
                created_at=row["created_at"],
                prev_hash=row["prev_hash"],
            )
            if recomputed != row["event_hash"]:
                return False, len(rows), f"Tampered event_hash at seq={row['seq']} (id={row['id']})"
            expected_prev = row["event_hash"]
        return True, len(rows), None
