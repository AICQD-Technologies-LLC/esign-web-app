"""HMAC-SHA256 signed webhook dispatcher with SSRF protection and delivery logging."""

from __future__ import annotations

import hashlib
import hmac
import json
import uuid
from typing import Any, Dict, List

import requests

from .database import Database, utc_now_iso
from .security import validate_webhook_url


class WebhookDispatcher:
    def __init__(self, db: Database, *, allow_private_webhooks: bool = False) -> None:
        self.db = db
        self.allow_private_webhooks = allow_private_webhooks

    def dispatch(self, org_id: str, event_type: str, data: Dict[str, Any]) -> List[Dict[str, Any]]:
        hooks = self.db.fetchall(
            "SELECT * FROM webhooks WHERE org_id = ? AND is_active = 1",
            (org_id,),
        )
        deliveries: List[Dict[str, Any]] = []
        payload = {
            "event_id": f"whk_evt_{uuid.uuid4().hex[:14]}",
            "event_type": event_type,
            "timestamp": utc_now_iso(),
            "data": data,
        }
        body = json.dumps(payload, sort_keys=True, separators=(",", ":"))

        for hook in hooks:
            subscribed = json.loads(hook.get("events_json") or "[]")
            if subscribed and "*" not in subscribed and event_type not in subscribed:
                continue

            sig = hmac.new(hook["secret"].encode("utf-8"), body.encode("utf-8"), hashlib.sha256).hexdigest()
            status_code = None
            success = 0
            preview = ""
            try:
                safe_url = validate_webhook_url(hook["url"], allow_private=self.allow_private_webhooks)
                resp = requests.post(
                    safe_url,
                    data=body.encode("utf-8"),
                    headers={
                        "Content-Type": "application/json",
                        "X-ESign-Event": event_type,
                        "X-ESign-Signature-256": f"sha256={sig}",
                    },
                    allow_redirects=False,
                    timeout=8,
                )
                status_code = resp.status_code
                success = 1 if 200 <= resp.status_code < 300 else 0
                preview = resp.text[:250]
            except Exception as exc:
                preview = str(exc)[:250]

            delivery_id = f"whd_{uuid.uuid4().hex[:14]}"
            self.db.execute(
                """
                INSERT INTO webhook_deliveries (
                    id, webhook_id, event_type, payload_json, status_code, success, response_preview, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (delivery_id, hook["id"], event_type, body, status_code, success, preview, utc_now_iso()),
            )
            deliveries.append(
                {
                    "id": delivery_id,
                    "webhook_id": hook["id"],
                    "status_code": status_code,
                    "success": bool(success),
                }
            )
        return deliveries
