"""Open E-Sign — Hardened Production FastAPI Electronic Signature Web Application."""

from __future__ import annotations

import json
import logging
import mimetypes
import os
import secrets
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Query, Request, Response, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from . import finalization, outbox
from .audit import AuditLedger
from .config import Settings
from .database import Database, utc_now_iso
from .email_service import EmailService
from .logging_config import install_access_log_redaction
from .malware import scan_pdf_upload
from .pdf_engine import (
    analyze_pdf_fields,
    generate_audit_certificate_pdf,
    inspect_pdf,
)
from .schemas import (
    AddSignersBody,
    AnalyzeDocumentBody,
    ApiKeyCreateRequest,
    CancelRequestBody,
    ChangePasswordRequest,
    ConfigureFieldsRequest,
    CreateApprovalBody,
    CreateSignatureRequestBody,
    CreateTemplateBody,
    LoginRequest,
    MFAVerifyRequest,
    OrgSettingsUpdateBody,
    PublicConsentBody,
    PublicDeclineBody,
    PublicOTPVerifyBody,
    PublicSubmitSignatureBody,
    RegisterUserRequest,
    SendReminderBody,
    SendRequestBody,
    SignatureFieldModel,
    UpdateDraftRequestBody,
    WebhookCreateBody,
)
from .security import (
    KNOWN_DEMO_DEFAULTS,
    ROLE_PERMISSIONS,
    RateLimiter,
    build_otpauth_uri,
    canonical_json_sha256,
    create_access_token,
    decode_access_token,
    extract_client_ip,
    generate_secure_token,
    generate_totp_secret,
    has_permission,
    hash_password,
    hash_token,
    redact_signing_links,
    sha256_bytes,
    validate_field_value,
    validate_future_tz_iso,
    validate_webhook_url,
    verify_password,
    verify_totp_code,
)
from .seed import ensure_production_admin, seed_demo_data
from .storage import ObjectStorage, build_storage
from .webhooks import WebhookDispatcher
from .worker import run_maintenance_cycle

CONSENT_DISCLOSURE_TEXT = (
    "By checking the box below and signing electronically, you consent to use electronic records "
    "and electronic signatures for this transaction in accordance with applicable electronic "
    "transaction laws (including the U.S. E-SIGN Act and UETA). You may decline electronic "
    "signing at any time and request a paper copy from the sender."
)

ACTIVE_REQUEST_STATUSES = {"sent", "viewed", "partially_signed"}
MAX_OTP_ATTEMPTS_PER_SIGNER = 5
MAX_OTP_REQUESTS_PER_SIGNER = 5
APPROVAL_TTL_MINUTES = 10

APPROVAL_ACTION_PERMISSIONS: Dict[str, str] = {
    "send_signature_request": "requests:send",
    "send_reminder": "requests:send",
    "cancel_signature_request": "requests:cancel",
    "add_signers": "requests:write",
    "configure_signature_fields": "documents:write",
}

logger = logging.getLogger(__name__)


class AppContainer:
    """Dependency container allowing clean instantiation for production and isolated tests."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.db = Database(settings.database_url)
        self.db.run_migrations()
        self.storage: ObjectStorage = build_storage(settings)
        self.audit = AuditLedger(self.db)
        self.emailer = EmailService(settings, self.db)
        self.webhooks = WebhookDispatcher(self.db, allow_private_webhooks=settings.allow_private_webhooks)
        self.rate_limiter = RateLimiter(max_requests=settings.rate_limit_per_minute, window_seconds=60)
        self.login_rate_limiter = RateLimiter(max_requests=settings.login_rate_limit_per_minute, window_seconds=60)
        self.resend_rate_limiter = RateLimiter(max_requests=settings.resend_rate_limit_per_minute, window_seconds=60)


def _check_no_default_demo_passwords(db: Database) -> None:
    """Refuse startup in production if any known demo account still uses its published default password."""
    for email, default_pwd in KNOWN_DEMO_DEFAULTS:
        row = db.fetchone("SELECT id, password_hash, is_active FROM users WHERE LOWER(email) = ?", (email.lower(),))
        if row and int(row.get("is_active", 1)) == 1 and verify_password(default_pwd, row["password_hash"]):
            raise RuntimeError(
                f"Refusing to start in production: known demo account {email!r} still has its default password. "
                "Change the password or disable the account first."
            )


def _assigned_fields_for_signer(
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


def _validate_field_assignments(all_fields: List[Dict[str, Any]], signers: List[Dict[str, Any]]) -> None:
    """Validate field-to-signer completeness and uniqueness before sending or applying active signer edits:
    - Every field must match exactly ONE signer (never 0 orphan fields, never shared by >1 signers).
    - Every signer must have at least ONE required 'signature' field.
    """
    if not signers:
        raise HTTPException(status_code=400, detail="Add at least one signer before sending")

    seen_field_ids: set[str] = set()
    for f in all_fields:
        fid = str(f.get("field_id", ""))
        if fid in seen_field_ids:
            raise HTTPException(status_code=400, detail=f"Duplicate field_id {fid!r} in request")
        seen_field_ids.add(fid)

    for f in all_fields:
        fid = str(f.get("field_id", ""))
        if len(signers) > 1 and not f.get("signer_id") and not f.get("signer_role"):
            raise HTTPException(
                status_code=400,
                detail=f"Field {fid!r} must be assigned to a specific signer_role or signer_id when multiple signers exist.",
            )
        owners: List[str] = []
        for s in signers:
            if f.get("signer_id"):
                if f["signer_id"] == s["id"]:
                    owners.append(s["id"])
            elif f.get("signer_role"):
                if f["signer_role"] == s["role"]:
                    owners.append(s["id"])
            elif len(signers) == 1:
                owners.append(s["id"])
        if len(owners) == 0:
            raise HTTPException(
                status_code=400,
                detail=f"Field {fid!r} matches zero signers; assign it to an existing signer_role or signer_id.",
            )
        if len(owners) > 1:
            raise HTTPException(
                status_code=400,
                detail=f"Field {fid!r} is shared by multiple signers; assign unique roles or signer_ids.",
            )

    for s in signers:
        assigned = _assigned_fields_for_signer(all_fields, s, len(signers))
        has_required_sig = any(
            str(f.get("field_type")) == "signature" and bool(f.get("required", True))
            for f in assigned
        )
        if not has_required_sig:
            raise HTTPException(
                status_code=400,
                detail=f"Signer {s['email']!r} (role={s['role']!r}) must have at least one required signature field.",
            )


def create_app(settings: Optional[Settings] = None, *, seed_demo: Optional[bool] = None) -> FastAPI:
    cfg = settings or Settings.from_env()
    if seed_demo is not None:
        cfg.seed_demo = seed_demo

    # Issue 1, 4 & Re-audit 8: fail closed on invalid trusted_proxies or insecure production config
    install_access_log_redaction()
    cfg.validate_production_security()
    if cfg.env.strip().lower() == "production" and not cfg.trusted_proxies:
        logger.warning(
            "ESIGN_TRUSTED_PROXIES (trusted_proxies) is not configured in production; "
            "X-Forwarded-For headers will be ignored and rate limits / audit logs will record the direct proxy IP."
        )

    container = AppContainer(cfg)
    if cfg.seed_demo:
        seed_demo_data(container.db, container.storage, container.audit)
    if cfg.admin_email and cfg.admin_password:
        ensure_production_admin(
            container.db,
            container.audit,
            org_name=cfg.org_name,
            admin_email=cfg.admin_email,
            admin_password=cfg.admin_password,
            admin_name=cfg.admin_name,
        )
    if cfg.env.strip().lower() == "production":
        _check_no_default_demo_passwords(container.db)

    @asynccontextmanager
    async def _lifespan(_app: FastAPI):
        # Re-install AFTER Uvicorn runs configure_logging() so dictConfig never drops the filter
        install_access_log_redaction()
        yield

    app = FastAPI(
        title="Open E-Sign REST API",
        version="1.1.0",
        description=(
            "Secure, standalone electronic signature platform API for Example Organization (sign.example.com). "
            "Compatible with the Open E-Sign Universal AI Agent Skill and MCP Server."
        ),
        docs_url="/api/docs",
        redoc_url="/api/redoc",
        openapi_url="/api/openapi.json",
        lifespan=_lifespan,
    )
    app.state.container = container

    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    def _client_meta(request: Request) -> Tuple[str, str]:
        peer = request.client.host if request.client else "unknown"
        ip = extract_client_ip(peer, request.headers.get("X-Forwarded-For"), cfg.trusted_proxies)
        ua = request.headers.get("User-Agent", "unknown")[:240]
        return ip, ua

    # --- Security Headers & Rate Limiting Middleware ---

    @app.middleware("http")
    async def security_and_rate_limit_middleware(request: Request, call_next: Any) -> Response:
        client_ip, _ = _client_meta(request)
        allowed, remaining = container.rate_limiter.allow(client_ip)
        if not allowed:
            return Response(
                content=json.dumps({"error_code": "RATE_LIMITED", "message": "Too many requests"}),
                status_code=429,
                media_type="application/json",
                headers={"Retry-After": "60"},
            )
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "SAMEORIGIN"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["X-RateLimit-Remaining"] = str(remaining)
        if cfg.env.strip().lower() == "production":
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response

    # --- Atomic Idempotency Helpers (Issue 12 & Re-audit Item 7) ---

    def _reserve_idempotency(
        org_id: str,
        endpoint: str,
        idem_key: Optional[str],
        body_payload: Any,
    ) -> Tuple[Optional[JSONResponse], Optional[str], bool]:
        """Atomically reserve an Idempotency-Key with a short crash-recovery lease BEFORE approvals or work.

        Returns (replay_response, req_hash, owns_reservation).
        """
        if not idem_key or not idem_key.strip():
            return None, None, False
        key_clean = idem_key.strip()
        req_hash = canonical_json_sha256(body_payload)

        for _ in range(400):  # Wait up to ~10s if an identical concurrent request is in-flight
            now_dt = datetime.now(timezone.utc)
            now_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
            lease_until = (now_dt + timedelta(seconds=cfg.idempotency_lease_seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")
            with container.db.locked_org_transaction(org_id) as conn:
                # Reclaim any stale in-flight reservation whose short lease expired (crash recovery)
                container.db.execute_in_conn(
                    conn,
                    """
                    DELETE FROM idempotency_records
                    WHERE org_id = ? AND endpoint = ? AND idem_key = ?
                      AND status_code = 0 AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?
                    """,
                    (org_id, endpoint, key_clean, now_iso),
                )
                inserted = container.db.execute_in_conn(
                    conn,
                    """
                    INSERT INTO idempotency_records (
                        org_id, endpoint, idem_key, request_hash, status_code, response_json, lease_expires_at, created_at
                    ) VALUES (?, ?, ?, ?, 0, '', ?, ?)
                    ON CONFLICT (org_id, endpoint, idem_key) DO NOTHING
                    """,
                    (org_id, endpoint, key_clean, req_hash, lease_until, now_iso),
                )
                if inserted == 1:
                    return None, req_hash, True
                row = container.db.fetchone_in_conn(
                    conn,
                    "SELECT request_hash, status_code, response_json FROM idempotency_records WHERE org_id = ? AND endpoint = ? AND idem_key = ?",
                    (org_id, endpoint, key_clean),
                )
            if row is None:
                continue
            if row["request_hash"] != req_hash:
                raise HTTPException(
                    status_code=409,
                    detail="Idempotency-Key was already used with a different request payload.",
                )
            if int(row["status_code"]) > 0:
                return JSONResponse(status_code=int(row["status_code"]), content=json.loads(row["response_json"])), req_hash, False
            time.sleep(0.025)

        raise HTTPException(status_code=409, detail="Concurrent request with the same Idempotency-Key is still in progress.")

    def _complete_idempotency(
        org_id: str,
        endpoint: str,
        idem_key: Optional[str],
        status_code: int,
        response_data: Dict[str, Any],
    ) -> None:
        if not idem_key or not idem_key.strip():
            return
        container.db.execute(
            """
            UPDATE idempotency_records
            SET status_code = ?, response_json = ?, lease_expires_at = NULL
            WHERE org_id = ? AND endpoint = ? AND idem_key = ?
            """,
            (status_code, json.dumps(response_data), org_id, endpoint, idem_key.strip()),
        )

    def _release_idempotency(org_id: str, endpoint: str, idem_key: Optional[str]) -> None:
        if not idem_key or not idem_key.strip():
            return
        container.db.execute(
            "DELETE FROM idempotency_records WHERE org_id = ? AND endpoint = ? AND idem_key = ? AND status_code = 0",
            (org_id, endpoint, idem_key.strip()),
        )

    # --- Auth & RBAC Helpers ---

    def get_current_actor(
        authorization: Optional[str] = Header(default=None),
        x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
    ) -> Dict[str, Any]:
        # 1. API Key authentication (X-API-Key or Bearer esign_...)
        raw_api_key = x_api_key
        if not raw_api_key and authorization and authorization.startswith("Bearer esign_"):
            raw_api_key = authorization.split(" ", 1)[1].strip()

        if raw_api_key:
            key_row = container.db.fetchone(
                "SELECT * FROM api_keys WHERE key_hash = ? AND revoked_at IS NULL",
                (hash_token(raw_api_key),),
            )
            if not key_row:
                raise HTTPException(status_code=401, detail="Invalid or revoked API key")
            user = container.db.fetchone("SELECT * FROM users WHERE id = ? AND is_active = 1", (key_row["user_id"],))
            if not user:
                raise HTTPException(status_code=401, detail="API key owner inactive or disabled")
            container.db.execute("UPDATE api_keys SET last_used_at = ? WHERE id = ?", (utc_now_iso(), key_row["id"]))
            return {
                "user": user,
                "org_id": key_row["org_id"],
                "role": user["role"],
                "scopes": json.loads(key_row["scopes_json"]),
                "auth_type": "api_key",
                "token_jti": None,
            }

        # 2. Bearer JWT session token (signed-in human session)
        if authorization and authorization.startswith("Bearer "):
            token = authorization.split(" ", 1)[1].strip()
            claims = decode_access_token(token, cfg.secret_key)
            if not claims:
                raise HTTPException(status_code=401, detail="Invalid or expired access token")
            revoked = container.db.fetchone("SELECT 1 FROM revoked_tokens WHERE token_jti = ?", (claims["jti"],))
            if revoked:
                raise HTTPException(status_code=401, detail="Access token has been revoked")
            user = container.db.fetchone("SELECT * FROM users WHERE id = ? AND is_active = 1", (claims["sub"],))
            if not user:
                raise HTTPException(status_code=401, detail="User not found or disabled")
            if int(claims.get("tv", 1)) != int(user.get("token_version", 1)):
                raise HTTPException(status_code=401, detail="Session invalidated by password change or account update")
            return {
                "user": user,
                "org_id": user["org_id"],
                "role": user["role"],
                "scopes": None,
                "auth_type": "jwt",
                "token_jti": claims["jti"],
                "token_exp": claims["exp"],
            }

        raise HTTPException(status_code=401, detail="Authentication required")

    def require_perm(actor: Dict[str, Any], permission: str) -> None:
        if not has_permission(actor["role"], permission, actor["scopes"]):
            raise HTTPException(status_code=403, detail=f"Missing required permission: {permission}")

    def require_human_session(actor: Dict[str, Any], action_desc: str) -> None:
        if actor["auth_type"] != "jwt":
            raise HTTPException(
                status_code=403,
                detail=f"{action_desc} requires a signed-in human user session; API keys are not permitted.",
            )

    def _resolve_require_otp(actor: Dict[str, Any], raw_val: Optional[bool]) -> bool:
        """Default require_otp=True for API-key-initiated requests when not explicitly specified."""
        if raw_val is not None:
            return bool(raw_val)
        return actor["auth_type"] == "api_key"

    def _validate_expires_at(value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        try:
            return validate_future_tz_iso(value)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # --- Approval Content-Hash & Server-Side Human Approval Enforcement (Issue 16 & Re-audit 2, 3, 6) ---

    def _normalize_action_payload(action: str, payload: Dict[str, Any], *, actor: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Normalize action payload identically across POST /approvals and execution endpoints."""
        raw = {k: v for k, v in (payload or {}).items() if k != "confirmation_token"}
        try:
            if action == "send_signature_request":
                return SendRequestBody.model_validate(raw).model_dump(exclude={"confirmation_token"}, exclude_none=True)
            if action == "send_reminder":
                return SendReminderBody.model_validate(raw).model_dump(exclude={"confirmation_token"}, exclude_none=True)
            if action == "cancel_signature_request":
                return CancelRequestBody.model_validate(raw).model_dump(exclude={"confirmation_token"}, exclude_none=True)
            if action == "add_signers":
                dumped = AddSignersBody.model_validate(raw).model_dump(exclude={"confirmation_token"}, exclude_none=True)
                default_otp = bool(actor and actor.get("auth_type") == "api_key")
                for s in dumped.get("signers", []):
                    if "require_otp" not in s or s["require_otp"] is None:
                        s["require_otp"] = default_otp
                return dumped
            if action == "configure_signature_fields":
                return ConfigureFieldsRequest.model_validate(raw).model_dump(exclude={"confirmation_token"}, exclude_none=True)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid payload for approval action {action!r}: {exc}") from exc
        return raw

    def _normalize_fields_for_summary(raw_fields: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        normalized: List[Dict[str, Any]] = []
        for f in raw_fields:
            try:
                normalized.append(SignatureFieldModel.model_validate(f).model_dump(exclude_none=True))
            except Exception:
                normalized.append(dict(f))
        normalized.sort(key=lambda item: str(item.get("field_id", "")))
        return normalized

    def _build_approval_summary(
        org_id: str,
        action: str,
        resource_id: str,
        payload: Dict[str, Any],
        *,
        actor: Optional[Dict[str, Any]] = None,
    ) -> Tuple[Dict[str, Any], str]:
        norm_payload = _normalize_action_payload(action, payload, actor=actor)
        req = container.db.fetchone(
            "SELECT * FROM signature_requests WHERE id = ? AND org_id = ?",
            (resource_id, org_id),
        )
        if req:
            doc = container.db.fetchone("SELECT title, sha256, current_version FROM documents WHERE id = ?", (req["document_id"],))
            signers = container.db.fetchall(
                """
                SELECT id, name, email, role, routing_order, require_otp, personal_message, status
                FROM request_signers
                WHERE request_id = ?
                ORDER BY routing_order ASC, created_at ASC
                """,
                (req["id"],),
            )
            req_fields = _normalize_fields_for_summary(json.loads(req.get("fields_json") or "[]"))
            summary = {
                "action": action,
                "resource_id": resource_id,
                "request_id": req["id"],
                "status": req["status"],
                "title": req["title"],
                "document_id": req["document_id"],
                "document_title": doc["title"] if doc else req["title"],
                "document_version": int(req.get("document_version") or (doc["current_version"] if doc else 1)),
                "document_sha256": req.get("pinned_document_sha256") or (doc["sha256"] if doc else ""),
                "workflow_mode": req["workflow_mode"],
                "fields": req_fields,
                "signers": [
                    {
                        "name": s["name"],
                        "email": s["email"],
                        "role": s["role"],
                        "routing_order": int(s["routing_order"]),
                        "require_otp": bool(s["require_otp"]),
                        "personal_message": s.get("personal_message"),
                        "status": s["status"],
                    }
                    for s in signers
                ],
                "email_subject": norm_payload.get("email_subject") if norm_payload.get("email_subject") is not None else req.get("email_subject"),
                "email_message": norm_payload.get("email_message") if norm_payload.get("email_message") is not None else req.get("email_message"),
                "expires_at": req.get("expires_at"),
                "reminder_policy": json.loads(req.get("reminder_policy_json") or "{}"),
                "action_payload": norm_payload,
            }
            return summary, canonical_json_sha256(summary)

        # Fallback for document-scoped action (configure_signature_fields)
        doc = container.db.fetchone("SELECT * FROM documents WHERE id = ? AND org_id = ?", (resource_id, org_id))
        if not doc:
            raise HTTPException(status_code=404, detail="Target resource not found for approval")
        summary = {
            "action": action,
            "resource_id": resource_id,
            "document_id": doc["id"],
            "document_title": doc["title"],
            "document_version": int(doc.get("current_version") or 1),
            "document_sha256": doc["sha256"],
            "action_payload": norm_payload,
        }
        return summary, canonical_json_sha256(summary)

    def _enforce_agent_human_approval(
        actor: Dict[str, Any],
        *,
        action: str,
        resource_id: str,
        payload: Dict[str, Any],
        confirmation_token: Optional[str],
    ) -> None:
        """Enforce single-use, short-lived, content-bound human approval when called via API key."""
        if actor["auth_type"] != "api_key":
            return  # Signed-in human directly in the web app

        summary, expected_hash = _build_approval_summary(actor["org_id"], action, resource_id, payload, actor=actor)
        if not confirmation_token:
            raise HTTPException(
                status_code=428,
                detail={
                    "error_code": "APPROVAL_REQUIRED",
                    "message": (
                        f"Human approval in the web application is required before an API key can execute {action!r}. "
                        "Create an approval request via POST /api/v1/approvals and have a signed-in user approve it."
                    ),
                    "summary": summary,
                    "content_hash": expected_hash,
                },
            )

        appr = container.db.fetchone(
            "SELECT * FROM approval_requests WHERE org_id = ? AND token_hash = ?",
            (actor["org_id"], hash_token(confirmation_token)),
        )
        if not appr:
            raise HTTPException(status_code=428, detail="Invalid or unrecognized human approval token")
        if appr["status"] != "approved" or appr.get("consumed_at"):
            raise HTTPException(status_code=409, detail=f"Approval token cannot be reused (status={appr['status']})")
        if appr["action"] != action or appr["resource_id"] != resource_id:
            raise HTTPException(status_code=409, detail="Approval token does not match this action or resource")
        if datetime.fromisoformat(appr["expires_at"].replace("Z", "+00:00")) <= datetime.now(timezone.utc):
            container.db.execute("UPDATE approval_requests SET status = 'expired' WHERE id = ?", (appr["id"],))
            raise HTTPException(status_code=409, detail="Approval token has expired; request a new human approval")
        if appr["content_hash"] != expected_hash:
            raise HTTPException(
                status_code=409,
                detail="Approval invalidated: request recipients, document, message, or settings changed after approval.",
            )

        # Single-use atomic consume
        updated = container.db.execute(
            "UPDATE approval_requests SET status = 'consumed', consumed_at = ? WHERE id = ? AND status = 'approved'",
            (utc_now_iso(), appr["id"]),
        )
        if updated != 1:
            raise HTTPException(status_code=409, detail="Approval token was already consumed")

    # --- Serialization & Invitation Helpers ---

    def _serialize_request(req_row: Dict[str, Any]) -> Dict[str, Any]:
        signers = container.db.fetchall(
            "SELECT * FROM request_signers WHERE request_id = ? ORDER BY routing_order ASC, created_at ASC",
            (req_row["id"],),
        )
        return {
            "request_id": req_row["id"],
            "document_id": req_row["document_id"],
            "document_version": req_row["document_version"],
            "pinned_document_sha256": req_row.get("pinned_document_sha256"),
            "template_id": req_row["template_id"],
            "title": req_row["title"],
            "status": req_row["status"],
            "workflow_mode": req_row["workflow_mode"],
            "fields": json.loads(req_row.get("fields_json") or "[]"),
            "email_subject": req_row.get("email_subject"),
            "email_message": req_row.get("email_message"),
            "reminder_policy": json.loads(req_row.get("reminder_policy_json") or "{}"),
            "expires_at": req_row.get("expires_at"),
            "sent_at": req_row.get("sent_at"),
            "completed_at": req_row.get("completed_at"),
            "canceled_at": req_row.get("canceled_at"),
            "cancel_reason": req_row.get("cancel_reason"),
            "signed_document_sha256": req_row.get("signed_document_sha256"),
            "audit_certificate_sha256": req_row.get("audit_certificate_sha256"),
            "metadata": json.loads(req_row.get("metadata_json") or "{}"),
            "created_at": req_row["created_at"],
            "updated_at": req_row["updated_at"],
            "signers": [
                {
                    "signer_id": s["id"],
                    "name": s["name"],
                    "email": s["email"],
                    "role": s["role"],
                    "routing_order": s["routing_order"],
                    "require_otp": bool(s["require_otp"]),
                    "status": s["status"],
                    "consent_accepted": bool(s["consent_accepted"]),
                    "viewed_at": s["viewed_at"],
                    "signed_at": s["signed_at"],
                    "declined_at": s["declined_at"],
                    "decline_reason": s["decline_reason"],
                    "signing_link_sent_at": s["signing_link_sent_at"],
                }
                for s in signers
            ],
        }

    def _issue_signer_invitation(
        org: Dict[str, Any],
        req_row: Dict[str, Any],
        signer_row: Dict[str, Any],
        *,
        email_subject: Optional[str] = None,
        personal_message: Optional[str] = None,
        template_type: str = "invitation",
    ) -> Tuple[str, Dict[str, Any]]:
        raw_token = generate_secure_token(32)
        expires_at = req_row.get("expires_at") or (
            datetime.now(timezone.utc) + timedelta(days=cfg.signing_link_ttl_days)
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        now = utc_now_iso()
        new_status = signer_row["status"] if template_type == "reminder" and signer_row["status"] == "viewed" else "invited"
        container.db.execute(
            """
            UPDATE request_signers
            SET status = ?, token_hash = ?, token_expires_at = ?, token_revoked_at = NULL,
                signing_link_sent_at = COALESCE(signing_link_sent_at, ?)
            WHERE id = ?
            """,
            (new_status, hash_token(raw_token), expires_at, now, signer_row["id"]),
        )
        signing_url = f"{cfg.public_base_url}/sign/{raw_token}"
        delivery = container.emailer.send_email(
            org=org,
            to_email=signer_row["email"],
            template_type=template_type,
            context={
                "signer_name": signer_row["name"],
                "title": req_row["title"],
                "personal_message": personal_message or signer_row.get("personal_message") or req_row.get("email_message") or "",
                "signing_url": signing_url,
                "expires_at": expires_at,
            },
            request_id=req_row["id"],
            signer_id=signer_row["id"],
            override_subject=email_subject or req_row.get("email_subject"),
        )
        container.audit.record(
            org_id=org["id"],
            request_id=req_row["id"],
            document_id=req_row["document_id"],
            actor_type="system",
            actor_email=signer_row["email"],
            event_type="signer.reminded" if template_type == "reminder" else "signer.invited",
            document_sha256=req_row.get("pinned_document_sha256"),
            payload={"signer_id": signer_row["id"], "routing_order": signer_row["routing_order"], "email_status": delivery["status"]},
        )
        return raw_token, {
            "signer_id": signer_row["id"],
            "email": signer_row["email"],
            "delivery_id": delivery["id"],
            "status": delivery["status"],
            "error_message": delivery["error_message"],
            "sent_at": delivery["sent_at"],
        }

    def _finalize_completed_request(org: Dict[str, Any], req_row: Dict[str, Any]) -> bool:
        """Delegate to shared atomic finalization engine (used by both API and crash-recovery worker)."""
        return finalization.finalize_completed_request(
            settings=cfg,
            db=container.db,
            storage=container.storage,
            audit=container.audit,
            emailer=container.emailer,
            webhooks=container.webhooks,
            org=org,
            req_row=req_row,
        )

    # =========================================================================
    # HEALTH & AUTHENTICATION / MFA / PASSWORD CHANGE / RBAC
    # =========================================================================

    @app.get("/api/v1/health", tags=["System"])
    def health_check() -> Dict[str, Any]:
        return {"status": "ok", "service": cfg.app_name, "version": "1.1.0", "utc": utc_now_iso()}

    @app.post("/api/v1/auth/login", tags=["Auth"])
    def login(body: LoginRequest, request: Request) -> Dict[str, Any]:
        ip, ua = _client_meta(request)
        email_key = body.email.strip().lower()

        # Issue 13: Strict per-IP and per-account login rate limits
        ip_ok, _ = container.login_rate_limiter.allow(f"login:ip:{ip}")
        acct_ok, _ = container.login_rate_limiter.allow(f"login:acct:{email_key}")
        if not ip_ok or not acct_ok:
            raise HTTPException(
                status_code=429,
                detail="Too many login attempts. Please wait one minute before retrying.",
                headers={"Retry-After": "60"},
            )

        user = container.db.fetchone("SELECT * FROM users WHERE email = ? AND is_active = 1", (email_key,))
        if not user or not verify_password(body.password, user["password_hash"]):
            raise HTTPException(status_code=401, detail="Invalid email or password")

        if user["mfa_enabled"]:
            if not body.totp_code:
                return {"mfa_required": True, "message": "Enter your 6-digit authenticator code."}
            if not verify_totp_code(user["mfa_secret"], body.totp_code):
                raise HTTPException(status_code=401, detail="Invalid MFA code")

        token, _, exp = create_access_token(
            {
                "sub": user["id"],
                "org_id": user["org_id"],
                "role": user["role"],
                "email": user["email"],
                "tv": int(user.get("token_version", 1)),
            },
            cfg.secret_key,
            ttl_minutes=cfg.access_token_minutes,
        )
        container.audit.record(
            org_id=user["org_id"],
            actor_type="user",
            actor_id=user["id"],
            actor_email=user["email"],
            event_type="auth.login",
            ip_address=ip,
            user_agent=ua,
            payload={"mfa_used": bool(user["mfa_enabled"])},
        )
        return {
            "access_token": token,
            "token_type": "bearer",
            "expires_at": exp,
            "user": {
                "id": user["id"],
                "org_id": user["org_id"],
                "email": user["email"],
                "full_name": user["full_name"],
                "role": user["role"],
                "mfa_enabled": bool(user["mfa_enabled"]),
                "locale": user["locale"],
            },
        }

    @app.post("/api/v1/auth/logout", tags=["Auth"])
    def logout(actor: Dict[str, Any] = Depends(get_current_actor)) -> Dict[str, Any]:
        if actor.get("token_jti"):
            exp_iso = datetime.fromtimestamp(actor["token_exp"], tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            container.db.execute(
                "INSERT INTO revoked_tokens (token_jti, revoked_at, expires_at) VALUES (?, ?, ?) ON CONFLICT (token_jti) DO NOTHING",
                (actor["token_jti"], utc_now_iso(), exp_iso),
            )
        return {"ok": True}

    @app.post("/api/v1/auth/change-password", tags=["Auth"])
    def change_password(
        body: ChangePasswordRequest,
        request: Request,
        actor: Dict[str, Any] = Depends(get_current_actor),
    ) -> Dict[str, Any]:
        if actor["auth_type"] != "jwt":
            raise HTTPException(status_code=403, detail="Password change requires a signed-in user session")
        ip, ua = _client_meta(request)
        user = actor["user"]
        if not verify_password(body.current_password, user["password_hash"]):
            raise HTTPException(status_code=401, detail="Current password is incorrect")
        now = utc_now_iso()
        # Increment token_version -> invalidates ALL existing sessions for this user immediately!
        container.db.execute(
            "UPDATE users SET password_hash = ?, token_version = token_version + 1, updated_at = ? WHERE id = ?",
            (hash_password(body.new_password), now, user["id"]),
        )
        container.audit.record(
            org_id=actor["org_id"],
            actor_type="user",
            actor_id=user["id"],
            actor_email=user["email"],
            event_type="auth.password_changed",
            ip_address=ip,
            user_agent=ua,
        )
        return {"password_changed": True, "sessions_invalidated": True}

    @app.get("/api/v1/auth/me", tags=["Auth"])
    def me(actor: Dict[str, Any] = Depends(get_current_actor)) -> Dict[str, Any]:
        u = actor["user"]
        return {
            "id": u["id"],
            "org_id": u["org_id"],
            "email": u["email"],
            "full_name": u["full_name"],
            "role": u["role"],
            "mfa_enabled": bool(u["mfa_enabled"]),
            "locale": u["locale"],
            "permissions": sorted(actor["scopes"] if actor["scopes"] is not None else ROLE_PERMISSIONS[u["role"]]),
        }

    @app.post("/api/v1/auth/mfa/setup", tags=["Auth"])
    def mfa_setup(actor: Dict[str, Any] = Depends(get_current_actor)) -> Dict[str, Any]:
        if actor["auth_type"] != "jwt":
            raise HTTPException(status_code=403, detail="MFA setup requires a signed-in user session")
        u = actor["user"]
        secret = generate_totp_secret()
        container.db.execute("UPDATE users SET mfa_secret = ?, updated_at = ? WHERE id = ?", (secret, utc_now_iso(), u["id"]))
        return {"secret": secret, "otpauth_uri": build_otpauth_uri(secret, u["email"])}

    @app.post("/api/v1/auth/mfa/enable", tags=["Auth"])
    def mfa_enable(body: MFAVerifyRequest, actor: Dict[str, Any] = Depends(get_current_actor)) -> Dict[str, Any]:
        if actor["auth_type"] != "jwt":
            raise HTTPException(status_code=403, detail="MFA enrollment requires a signed-in user session")
        u = actor["user"]
        row = container.db.fetchone("SELECT mfa_secret FROM users WHERE id = ?", (u["id"],))
        if not row or not row["mfa_secret"]:
            raise HTTPException(status_code=400, detail="Call /auth/mfa/setup first")
        if not verify_totp_code(row["mfa_secret"], body.code):
            raise HTTPException(status_code=400, detail="Invalid TOTP verification code")
        container.db.execute("UPDATE users SET mfa_enabled = 1, updated_at = ? WHERE id = ?", (utc_now_iso(), u["id"]))
        container.audit.record(
            org_id=actor["org_id"],
            actor_type="user",
            actor_id=u["id"],
            actor_email=u["email"],
            event_type="auth.mfa_enabled",
        )
        return {"mfa_enabled": True}

    # =========================================================================
    # HUMAN APPROVAL GATE ENDPOINTS (Issue 16)
    # =========================================================================

    @app.post("/api/v1/approvals", status_code=201, tags=["Approvals"])
    def create_approval_request(
        body: CreateApprovalBody,
        actor: Dict[str, Any] = Depends(get_current_actor),
    ) -> Dict[str, Any]:
        require_perm(actor, APPROVAL_ACTION_PERMISSIONS[body.action])
        summary, content_hash = _build_approval_summary(actor["org_id"], body.action, body.request_id, body.payload, actor=actor)
        appr_id = f"apr_{uuid.uuid4().hex[:14]}"
        now = utc_now_iso()
        exp = (datetime.now(timezone.utc) + timedelta(minutes=APPROVAL_TTL_MINUTES)).strftime("%Y-%m-%dT%H:%M:%SZ")
        container.db.execute(
            """
            INSERT INTO approval_requests (
                id, org_id, requested_by_user_id, action, resource_id, content_hash,
                summary_json, status, expires_at, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)
            """,
            (appr_id, actor["org_id"], actor["user"]["id"], body.action, body.request_id, content_hash, json.dumps(summary), exp, now),
        )
        return {
            "approval_id": appr_id,
            "action": body.action,
            "resource_id": body.request_id,
            "status": "pending",
            "content_hash": content_hash,
            "summary": summary,
            "expires_at": exp,
            "approval_url": f"{cfg.public_base_url}/settings?approval={appr_id}",
        }

    @app.get("/api/v1/approvals", tags=["Approvals"])
    def list_approvals(
        status: Optional[str] = None,
        actor: Dict[str, Any] = Depends(get_current_actor),
    ) -> Dict[str, Any]:
        if status:
            rows = container.db.fetchall(
                "SELECT * FROM approval_requests WHERE org_id = ? AND status = ? ORDER BY created_at DESC LIMIT 50",
                (actor["org_id"], status),
            )
        else:
            rows = container.db.fetchall(
                "SELECT * FROM approval_requests WHERE org_id = ? ORDER BY created_at DESC LIMIT 50",
                (actor["org_id"],),
            )
        return {
            "items": [
                {
                    "approval_id": r["id"],
                    "action": r["action"],
                    "resource_id": r["resource_id"],
                    "status": r["status"],
                    "content_hash": r["content_hash"],
                    "summary": json.loads(r["summary_json"]),
                    "expires_at": r["expires_at"],
                    "created_at": r["created_at"],
                }
                for r in rows
            ]
        }

    @app.post("/api/v1/approvals/{approval_id}/approve", tags=["Approvals"])
    def approve_request(
        approval_id: str,
        request: Request,
        actor: Dict[str, Any] = Depends(get_current_actor),
    ) -> Dict[str, Any]:
        # CRITICAL: Agents (API keys) MUST NEVER be allowed to approve their own requests!
        require_human_session(actor, "Approving requests")
        ip, ua = _client_meta(request)
        appr = container.db.fetchone(
            "SELECT * FROM approval_requests WHERE id = ? AND org_id = ?",
            (approval_id, actor["org_id"]),
        )
        if not appr:
            raise HTTPException(status_code=404, detail="Approval request not found")
        # Re-audit Item 3: Enforce matching action permission (e.g. viewers get 403)
        require_perm(actor, APPROVAL_ACTION_PERMISSIONS.get(appr["action"], "requests:send"))
        if appr["status"] != "pending":
            raise HTTPException(status_code=409, detail=f"Approval request is already {appr['status']!r}")
        if datetime.fromisoformat(appr["expires_at"].replace("Z", "+00:00")) <= datetime.now(timezone.utc):
            container.db.execute("UPDATE approval_requests SET status = 'expired' WHERE id = ?", (approval_id,))
            raise HTTPException(status_code=409, detail="Approval request has expired")

        raw_token = f"apr_tok_{generate_secure_token(32)}"
        now = utc_now_iso()
        updated = container.db.execute(
            """
            UPDATE approval_requests
            SET status = 'approved', approved_by_user_id = ?, approved_at = ?, token_hash = ?
            WHERE id = ? AND status = 'pending'
            """,
            (actor["user"]["id"], now, hash_token(raw_token), approval_id),
        )
        if updated != 1:
            raise HTTPException(status_code=409, detail="Approval request is no longer pending")
        requester = container.db.fetchone("SELECT id, email FROM users WHERE id = ?", (appr["requested_by_user_id"],))
        container.audit.record(
            org_id=actor["org_id"],
            request_id=appr["resource_id"] if appr["resource_id"].startswith("req_") else None,
            actor_type="user",
            actor_id=actor["user"]["id"],
            actor_email=actor["user"]["email"],
            event_type="approval.granted",
            ip_address=ip,
            user_agent=ua,
            payload={
                "approval_id": approval_id,
                "action": appr["action"],
                "content_hash": appr["content_hash"],
                "approver_user_id": actor["user"]["id"],
                "approver_email": actor["user"]["email"],
                "requester_user_id": appr["requested_by_user_id"],
                "requester_email": requester["email"] if requester else None,
            },
        )
        return {
            "approval_id": approval_id,
            "status": "approved",
            "approval_token": raw_token,
            "content_hash": appr["content_hash"],
            "expires_at": appr["expires_at"],
        }

    @app.post("/api/v1/approvals/{approval_id}/reject", tags=["Approvals"])
    def reject_approval(
        approval_id: str,
        request: Request,
        actor: Dict[str, Any] = Depends(get_current_actor),
    ) -> Dict[str, Any]:
        require_human_session(actor, "Rejecting approvals")
        ip, ua = _client_meta(request)
        appr = container.db.fetchone(
            "SELECT * FROM approval_requests WHERE id = ? AND org_id = ?",
            (approval_id, actor["org_id"]),
        )
        if not appr:
            raise HTTPException(status_code=404, detail="Approval request not found")
        require_perm(actor, APPROVAL_ACTION_PERMISSIONS.get(appr["action"], "requests:send"))
        if appr["status"] != "pending":
            raise HTTPException(status_code=409, detail=f"Approval request is already {appr['status']!r}")
        container.db.execute(
            "UPDATE approval_requests SET status = 'rejected' WHERE id = ? AND org_id = ? AND status = 'pending'",
            (approval_id, actor["org_id"]),
        )
        requester = container.db.fetchone("SELECT id, email FROM users WHERE id = ?", (appr["requested_by_user_id"],))
        container.audit.record(
            org_id=actor["org_id"],
            request_id=appr["resource_id"] if appr["resource_id"].startswith("req_") else None,
            actor_type="user",
            actor_id=actor["user"]["id"],
            actor_email=actor["user"]["email"],
            event_type="approval.rejected",
            ip_address=ip,
            user_agent=ua,
            payload={
                "approval_id": approval_id,
                "action": appr["action"],
                "content_hash": appr["content_hash"],
                "approver_user_id": actor["user"]["id"],
                "approver_email": actor["user"]["email"],
                "requester_user_id": appr["requested_by_user_id"],
                "requester_email": requester["email"] if requester else None,
            },
        )
        return {"approval_id": approval_id, "status": "rejected"}

    # =========================================================================
    # DASHBOARD, ORGANIZATION SETTINGS, USERS, API KEYS & WEBHOOKS
    # =========================================================================

    @app.get("/api/v1/dashboard/summary", tags=["Dashboard"])
    def dashboard_summary(actor: Dict[str, Any] = Depends(get_current_actor)) -> Dict[str, Any]:
        org_id = actor["org_id"]
        total_docs = container.db.fetchone(
            "SELECT COUNT(*) AS c FROM documents WHERE org_id = ? AND deleted_at IS NULL", (org_id,)
        )["c"]
        status_rows = container.db.fetchall(
            "SELECT status, COUNT(*) AS c FROM signature_requests WHERE org_id = ? GROUP BY status", (org_id,)
        )
        counts = {r["status"]: int(r["c"]) for r in status_rows}
        recent_activity = container.db.fetchall(
            "SELECT id, event_type, actor_email, request_id, document_id, created_at FROM audit_events WHERE org_id = ? ORDER BY seq DESC LIMIT 12",
            (org_id,),
        )
        active_reqs = container.db.fetchall(
            "SELECT * FROM signature_requests WHERE org_id = ? AND status IN ('sent', 'viewed', 'partially_signed') ORDER BY updated_at DESC LIMIT 8",
            (org_id,),
        )
        chain_ok, total_events, chain_error = container.audit.verify_org_chain(org_id)
        return {
            "metrics": {
                "total_documents": int(total_docs),
                "draft_requests": counts.get("draft", 0),
                "pending_signatures": counts.get("sent", 0) + counts.get("viewed", 0) + counts.get("partially_signed", 0),
                "completed_documents": counts.get("completed", 0),
                "expired_or_declined": counts.get("expired", 0) + counts.get("declined", 0) + counts.get("canceled", 0),
            },
            "audit_chain": {"verified": chain_ok, "total_events": total_events, "error": chain_error},
            "recent_activity": recent_activity,
            "signer_progress": [_serialize_request(r) for r in active_reqs],
        }

    @app.get("/api/v1/organization/settings", tags=["Organization"])
    def get_org_settings(actor: Dict[str, Any] = Depends(get_current_actor)) -> Dict[str, Any]:
        org = container.db.fetchone("SELECT * FROM organizations WHERE id = ?", (actor["org_id"],))
        assert org is not None
        return {
            "id": org["id"],
            "name": org["name"],
            "brand_color": org["brand_color"],
            "logo_url": org["logo_url"],
            "email_footer": org["email_footer"],
            "email_templates": json.loads(org.get("email_templates_json") or "{}"),
            "retention_days": org["retention_days"],
            "auto_delete_expired": bool(org["auto_delete_expired"]),
        }

    @app.put("/api/v1/organization/settings", tags=["Organization"])
    def update_org_settings(body: OrgSettingsUpdateBody, actor: Dict[str, Any] = Depends(get_current_actor)) -> Dict[str, Any]:
        require_perm(actor, "org:admin")
        org = container.db.fetchone("SELECT * FROM organizations WHERE id = ?", (actor["org_id"],))
        assert org is not None
        container.db.execute(
            """
            UPDATE organizations
            SET name = ?, brand_color = ?, logo_url = ?, email_footer = ?,
                email_templates_json = ?, retention_days = ?, auto_delete_expired = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                body.name if body.name is not None else org["name"],
                body.brand_color if body.brand_color is not None else org["brand_color"],
                body.logo_url if body.logo_url is not None else org["logo_url"],
                body.email_footer if body.email_footer is not None else org["email_footer"],
                json.dumps(body.email_templates) if body.email_templates is not None else org["email_templates_json"],
                body.retention_days if body.retention_days is not None else org["retention_days"],
                (1 if body.auto_delete_expired else 0) if body.auto_delete_expired is not None else org["auto_delete_expired"],
                utc_now_iso(),
                org["id"],
            ),
        )
        return get_org_settings(actor)

    @app.get("/api/v1/users", tags=["Users"])
    def list_users(actor: Dict[str, Any] = Depends(get_current_actor)) -> Dict[str, Any]:
        require_perm(actor, "users:manage")
        rows = container.db.fetchall(
            "SELECT id, email, full_name, role, mfa_enabled, locale, is_active, created_at FROM users WHERE org_id = ? ORDER BY created_at ASC",
            (actor["org_id"],),
        )
        sanitized = [
            {
                **r,
                "subject": redact_signing_links(str(r.get("subject") or "")),
                "body_preview": redact_signing_links(str(r.get("body_preview") or "")),
            }
            for r in rows
        ]
        return {"items": sanitized}

    @app.post("/api/v1/users", status_code=201, tags=["Users"])
    def create_user(body: RegisterUserRequest, actor: Dict[str, Any] = Depends(get_current_actor)) -> Dict[str, Any]:
        require_human_session(actor, "Creating users")
        require_perm(actor, "users:manage")
        if container.db.fetchone("SELECT 1 FROM users WHERE email = ?", (body.email,)):
            raise HTTPException(status_code=409, detail="User with this email already exists")
        uid = f"usr_{uuid.uuid4().hex[:12]}"
        now = utc_now_iso()
        container.db.execute(
            """
            INSERT INTO users (id, org_id, email, full_name, role, password_hash, mfa_enabled, locale, is_active, token_version, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, 0, ?, 1, 1, ?, ?)
            """,
            (uid, actor["org_id"], body.email, body.full_name, body.role, hash_password(body.password), body.locale, now, now),
        )
        return {"id": uid, "email": body.email, "full_name": body.full_name, "role": body.role, "locale": body.locale}

    @app.post("/api/v1/users/{user_id}/disable", tags=["Users"])
    def disable_user(user_id: str, request: Request, actor: Dict[str, Any] = Depends(get_current_actor)) -> Dict[str, Any]:
        require_human_session(actor, "Disabling users")
        require_perm(actor, "users:manage")
        if user_id == actor["user"]["id"]:
            raise HTTPException(status_code=400, detail="Administrators cannot disable their own account")
        target = container.db.fetchone("SELECT * FROM users WHERE id = ? AND org_id = ?", (user_id, actor["org_id"]))
        if not target:
            raise HTTPException(status_code=404, detail="User not found")
        now = utc_now_iso()
        ip, ua = _client_meta(request)
        # Disable user, invalidate all sessions (token_version++), AND revoke all API keys!
        container.db.execute(
            "UPDATE users SET is_active = 0, token_version = token_version + 1, updated_at = ? WHERE id = ?",
            (now, user_id),
        )
        container.db.execute(
            "UPDATE api_keys SET revoked_at = COALESCE(revoked_at, ?) WHERE user_id = ? AND org_id = ?",
            (now, user_id, actor["org_id"]),
        )
        container.audit.record(
            org_id=actor["org_id"],
            actor_type="user",
            actor_id=actor["user"]["id"],
            actor_email=actor["user"]["email"],
            event_type="user.disabled",
            ip_address=ip,
            user_agent=ua,
            payload={"disabled_user_id": user_id, "disabled_email": target["email"]},
        )
        return {"id": user_id, "is_active": False, "sessions_invalidated": True, "api_keys_revoked": True}

    @app.post("/api/v1/users/{user_id}/enable", tags=["Users"])
    def enable_user(user_id: str, actor: Dict[str, Any] = Depends(get_current_actor)) -> Dict[str, Any]:
        require_human_session(actor, "Enabling users")
        require_perm(actor, "users:manage")
        target = container.db.fetchone("SELECT id FROM users WHERE id = ? AND org_id = ?", (user_id, actor["org_id"]))
        if not target:
            raise HTTPException(status_code=404, detail="User not found")
        container.db.execute("UPDATE users SET is_active = 1, updated_at = ? WHERE id = ?", (utc_now_iso(), user_id))
        return {"id": user_id, "is_active": True}

    @app.get("/api/v1/api-keys", tags=["API Keys"])
    def list_api_keys(actor: Dict[str, Any] = Depends(get_current_actor)) -> Dict[str, Any]:
        require_perm(actor, "apikeys:manage")
        rows = container.db.fetchall(
            "SELECT id, name, key_prefix, scopes_json, revoked_at, last_used_at, created_at FROM api_keys WHERE org_id = ? ORDER BY created_at DESC",
            (actor["org_id"],),
        )
        return {"items": [{**r, "scopes": json.loads(r.pop("scopes_json"))} for r in rows]}

    @app.post("/api/v1/api-keys", status_code=201, tags=["API Keys"])
    def create_api_key(body: ApiKeyCreateRequest, actor: Dict[str, Any] = Depends(get_current_actor)) -> Dict[str, Any]:
        require_human_session(actor, "Creating API keys")
        require_perm(actor, "apikeys:manage")
        raw_key = f"esign_live_{generate_secure_token(28)}"
        kid = f"key_{uuid.uuid4().hex[:12]}"
        scopes = body.scopes or sorted(ROLE_PERMISSIONS["member"])
        container.db.execute(
            """
            INSERT INTO api_keys (id, org_id, user_id, name, key_prefix, key_hash, scopes_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (kid, actor["org_id"], actor["user"]["id"], body.name, raw_key[:16], hash_token(raw_key), json.dumps(scopes), utc_now_iso()),
        )
        return {"id": kid, "name": body.name, "api_key": raw_key, "scopes": scopes}

    @app.post("/api/v1/api-keys/{key_id}/revoke", tags=["API Keys"])
    def revoke_api_key(key_id: str, actor: Dict[str, Any] = Depends(get_current_actor)) -> Dict[str, Any]:
        require_human_session(actor, "Revoking API keys")
        require_perm(actor, "apikeys:manage")
        container.db.execute(
            "UPDATE api_keys SET revoked_at = ? WHERE id = ? AND org_id = ?",
            (utc_now_iso(), key_id, actor["org_id"]),
        )
        return {"revoked": True, "id": key_id}

    @app.get("/api/v1/webhooks", tags=["Webhooks"])
    def list_webhooks(actor: Dict[str, Any] = Depends(get_current_actor)) -> Dict[str, Any]:
        require_perm(actor, "webhooks:manage")
        rows = container.db.fetchall("SELECT id, url, events_json, is_active, created_at FROM webhooks WHERE org_id = ?", (actor["org_id"],))
        return {"items": [{**r, "events": json.loads(r.pop("events_json"))} for r in rows]}

    @app.post("/api/v1/webhooks", status_code=201, tags=["Webhooks"])
    def create_webhook(body: WebhookCreateBody, actor: Dict[str, Any] = Depends(get_current_actor)) -> Dict[str, Any]:
        require_perm(actor, "webhooks:manage")
        # Issue 14: Validate webhook URL against SSRF / private network addresses!
        try:
            safe_url = validate_webhook_url(body.url, allow_private=cfg.allow_private_webhooks)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        wid = f"whk_{uuid.uuid4().hex[:12]}"
        secret = generate_secure_token(24)
        container.db.execute(
            "INSERT INTO webhooks (id, org_id, url, secret, events_json, is_active, created_at) VALUES (?, ?, ?, ?, ?, 1, ?)",
            (wid, actor["org_id"], safe_url, secret, json.dumps(body.events), utc_now_iso()),
        )
        return {"id": wid, "url": safe_url, "secret": secret, "events": body.events}

    @app.get("/api/v1/email-deliveries", tags=["Notifications"])
    def list_email_deliveries(
        request_id: Optional[str] = None,
        actor: Dict[str, Any] = Depends(get_current_actor),
    ) -> Dict[str, Any]:
        require_perm(actor, "requests:read")
        if request_id:
            rows = container.db.fetchall(
                "SELECT * FROM email_deliveries WHERE org_id = ? AND request_id = ? ORDER BY created_at DESC",
                (actor["org_id"], request_id),
            )
        else:
            rows = container.db.fetchall(
                "SELECT * FROM email_deliveries WHERE org_id = ? ORDER BY created_at DESC LIMIT 50",
                (actor["org_id"],),
            )
        sanitized = [
            {
                **r,
                "subject": redact_signing_links(str(r.get("subject") or "")),
                "body_preview": redact_signing_links(str(r.get("body_preview") or "")),
            }
            for r in rows
        ]
        return {"items": sanitized}

    @app.get("/api/v1/email-outbox", tags=["Notifications"])
    def list_email_outbox(
        request_id: Optional[str] = None,
        status: Optional[str] = None,
        actor: Dict[str, Any] = Depends(get_current_actor),
    ) -> Dict[str, Any]:
        require_perm(actor, "requests:read")
        clauses = ["org_id = ?"]
        params: List[Any] = [actor["org_id"]]
        if request_id:
            clauses.append("request_id = ?")
            params.append(request_id)
        if status:
            clauses.append("status = ?")
            params.append(status)
        rows = container.db.fetchall(
            f"""
            SELECT id, org_id, request_id, signer_id, recipient_email, template_type, send_key,
                   status, attempt_count, max_attempts, next_attempt_at, last_error,
                   delivery_id, first_enqueued_at, expires_retry_at, sent_at, created_at, updated_at
            FROM email_outbox
            WHERE {' AND '.join(clauses)}
            ORDER BY updated_at DESC
            LIMIT 100
            """,
            params,
        )
        return {"items": rows}

    @app.post("/api/v1/signature-requests/{request_id}/outbox/{outbox_id}/resend", tags=["Notifications"])
    def manual_resend_outbox_email(
        request_id: str,
        outbox_id: str,
        request: Request,
        actor: Dict[str, Any] = Depends(get_current_actor),
    ) -> Dict[str, Any]:
        # Sixth Audit Item 1: Block API keys (403), allow ONLY 'failed' rows (409), and rate-limit everyone (429)!
        require_human_session(actor, "Manually resending failed emails")
        require_perm(actor, "requests:send")
        ip, _ = _client_meta(request)
        org_ok, _ = container.resend_rate_limiter.allow(f"resend:org:{actor['org_id']}")
        usr_ok, _ = container.resend_rate_limiter.allow(f"resend:user:{actor['user']['id']}:{ip}")
        if not org_ok or not usr_ok:
            raise HTTPException(
                status_code=429,
                detail="Too many manual email resend attempts. Please wait one minute before retrying.",
                headers={"Retry-After": "60"},
            )
        ob = container.db.fetchone(
            "SELECT * FROM email_outbox WHERE id = ? AND request_id = ? AND org_id = ?",
            (outbox_id, request_id, actor["org_id"]),
        )
        if not ob:
            raise HTTPException(status_code=404, detail="Outbox email record not found")
        if ob["status"] != "failed":
            raise HTTPException(
                status_code=409,
                detail=f"Manual resend is only allowed for failed email rows (current status: {ob['status']!r}).",
            )
        req = container.db.fetchone("SELECT * FROM signature_requests WHERE id = ? AND org_id = ?", (request_id, actor["org_id"]))
        if not req:
            raise HTTPException(status_code=404, detail="Signature request not found")
        doc = container.db.fetchone("SELECT deleted_at FROM documents WHERE id = ?", (req["document_id"],))
        if not doc or doc.get("deleted_at") is not None:
            raise HTTPException(status_code=410, detail="Document has been purged by retention policy")

        now = utc_now_iso()
        new_send_key = f"resend:{uuid.uuid4().hex[:12]}"
        with container.db.locked_org_transaction(actor["org_id"]) as conn:
            updated_old = container.db.execute_in_conn(
                conn,
                "UPDATE email_outbox SET status = 'superseded', lease_owner = NULL, lease_expires_at = NULL, updated_at = ? WHERE id = ? AND status = 'failed'",
                (now, outbox_id),
            )
            if updated_old != 1:
                raise HTTPException(status_code=409, detail="Outbox row is no longer in 'failed' status")
            new_ob_id = outbox.enqueue_email_in_conn(
                container.db,
                conn,
                org_id=actor["org_id"],
                request_id=request_id,
                signer_id=ob["signer_id"],
                recipient_email=ob["recipient_email"],
                template_type=ob["template_type"],
                send_key=new_send_key,
                subject_override=ob.get("subject_override"),
                personal_message=ob.get("personal_message"),
                max_attempts=cfg.email_max_attempts,
                retry_window_hours=cfg.email_retry_window_hours,
            )

        res = outbox.deliver_outbox_row(
            settings=cfg,
            db=container.db,
            audit=container.audit,
            emailer=container.emailer,
            outbox_id=new_ob_id,
        )
        if res is None:
            raise HTTPException(status_code=409, detail="Email is no longer eligible to resend")
        return {
            "outbox_id": new_ob_id,
            "previous_outbox_id": outbox_id,
            "delivery": {
                "signer_id": res["signer_id"],
                "email": res["email"],
                "delivery_id": res["delivery_id"],
                "status": res["status"],
                "error_message": res["error_message"],
                "sent_at": res["sent_at"],
            },
        }
    # =========================================================================

    @app.post("/api/v1/documents", status_code=201, tags=["Documents"])
    async def upload_document(
        request: Request,
        file: UploadFile = File(...),
        title: Optional[str] = Form(default=None),
        folder: str = Form(default="General"),
        tags: str = Form(default="[]"),
        metadata: str = Form(default="{}"),
        idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
        actor: Dict[str, Any] = Depends(get_current_actor),
    ) -> Any:
        require_perm(actor, "documents:write")
        ip, ua = _client_meta(request)
        pdf_bytes = await file.read()
        scan = scan_pdf_upload(
            pdf_bytes,
            max_bytes=cfg.max_upload_mb * 1024 * 1024,
            clamav_host=cfg.clamav_host,
            clamav_port=cfg.clamav_port,
        )
        if not scan.clean:
            raise HTTPException(status_code=400, detail={"message": "Document rejected by security scan", "findings": scan.findings})

        content_sha = sha256_bytes(pdf_bytes)
        endpoint = "POST:/documents"
        replay, _, owns_idem = _reserve_idempotency(
            actor["org_id"],
            endpoint,
            idempotency_key,
            {"sha256": content_sha, "title": title, "folder": folder, "filename": file.filename},
        )
        if replay is not None:
            return replay

        try:
            info = inspect_pdf(pdf_bytes)
            doc_id = f"doc_{uuid.uuid4().hex[:14]}"
            filename = file.filename or f"{doc_id}.pdf"
            doc_title = (title or filename.rsplit(".", 1)[0]).strip()
            storage_key = f"{actor['org_id']}/documents/{doc_id}/v1.pdf.enc"
            sha = container.storage.put_encrypted(storage_key, pdf_bytes)
            now = utc_now_iso()

            container.db.execute(
                """
                INSERT INTO documents (
                    id, org_id, owner_user_id, title, filename, folder, tags_json, current_version,
                    sha256, page_count, file_size_bytes, storage_key, malware_scan_status,
                    malware_scan_details, metadata_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    doc_id,
                    actor["org_id"],
                    actor["user"]["id"],
                    doc_title,
                    filename,
                    folder,
                    tags,
                    sha,
                    info["page_count"],
                    len(pdf_bytes),
                    storage_key,
                    scan.status,
                    json.dumps({"engine": scan.engine, "findings": scan.findings}),
                    metadata,
                    now,
                    now,
                ),
            )
            container.db.execute(
                """
                INSERT INTO document_versions (
                    id, document_id, version_number, sha256, page_count, file_size_bytes,
                    storage_key, change_note, created_by, created_at
                ) VALUES (?, ?, 1, ?, ?, ?, ?, 'Initial upload', ?, ?)
                """,
                (f"ver_{uuid.uuid4().hex[:12]}", doc_id, sha, info["page_count"], len(pdf_bytes), storage_key, actor["user"]["id"], now),
            )
            container.audit.record(
                org_id=actor["org_id"],
                document_id=doc_id,
                actor_type="user",
                actor_id=actor["user"]["id"],
                actor_email=actor["user"]["email"],
                event_type="document.uploaded",
                ip_address=ip,
                user_agent=ua,
                document_sha256=sha,
                payload={"filename": filename, "page_count": info["page_count"], "scan_engine": scan.engine},
            )
            result = {
                "document_id": doc_id,
                "title": doc_title,
                "filename": filename,
                "folder": folder,
                "current_version": 1,
                "sha256": sha,
                "page_count": info["page_count"],
                "file_size_bytes": len(pdf_bytes),
                "malware_scan_status": scan.status,
                "created_at": now,
            }
            if owns_idem:
                _complete_idempotency(actor["org_id"], endpoint, idempotency_key, 201, result)
            return result
        except Exception:
            if owns_idem:
                _release_idempotency(actor["org_id"], endpoint, idempotency_key)
            raise

    @app.post("/api/v1/documents/{document_id}/versions", status_code=201, tags=["Documents"])
    async def upload_document_version(
        document_id: str,
        file: UploadFile = File(...),
        change_note: str = Form(default="Updated PDF revision"),
        actor: Dict[str, Any] = Depends(get_current_actor),
    ) -> Dict[str, Any]:
        require_perm(actor, "documents:write")
        doc = container.db.fetchone(
            "SELECT * FROM documents WHERE id = ? AND org_id = ? AND deleted_at IS NULL",
            (document_id, actor["org_id"]),
        )
        if not doc:
            raise HTTPException(status_code=404, detail="Document not found")
        pdf_bytes = await file.read()
        scan = scan_pdf_upload(pdf_bytes, max_bytes=cfg.max_upload_mb * 1024 * 1024, clamav_host=cfg.clamav_host, clamav_port=cfg.clamav_port)
        if not scan.clean:
            raise HTTPException(status_code=400, detail={"message": "Revision rejected by security scan", "findings": scan.findings})

        info = inspect_pdf(pdf_bytes)
        next_ver = int(doc["current_version"]) + 1
        storage_key = f"{actor['org_id']}/documents/{document_id}/v{next_ver}.pdf.enc"
        sha = container.storage.put_encrypted(storage_key, pdf_bytes)
        now = utc_now_iso()
        container.db.execute(
            """
            INSERT INTO document_versions (
                id, document_id, version_number, sha256, page_count, file_size_bytes,
                storage_key, change_note, created_by, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (f"ver_{uuid.uuid4().hex[:12]}", document_id, next_ver, sha, info["page_count"], len(pdf_bytes), storage_key, change_note, actor["user"]["id"], now),
        )
        container.db.execute(
            """
            UPDATE documents
            SET current_version = ?, sha256 = ?, page_count = ?, file_size_bytes = ?, storage_key = ?, updated_at = ?
            WHERE id = ?
            """,
            (next_ver, sha, info["page_count"], len(pdf_bytes), storage_key, now, document_id),
        )
        container.audit.record(
            org_id=actor["org_id"],
            document_id=document_id,
            actor_type="user",
            actor_id=actor["user"]["id"],
            actor_email=actor["user"]["email"],
            event_type="document.version_uploaded",
            document_sha256=sha,
            payload={"version": next_ver, "change_note": change_note},
        )
        return {"document_id": document_id, "version_number": next_ver, "sha256": sha, "page_count": info["page_count"]}

    @app.get("/api/v1/documents/library", tags=["Documents"])
    def list_uploaded_documents(
        search: Optional[str] = None,
        folder: Optional[str] = None,
        actor: Dict[str, Any] = Depends(get_current_actor),
    ) -> Dict[str, Any]:
        require_perm(actor, "documents:read")
        clauses = ["org_id = ?", "deleted_at IS NULL"]
        params: List[Any] = [actor["org_id"]]
        if search:
            clauses.append("(LOWER(title) LIKE ? OR LOWER(filename) LIKE ?)")
            q = f"%{search.lower()}%"
            params.extend([q, q])
        if folder:
            clauses.append("folder = ?")
            params.append(folder)
        rows = container.db.fetchall(
            f"SELECT id AS document_id, title, filename, folder, tags_json, current_version, sha256, page_count, file_size_bytes, malware_scan_status, created_at, updated_at FROM documents WHERE {' AND '.join(clauses)} ORDER BY updated_at DESC",
            params,
        )
        items = []
        for r in rows:
            fields = container.db.fetchall("SELECT * FROM document_fields WHERE document_id = ?", (r["document_id"],))
            versions = container.db.fetchall(
                "SELECT version_number, sha256, page_count, change_note, created_at FROM document_versions WHERE document_id = ? ORDER BY version_number DESC",
                (r["document_id"],),
            )
            items.append(
                {
                    **{k: v for k, v in r.items() if k != "tags_json"},
                    "tags": json.loads(r["tags_json"] or "[]"),
                    "fields": [
                        {
                            "field_id": f["field_id"],
                            "field_type": f["field_type"],
                            "page": f["page"],
                            "x": f["x"],
                            "y": f["y"],
                            "width": f["width"],
                            "height": f["height"],
                            "signer_role": f["signer_role"],
                            "signer_id": f["signer_id"],
                            "label": f["label"],
                            "required": bool(f["required"]),
                        }
                        for f in fields
                    ],
                    "versions": versions,
                }
            )
        return {"items": items, "total": len(items)}

    @app.get("/api/v1/documents", tags=["Documents"])
    def list_documents_and_requests(
        status: Optional[str] = None,
        search: Optional[str] = None,
        signer_email: Optional[str] = None,
        limit: int = Query(default=25, ge=1, le=100),
        actor: Dict[str, Any] = Depends(get_current_actor),
    ) -> Dict[str, Any]:
        require_perm(actor, "requests:read")
        clauses = ["sr.org_id = ?"]
        params: List[Any] = [actor["org_id"]]
        if status:
            clauses.append("sr.status = ?")
            params.append(status)
        if search:
            clauses.append("LOWER(sr.title) LIKE ?")
            params.append(f"%{search.lower()}%")
        if signer_email:
            clauses.append("EXISTS (SELECT 1 FROM request_signers rs WHERE rs.request_id = sr.id AND LOWER(rs.email) = ?)")
            params.append(signer_email.lower())
        rows = container.db.fetchall(
            f"SELECT sr.* FROM signature_requests sr WHERE {' AND '.join(clauses)} ORDER BY sr.updated_at DESC LIMIT ?",
            [*params, limit],
        )
        return {"items": [_serialize_request(r) for r in rows], "total": len(rows), "next_cursor": None}

    @app.get("/api/v1/documents/{document_id}/pdf", tags=["Documents"])
    def get_document_pdf(document_id: str, actor: Dict[str, Any] = Depends(get_current_actor)) -> Response:
        require_perm(actor, "documents:read")
        doc = container.db.fetchone(
            "SELECT * FROM documents WHERE id = ? AND org_id = ? AND deleted_at IS NULL",
            (document_id, actor["org_id"]),
        )
        if not doc:
            raise HTTPException(status_code=404, detail="Document not found")
        pdf_bytes = container.storage.get_decrypted(doc["storage_key"])
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"X-Content-SHA256": doc["sha256"], "Content-Disposition": f'inline; filename="{doc["filename"]}"'},
        )

    @app.post("/api/v1/documents/{document_id}/analyze", tags=["Documents"])
    def analyze_document(
        document_id: str,
        body: Optional[AnalyzeDocumentBody] = None,
        actor: Dict[str, Any] = Depends(get_current_actor),
    ) -> Dict[str, Any]:
        require_perm(actor, "documents:read")
        doc = container.db.fetchone(
            "SELECT * FROM documents WHERE id = ? AND org_id = ? AND deleted_at IS NULL",
            (document_id, actor["org_id"]),
        )
        if not doc:
            raise HTTPException(status_code=404, detail="Document not found")
        pdf_bytes = container.storage.get_decrypted(doc["storage_key"])
        opts = body or AnalyzeDocumentBody()
        return analyze_pdf_fields(
            pdf_bytes,
            document_id=document_id,
            field_types=opts.field_types,
            include_acroform=opts.include_acroform,
            include_text_anchors=opts.include_text_anchors,
        )

    @app.put("/api/v1/documents/{document_id}/fields", tags=["Documents"])
    def configure_fields(
        document_id: str,
        body: ConfigureFieldsRequest,
        idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
        actor: Dict[str, Any] = Depends(get_current_actor),
    ) -> Any:
        require_perm(actor, "documents:write")
        doc = container.db.fetchone(
            "SELECT * FROM documents WHERE id = ? AND org_id = ? AND deleted_at IS NULL",
            (document_id, actor["org_id"]),
        )
        if not doc:
            raise HTTPException(status_code=404, detail="Document not found")

        # Re-audit Item 7: Check/reserve idempotency BEFORE consuming human approval!
        endpoint = f"PUT:/documents/{document_id}/fields"
        norm_payload = _normalize_action_payload("configure_signature_fields", body.model_dump(exclude_none=True))
        replay, _, owns_idem = _reserve_idempotency(actor["org_id"], endpoint, idempotency_key, norm_payload)
        if replay is not None:
            return replay

        try:
            # Issue 2 & 16: Server decides if document has active requests (never trusts optional client flag!)
            active_req = container.db.fetchone(
                "SELECT id, status FROM signature_requests WHERE document_id = ? AND org_id = ? AND status IN ('sent', 'viewed', 'partially_signed') LIMIT 1",
                (document_id, actor["org_id"]),
            )
            if active_req:
                _enforce_agent_human_approval(
                    actor,
                    action="configure_signature_fields",
                    resource_id=document_id,
                    payload=norm_payload,
                    confirmation_token=body.confirmation_token,
                )

            if body.replace_existing:
                container.db.execute("DELETE FROM document_fields WHERE document_id = ?", (document_id,))
            for f in body.fields:
                container.db.execute(
                    """
                    INSERT INTO document_fields (
                        id, document_id, field_id, field_type, page, x, y, width, height,
                        signer_role, signer_id, label, required, confidence, source
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT (document_id, field_id) DO UPDATE SET
                        field_type = EXCLUDED.field_type,
                        page = EXCLUDED.page,
                        x = EXCLUDED.x,
                        y = EXCLUDED.y,
                        width = EXCLUDED.width,
                        height = EXCLUDED.height,
                        signer_role = EXCLUDED.signer_role,
                        signer_id = EXCLUDED.signer_id,
                        label = EXCLUDED.label,
                        required = EXCLUDED.required,
                        confidence = EXCLUDED.confidence,
                        source = EXCLUDED.source
                    """,
                    (
                        f"df_{uuid.uuid4().hex[:12]}",
                        document_id,
                        f.field_id,
                        f.field_type,
                        f.page,
                        f.x,
                        f.y,
                        f.width,
                        f.height,
                        f.signer_role,
                        f.signer_id,
                        f.label,
                        1 if f.required else 0,
                        f.confidence,
                        f.source or "user",
                    ),
                )
            now = utc_now_iso()
            container.db.execute("UPDATE documents SET updated_at = ? WHERE id = ?", (now, document_id))
            result = {"document_id": document_id, "fields": [f.model_dump() for f in body.fields], "updated_at": now}
            if owns_idem:
                _complete_idempotency(actor["org_id"], endpoint, idempotency_key, 200, result)
            return result
        except Exception:
            if owns_idem:
                _release_idempotency(actor["org_id"], endpoint, idempotency_key)
            raise

    # =========================================================================
    # TEMPLATES
    # =========================================================================

    @app.get("/api/v1/templates", tags=["Templates"])
    def list_templates(actor: Dict[str, Any] = Depends(get_current_actor)) -> Dict[str, Any]:
        require_perm(actor, "documents:read")
        rows = container.db.fetchall("SELECT * FROM templates WHERE org_id = ? ORDER BY updated_at DESC", (actor["org_id"],))
        return {
            "items": [
                {
                    "template_id": r["id"],
                    "name": r["name"],
                    "description": r["description"],
                    "document_id": r["document_id"],
                    "default_workflow_mode": r["default_workflow_mode"],
                    "roles": json.loads(r["roles_json"]),
                    "fields": json.loads(r["fields_json"]),
                    "default_reminder_policy": json.loads(r["default_reminder_policy_json"] or "{}"),
                    "default_expiration_days": r["default_expiration_days"],
                    "created_at": r["created_at"],
                }
                for r in rows
            ]
        }

    @app.post("/api/v1/templates", status_code=201, tags=["Templates"])
    def create_template(
        body: CreateTemplateBody,
        idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
        actor: Dict[str, Any] = Depends(get_current_actor),
    ) -> Any:
        require_perm(actor, "templates:write")
        endpoint = "POST:/templates"
        replay, _, owns_idem = _reserve_idempotency(actor["org_id"], endpoint, idempotency_key, body.model_dump())
        if replay is not None:
            return replay

        try:
            doc = container.db.fetchone(
                "SELECT id FROM documents WHERE id = ? AND org_id = ? AND deleted_at IS NULL",
                (body.document_id, actor["org_id"]),
            )
            if not doc:
                raise HTTPException(status_code=404, detail="Document not found")
            tid = f"tpl_{uuid.uuid4().hex[:14]}"
            now = utc_now_iso()
            fields_dump = [f.model_dump() for f in body.fields]
            rem_dump = body.default_reminder_policy.model_dump() if body.default_reminder_policy else {}
            container.db.execute(
                """
                INSERT INTO templates (
                    id, org_id, created_by, name, description, document_id, default_workflow_mode,
                    roles_json, fields_json, default_reminder_policy_json, default_expiration_days, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    tid,
                    actor["org_id"],
                    actor["user"]["id"],
                    body.name,
                    body.description,
                    body.document_id,
                    body.default_workflow_mode,
                    json.dumps(body.roles),
                    json.dumps(fields_dump),
                    json.dumps(rem_dump),
                    body.default_expiration_days,
                    now,
                    now,
                ),
            )
            result = {
                "template_id": tid,
                "name": body.name,
                "description": body.description,
                "document_id": body.document_id,
                "default_workflow_mode": body.default_workflow_mode,
                "roles": body.roles,
                "fields": fields_dump,
                "created_at": now,
            }
            if owns_idem:
                _complete_idempotency(actor["org_id"], endpoint, idempotency_key, 201, result)
            return result
        except Exception:
            if owns_idem:
                _release_idempotency(actor["org_id"], endpoint, idempotency_key)
            raise

    # =========================================================================
    # SIGNATURE REQUESTS: CREATE, EDIT DRAFT, SIGNERS, SEND, STATUS, REMIND, CANCEL, DOWNLOADS
    # =========================================================================

    @app.post("/api/v1/signature-requests", status_code=201, tags=["Signature Requests"])
    def create_signature_request(
        body: CreateSignatureRequestBody,
        request: Request,
        idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
        actor: Dict[str, Any] = Depends(get_current_actor),
    ) -> Any:
        require_perm(actor, "requests:write")
        endpoint = "POST:/signature-requests"
        replay, _, owns_idem = _reserve_idempotency(actor["org_id"], endpoint, idempotency_key, body.model_dump())
        if replay is not None:
            return replay

        try:
            ip, ua = _client_meta(request)
            doc_id = body.document_id
            fields_list = [f.model_dump() for f in body.fields] if body.fields else []
            workflow_mode = body.workflow_mode
            reminder_policy = body.reminder_policy.model_dump() if body.reminder_policy else {}
            expires_at = _validate_expires_at(body.expires_at)

            if body.template_id:
                tpl = container.db.fetchone(
                    "SELECT * FROM templates WHERE id = ? AND org_id = ?", (body.template_id, actor["org_id"])
                )
                if not tpl:
                    raise HTTPException(status_code=404, detail="Template not found")
                doc_id = doc_id or tpl["document_id"]
                if not fields_list:
                    fields_list = json.loads(tpl["fields_json"])
                if not reminder_policy:
                    reminder_policy = json.loads(tpl["default_reminder_policy_json"] or "{}")
                if not expires_at:
                    expires_at = (
                        datetime.now(timezone.utc) + timedelta(days=int(tpl["default_expiration_days"]))
                    ).strftime("%Y-%m-%dT%H:%M:%SZ")

            if not doc_id:
                raise HTTPException(status_code=400, detail="Either document_id or template_id is required")
            doc = container.db.fetchone(
                "SELECT * FROM documents WHERE id = ? AND org_id = ? AND deleted_at IS NULL", (doc_id, actor["org_id"])
            )
            if not doc:
                raise HTTPException(status_code=404, detail="Document not found")

            if not fields_list:
                stored_fields = container.db.fetchall("SELECT * FROM document_fields WHERE document_id = ?", (doc_id,))
                fields_list = [
                    {
                        "field_id": f["field_id"],
                        "field_type": f["field_type"],
                        "page": f["page"],
                        "x": f["x"],
                        "y": f["y"],
                        "width": f["width"],
                        "height": f["height"],
                        "signer_role": f["signer_role"],
                        "signer_id": f["signer_id"],
                        "label": f["label"],
                        "required": bool(f["required"]),
                    }
                    for f in stored_fields
                ]

            req_id = f"req_{uuid.uuid4().hex[:14]}"
            now = utc_now_iso()
            if not expires_at:
                expires_at = (datetime.now(timezone.utc) + timedelta(days=cfg.signing_link_ttl_days)).strftime("%Y-%m-%dT%H:%M:%SZ")

            # Issue 2: Pin immutable document version storage_key and sha256!
            container.db.execute(
                """
                INSERT INTO signature_requests (
                    id, org_id, created_by, document_id, document_version, pinned_storage_key, pinned_document_sha256,
                    template_id, title, status, workflow_mode, fields_json, email_subject, email_message,
                    reminder_policy_json, expires_at, metadata_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'draft', ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    req_id,
                    actor["org_id"],
                    actor["user"]["id"],
                    doc_id,
                    doc["current_version"],
                    doc["storage_key"],
                    doc["sha256"],
                    body.template_id,
                    body.title,
                    workflow_mode,
                    json.dumps(fields_list),
                    body.email_subject,
                    body.email_message,
                    json.dumps(reminder_policy),
                    expires_at,
                    json.dumps(body.metadata or {}),
                    now,
                    now,
                ),
            )

            if body.signers:
                for idx, s in enumerate(body.signers, start=1):
                    sid = s.signer_id or f"sig_{uuid.uuid4().hex[:12]}"
                    req_otp = 1 if _resolve_require_otp(actor, s.require_otp) else 0
                    container.db.execute(
                        """
                        INSERT INTO request_signers (
                            id, request_id, name, email, role, routing_order, personal_message,
                            require_otp, status, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)
                        """,
                        (sid, req_id, s.name, s.email, s.role, s.routing_order or idx, s.message, req_otp, now),
                    )

            container.audit.record(
                org_id=actor["org_id"],
                request_id=req_id,
                document_id=doc_id,
                actor_type="user",
                actor_id=actor["user"]["id"],
                actor_email=actor["user"]["email"],
                event_type="request.created",
                ip_address=ip,
                user_agent=ua,
                document_sha256=doc["sha256"],
                payload={"title": body.title, "workflow_mode": workflow_mode, "document_version": doc["current_version"]},
            )
            req_row = container.db.fetchone("SELECT * FROM signature_requests WHERE id = ?", (req_id,))
            assert req_row is not None
            result = _serialize_request(req_row)
            if owns_idem:
                _complete_idempotency(actor["org_id"], endpoint, idempotency_key, 201, result)
            return result
        except Exception:
            if owns_idem:
                _release_idempotency(actor["org_id"], endpoint, idempotency_key)
            raise

    @app.patch("/api/v1/signature-requests/{request_id}", tags=["Signature Requests"])
    def update_draft_request(
        request_id: str,
        body: UpdateDraftRequestBody,
        actor: Dict[str, Any] = Depends(get_current_actor),
    ) -> Dict[str, Any]:
        require_perm(actor, "requests:write")
        req = container.db.fetchone("SELECT * FROM signature_requests WHERE id = ? AND org_id = ?", (request_id, actor["org_id"]))
        if not req:
            raise HTTPException(status_code=404, detail="Signature request not found")
        if req["status"] != "draft":
            raise HTTPException(status_code=409, detail="Request fields and content are frozen once sent")
        validated_expires = _validate_expires_at(body.expires_at) if body.expires_at is not None else req["expires_at"]
        container.db.execute(
            """
            UPDATE signature_requests
            SET title = ?, workflow_mode = ?, fields_json = ?, email_subject = ?,
                email_message = ?, reminder_policy_json = ?, expires_at = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                body.title or req["title"],
                body.workflow_mode or req["workflow_mode"],
                json.dumps([f.model_dump() for f in body.fields]) if body.fields is not None else req["fields_json"],
                body.email_subject if body.email_subject is not None else req["email_subject"],
                body.email_message if body.email_message is not None else req["email_message"],
                json.dumps(body.reminder_policy.model_dump()) if body.reminder_policy is not None else req["reminder_policy_json"],
                validated_expires,
                utc_now_iso(),
                request_id,
            ),
        )
        return _serialize_request(container.db.fetchone("SELECT * FROM signature_requests WHERE id = ?", (request_id,)))

    @app.put("/api/v1/signature-requests/{request_id}/signers", tags=["Signature Requests"])
    def set_signers(
        request_id: str,
        body: AddSignersBody,
        idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
        actor: Dict[str, Any] = Depends(get_current_actor),
    ) -> Any:
        require_perm(actor, "requests:write")
        endpoint = f"PUT:/signature-requests/{request_id}/signers"
        norm_payload = _normalize_action_payload("add_signers", body.model_dump(exclude_none=True), actor=actor)
        replay, _, owns_idem = _reserve_idempotency(actor["org_id"], endpoint, idempotency_key, norm_payload)
        if replay is not None:
            return replay

        try:
            req = container.db.fetchone("SELECT * FROM signature_requests WHERE id = ? AND org_id = ?", (request_id, actor["org_id"]))
            if not req:
                raise HTTPException(status_code=404, detail="Signature request not found")
            if req["status"] in {"completed", "canceled", "declined", "expired"}:
                raise HTTPException(status_code=409, detail=f"Cannot modify signers for request in status {req['status']!r}")

            is_active = req["status"] in ACTIVE_REQUEST_STATUSES
            if is_active:
                _enforce_agent_human_approval(
                    actor,
                    action="add_signers",
                    resource_id=request_id,
                    payload=norm_payload,
                    confirmation_token=body.confirmation_token,
                )

            existing_signed = container.db.fetchall(
                "SELECT * FROM request_signers WHERE request_id = ? AND status = 'signed'",
                (request_id,),
            )
            signed_ids = {s["id"] for s in existing_signed}
            signed_emails = {s["email"].lower() for s in existing_signed}

            # Issue 11 & Re-audit Item 5: Validate EVERYTHING before mutating DB!
            new_signers_spec: List[Tuple[str, Any, int]] = []
            for idx, s in enumerate(body.signers, start=1):
                if (s.signer_id and s.signer_id in signed_ids) or s.email.lower() in signed_emails:
                    match = next(
                        (ex for ex in existing_signed if ex["id"] == s.signer_id or ex["email"].lower() == s.email.lower()),
                        None,
                    )
                    if match and (match["email"].lower() != s.email.lower() or match["role"] != s.role):
                        raise HTTPException(status_code=409, detail=f"Cannot modify signer {match['email']!r} who has already signed")
                    continue
                sid = s.signer_id or f"sig_{uuid.uuid4().hex[:12]}"
                new_signers_spec.append((sid, s, s.routing_order or idx))

            candidate_all_signers: List[Dict[str, Any]] = list(existing_signed) + [
                {
                    "id": sid,
                    "name": s.name,
                    "email": s.email,
                    "role": s.role,
                    "routing_order": order,
                    "status": "pending",
                }
                for sid, s, order in new_signers_spec
            ]
            fields = json.loads(req.get("fields_json") or "[]")
            if is_active:
                # Validate complete field-to-signer mapping BEFORE changing any row or revoking any link!
                _validate_field_assignments(fields, candidate_all_signers)

            now = utc_now_iso()
            enqueued_outbox_ids: List[str] = []
            # Re-audit Item 5 & Fifth Audit Outbox: Apply signer edit + enqueue new invitations in ONE atomic DB transaction!
            with container.db.locked_org_transaction(actor["org_id"]) as conn:
                container.db.execute_in_conn(
                    conn,
                    "UPDATE request_signers SET token_revoked_at = ?, pending_token_hash = NULL, pending_token_expires_at = NULL WHERE request_id = ? AND status != 'signed'",
                    (now, request_id),
                )
                container.db.execute_in_conn(
                    conn,
                    "DELETE FROM request_signers WHERE request_id = ? AND status != 'signed'",
                    (request_id,),
                )
                for sid, s, order in new_signers_spec:
                    req_otp = 1 if _resolve_require_otp(actor, s.require_otp) else 0
                    container.db.execute_in_conn(
                        conn,
                        """
                        INSERT INTO request_signers (
                            id, request_id, name, email, role, routing_order, personal_message,
                            require_otp, status, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)
                        """,
                        (sid, request_id, s.name, s.email, s.role, order, s.message, req_otp, now),
                    )
                container.db.execute_in_conn(
                    conn,
                    "UPDATE signature_requests SET workflow_mode = ?, updated_at = ? WHERE id = ?",
                    (body.workflow_mode, now, request_id),
                )
                if is_active and new_signers_spec:
                    all_signers_tx = container.db.fetchall_in_conn(
                        conn,
                        "SELECT * FROM request_signers WHERE request_id = ? ORDER BY routing_order ASC, created_at ASC",
                        (request_id,),
                    )
                    unsigned_tx = [s for s in all_signers_tx if s["status"] != "signed"]
                    if unsigned_tx:
                        min_order = min(int(s["routing_order"]) for s in unsigned_tx)
                        for s in unsigned_tx:
                            if s["status"] == "pending" and (body.workflow_mode == "parallel" or int(s["routing_order"]) == min_order):
                                ob_id = outbox.enqueue_email_in_conn(
                                    container.db,
                                    conn,
                                    org_id=actor["org_id"],
                                    request_id=request_id,
                                    signer_id=s["id"],
                                    recipient_email=s["email"],
                                    template_type="invitation",
                                    send_key="initial",
                                    subject_override=req.get("email_subject"),
                                    personal_message=s.get("personal_message") or req.get("email_message"),
                                    max_attempts=cfg.email_max_attempts,
                                    retry_window_hours=cfg.email_retry_window_hours,
                                )
                                enqueued_outbox_ids.append(ob_id)

            # Deliver newly enqueued outbox invitations outside the DB lock (leased!)
            for ob_id in enqueued_outbox_ids:
                outbox.deliver_outbox_row(
                    settings=cfg,
                    db=container.db,
                    audit=container.audit,
                    emailer=container.emailer,
                    outbox_id=ob_id,
                )

            result = _serialize_request(container.db.fetchone("SELECT * FROM signature_requests WHERE id = ?", (request_id,)))
            if owns_idem:
                _complete_idempotency(actor["org_id"], endpoint, idempotency_key, 200, result)
            return result
        except Exception:
            if owns_idem:
                _release_idempotency(actor["org_id"], endpoint, idempotency_key)
            raise

    @app.post("/api/v1/signature-requests/{request_id}/send", tags=["Signature Requests"])
    def send_signature_request(
        request_id: str,
        body: Optional[SendRequestBody] = None,
        request: Request = None,  # type: ignore[assignment]
        idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
        actor: Dict[str, Any] = Depends(get_current_actor),
    ) -> Any:
        require_perm(actor, "requests:send")
        ip, ua = _client_meta(request)
        opts = body or SendRequestBody()
        endpoint = f"POST:/signature-requests/{request_id}/send"
        norm_payload = _normalize_action_payload("send_signature_request", opts.model_dump(exclude_none=True))

        # Re-audit Item 7: Check/reserve idempotency BEFORE consuming approval token!
        replay, _, owns_idem = _reserve_idempotency(actor["org_id"], endpoint, idempotency_key, norm_payload)
        if replay is not None:
            return replay

        try:
            # Issue 16: Server-enforced single-use content-bound human approval when invoked via API key
            _enforce_agent_human_approval(
                actor,
                action="send_signature_request",
                resource_id=request_id,
                payload=norm_payload,
                confirmation_token=opts.confirmation_token,
            )

            # Third & Fifth Audit: Validate, flip draft->sent, write request.sent audit, AND enqueue email_outbox in ONE transaction!
            now = utc_now_iso()
            enqueued_outbox_ids: List[str] = []
            personalized = opts.personalized_messages or {}
            with container.db.locked_org_transaction(actor["org_id"]) as conn:
                req = container.db.fetchone_in_conn(
                    conn,
                    "SELECT * FROM signature_requests WHERE id = ? AND org_id = ?",
                    (request_id, actor["org_id"]),
                )
                if not req:
                    raise HTTPException(status_code=404, detail="Signature request not found")
                if req["status"] != "draft":
                    raise HTTPException(status_code=409, detail=f"Cannot send request in status {req['status']!r}")
                _validate_expires_at(req.get("expires_at"))

                signers = container.db.fetchall_in_conn(
                    conn,
                    "SELECT * FROM request_signers WHERE request_id = ? ORDER BY routing_order ASC, created_at ASC",
                    (request_id,),
                )
                fields = json.loads(req.get("fields_json") or "[]")
                _validate_field_assignments(fields, signers)

                org = container.db.fetchone_in_conn(conn, "SELECT * FROM organizations WHERE id = ?", (actor["org_id"],))
                doc = container.db.fetchone_in_conn(conn, "SELECT * FROM documents WHERE id = ?", (req["document_id"],))
                assert org is not None and doc is not None

                pinned_key = req.get("pinned_storage_key") or doc["storage_key"]
                pinned_sha = req.get("pinned_document_sha256") or doc["sha256"]

                updated = container.db.execute_in_conn(
                    conn,
                    """
                    UPDATE signature_requests
                    SET status = 'sent', sent_at = ?, pinned_storage_key = ?, pinned_document_sha256 = ?,
                        email_subject = COALESCE(?, email_subject), email_message = COALESCE(?, email_message),
                        updated_at = ?
                    WHERE id = ? AND status = 'draft'
                    """,
                    (now, pinned_key, pinned_sha, opts.email_subject, opts.email_message, now, request_id),
                )
                if updated != 1:
                    raise HTTPException(status_code=409, detail="Request was already sent by another request")
                req = container.db.fetchone_in_conn(conn, "SELECT * FROM signature_requests WHERE id = ?", (request_id,))
                assert req is not None

                min_order = min(int(s["routing_order"]) for s in signers)
                for s in signers:
                    if req["workflow_mode"] == "parallel" or int(s["routing_order"]) == min_order:
                        custom_msg = personalized.get(s["email"]) or personalized.get(s["id"]) or opts.email_message or s.get("personal_message") or req.get("email_message")
                        ob_id = outbox.enqueue_email_in_conn(
                            container.db,
                            conn,
                            org_id=actor["org_id"],
                            request_id=request_id,
                            signer_id=s["id"],
                            recipient_email=s["email"],
                            template_type="invitation",
                            send_key="initial",
                            subject_override=opts.email_subject or req.get("email_subject"),
                            personal_message=custom_msg,
                            max_attempts=cfg.email_max_attempts,
                            retry_window_hours=cfg.email_retry_window_hours,
                        )
                        enqueued_outbox_ids.append(ob_id)

                container.audit.record(
                    org_id=actor["org_id"],
                    request_id=request_id,
                    document_id=req["document_id"],
                    actor_type="user",
                    actor_id=actor["user"]["id"],
                    actor_email=actor["user"]["email"],
                    event_type="request.sent",
                    ip_address=ip,
                    user_agent=ua,
                    document_sha256=pinned_sha,
                    payload={
                        "workflow_mode": req["workflow_mode"],
                        "invited_count": len(enqueued_outbox_ids),
                    },
                    conn=conn,
                )

            signing_links: Dict[str, str] = {}
            email_deliveries: List[Dict[str, Any]] = []
            for ob_id in enqueued_outbox_ids:
                res = outbox.deliver_outbox_row(
                    settings=cfg,
                    db=container.db,
                    audit=container.audit,
                    emailer=container.emailer,
                    outbox_id=ob_id,
                )
                if res is None:
                    continue
                if res.get("raw_token"):
                    signing_links[res["email"]] = f"{cfg.public_base_url}/sign/{res['raw_token']}"
                email_deliveries.append(
                    {
                        "signer_id": res["signer_id"],
                        "email": res["email"],
                        "delivery_id": res["delivery_id"],
                        "outbox_id": res["outbox_id"],
                        "status": res["status"],
                        "error_message": res["error_message"],
                        "sent_at": res["sent_at"],
                    }
                )

            delivery_failures = [d for d in email_deliveries if d["status"] != "sent"]
            container.webhooks.dispatch(actor["org_id"], "request.sent", {"request_id": request_id, "title": req["title"]})
            fresh_req = container.db.fetchone("SELECT * FROM signature_requests WHERE id = ?", (request_id,))
            assert fresh_req is not None
            serialized = _serialize_request(fresh_req)
            serialized["email_deliveries"] = email_deliveries
            serialized["delivery_failures"] = delivery_failures
            # Issue 7 & Third Audit Item 1: NEVER return signing_links to the sender in production!
            if cfg.env.strip().lower() != "production":
                serialized["signing_links"] = signing_links
            if owns_idem:
                _complete_idempotency(actor["org_id"], endpoint, idempotency_key, 200, serialized)
            return serialized
        except Exception:
            if owns_idem:
                _release_idempotency(actor["org_id"], endpoint, idempotency_key)
            raise

    @app.get("/api/v1/signature-requests/{request_id}", tags=["Signature Requests"])
    def get_signature_status(request_id: str, actor: Dict[str, Any] = Depends(get_current_actor)) -> Dict[str, Any]:
        require_perm(actor, "requests:read")
        req = container.db.fetchone("SELECT * FROM signature_requests WHERE id = ? AND org_id = ?", (request_id, actor["org_id"]))
        if not req:
            raise HTTPException(status_code=404, detail="Signature request not found")
        return _serialize_request(req)

    @app.post("/api/v1/signature-requests/{request_id}/remind", tags=["Signature Requests"])
    def send_reminder(
        request_id: str,
        body: Optional[SendReminderBody] = None,
        idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
        actor: Dict[str, Any] = Depends(get_current_actor),
    ) -> Any:
        require_perm(actor, "requests:send")
        opts = body or SendReminderBody()
        endpoint = f"POST:/signature-requests/{request_id}/remind"
        norm_payload = _normalize_action_payload("send_reminder", opts.model_dump(exclude_none=True))

        replay, _, owns_idem = _reserve_idempotency(actor["org_id"], endpoint, idempotency_key, norm_payload)
        if replay is not None:
            return replay

        try:
            _enforce_agent_human_approval(
                actor,
                action="send_reminder",
                resource_id=request_id,
                payload=norm_payload,
                confirmation_token=opts.confirmation_token,
            )

            req = container.db.fetchone("SELECT * FROM signature_requests WHERE id = ? AND org_id = ?", (request_id, actor["org_id"]))
            if not req:
                raise HTTPException(status_code=404, detail="Signature request not found")
            if req["status"] not in ACTIVE_REQUEST_STATUSES:
                raise HTTPException(status_code=409, detail=f"Cannot remind request in status {req['status']!r}")
            org = container.db.fetchone("SELECT * FROM organizations WHERE id = ?", (actor["org_id"],))
            assert org is not None

            signers = container.db.fetchall("SELECT * FROM request_signers WHERE request_id = ?", (request_id,))
            reminded: List[str] = []
            enqueued_rem_ids: List[str] = []
            now = utc_now_iso()
            with container.db.locked_org_transaction(actor["org_id"]) as conn:
                for s in signers:
                    if opts.signer_ids and s["id"] not in opts.signer_ids:
                        continue
                    has_prior_invite = (
                        container.db.fetchone_in_conn(
                            conn,
                            "SELECT id FROM email_outbox WHERE request_id = ? AND signer_id = ? AND template_type = 'invitation' LIMIT 1",
                            (request_id, s["id"]),
                        )
                        is not None
                    )
                    if opts.only_pending and s["status"] not in {"invited", "viewed"} and not (s["status"] == "pending" and has_prior_invite):
                        continue
                    # Supersede any pending/failed prior invitation/reminder outbox rows for this signer so worker won't double-send
                    container.db.execute_in_conn(
                        conn,
                        """
                        UPDATE email_outbox
                        SET status = 'superseded', lease_owner = NULL, lease_expires_at = NULL, updated_at = ?
                        WHERE request_id = ? AND signer_id = ? AND template_type IN ('invitation', 'reminder') AND status IN ('pending', 'failed')
                        """,
                        (now, request_id, s["id"]),
                    )
                    tpl_kind = "invitation" if s["status"] == "pending" else "reminder"
                    ob_id = outbox.enqueue_email_in_conn(
                        container.db,
                        conn,
                        org_id=actor["org_id"],
                        request_id=request_id,
                        signer_id=s["id"],
                        recipient_email=s["email"],
                        template_type=tpl_kind,
                        send_key=f"manual:{uuid.uuid4().hex[:12]}",
                        personal_message=opts.message,
                        max_attempts=cfg.email_max_attempts,
                        retry_window_hours=cfg.email_retry_window_hours,
                    )
                    enqueued_rem_ids.append(ob_id)
                    reminded.append(s["id"])

            email_deliveries: List[Dict[str, Any]] = []
            for ob_id in enqueued_rem_ids:
                res = outbox.deliver_outbox_row(
                    settings=cfg,
                    db=container.db,
                    audit=container.audit,
                    emailer=container.emailer,
                    outbox_id=ob_id,
                )
                if res is not None:
                    email_deliveries.append(
                        {
                            "signer_id": res["signer_id"],
                            "email": res["email"],
                            "delivery_id": res["delivery_id"],
                            "outbox_id": res["outbox_id"],
                            "status": res["status"],
                            "error_message": res["error_message"],
                            "sent_at": res["sent_at"],
                        }
                    )

            delivery_failures = [d for d in email_deliveries if d["status"] != "sent"]
            container.audit.record(
                org_id=actor["org_id"],
                request_id=request_id,
                document_id=req["document_id"],
                actor_type="user",
                actor_id=actor["user"]["id"],
                actor_email=actor["user"]["email"],
                event_type="request.reminded",
                document_sha256=req.get("pinned_document_sha256"),
                payload={"reminded_signer_ids": reminded, "delivery_failure_count": len(delivery_failures)},
            )
            result = {
                "request_id": request_id,
                "reminded_signer_ids": reminded,
                "email_deliveries": email_deliveries,
                "delivery_failures": delivery_failures,
                "sent_at": now,
            }
            if owns_idem:
                _complete_idempotency(actor["org_id"], endpoint, idempotency_key, 200, result)
            return result
        except Exception:
            if owns_idem:
                _release_idempotency(actor["org_id"], endpoint, idempotency_key)
            raise

    @app.post("/api/v1/signature-requests/{request_id}/cancel", tags=["Signature Requests"])
    def cancel_signature_request(
        request_id: str,
        body: Optional[CancelRequestBody] = None,
        request: Request = None,  # type: ignore[assignment]
        idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
        actor: Dict[str, Any] = Depends(get_current_actor),
    ) -> Any:
        require_perm(actor, "requests:cancel")
        ip, ua = _client_meta(request)
        opts = body or CancelRequestBody()
        endpoint = f"POST:/signature-requests/{request_id}/cancel"
        norm_payload = _normalize_action_payload("cancel_signature_request", opts.model_dump(exclude_none=True))

        replay, _, owns_idem = _reserve_idempotency(actor["org_id"], endpoint, idempotency_key, norm_payload)
        if replay is not None:
            return replay

        try:
            _enforce_agent_human_approval(
                actor,
                action="cancel_signature_request",
                resource_id=request_id,
                payload=norm_payload,
                confirmation_token=opts.confirmation_token,
            )

            # Third & Fifth Audit: Atomic conditional cancel + cancel pending invites + audit + enqueue cancel emails in ONE tx!
            now = utc_now_iso()
            cancel_outbox_ids: List[str] = []
            with container.db.locked_org_transaction(actor["org_id"]) as conn:
                req = container.db.fetchone_in_conn(
                    conn,
                    "SELECT * FROM signature_requests WHERE id = ? AND org_id = ?",
                    (request_id, actor["org_id"]),
                )
                if not req:
                    raise HTTPException(status_code=404, detail="Signature request not found")
                if req["status"] in {"completed", "canceled", "declined", "expired"}:
                    raise HTTPException(status_code=409, detail=f"Request is already {req['status']!r}")
                updated = container.db.execute_in_conn(
                    conn,
                    """
                    UPDATE signature_requests
                    SET status = 'canceled', canceled_at = ?, cancel_reason = ?, updated_at = ?
                    WHERE id = ? AND status NOT IN ('completed', 'canceled', 'declined', 'expired')
                      AND (finalizing_lease_until IS NULL OR finalizing_lease_until <= ?)
                    """,
                    (now, opts.reason, now, request_id, now),
                )
                if updated != 1:
                    raise HTTPException(status_code=409, detail="Request is already terminal or currently being finalized")
                container.db.execute_in_conn(
                    conn,
                    "UPDATE request_signers SET token_revoked_at = ?, pending_token_hash = NULL, pending_token_expires_at = NULL WHERE request_id = ? AND status != 'signed'",
                    (now, request_id),
                )
                container.db.execute_in_conn(
                    conn,
                    """
                    UPDATE email_outbox
                    SET status = 'canceled', lease_owner = NULL, lease_expires_at = NULL, updated_at = ?
                    WHERE request_id = ? AND template_type IN ('invitation', 'reminder') AND status IN ('pending', 'sending')
                    """,
                    (now, request_id),
                )
                container.audit.record(
                    org_id=actor["org_id"],
                    request_id=request_id,
                    document_id=req["document_id"],
                    actor_type="user",
                    actor_id=actor["user"]["id"],
                    actor_email=actor["user"]["email"],
                    event_type="request.canceled",
                    ip_address=ip,
                    user_agent=ua,
                    document_sha256=req.get("pinned_document_sha256"),
                    payload={"reason": opts.reason},
                    conn=conn,
                )
                if opts.notify_signers:
                    for s in container.db.fetchall_in_conn(conn, "SELECT * FROM request_signers WHERE request_id = ?", (request_id,)):
                        ob_id = outbox.enqueue_email_in_conn(
                            container.db,
                            conn,
                            org_id=actor["org_id"],
                            request_id=request_id,
                            signer_id=s["id"],
                            recipient_email=s["email"],
                            template_type="canceled",
                            send_key="cancel",
                            personal_message=opts.reason or "Canceled by sender",
                            max_attempts=cfg.email_max_attempts,
                            retry_window_hours=cfg.email_retry_window_hours,
                        )
                        cancel_outbox_ids.append(ob_id)

            for ob_id in cancel_outbox_ids:
                outbox.deliver_outbox_row(
                    settings=cfg,
                    db=container.db,
                    audit=container.audit,
                    emailer=container.emailer,
                    outbox_id=ob_id,
                )
            container.webhooks.dispatch(actor["org_id"], "request.canceled", {"request_id": request_id, "reason": opts.reason})
            result = _serialize_request(container.db.fetchone("SELECT * FROM signature_requests WHERE id = ?", (request_id,)))
            if owns_idem:
                _complete_idempotency(actor["org_id"], endpoint, idempotency_key, 200, result)
            return result
        except Exception:
            if owns_idem:
                _release_idempotency(actor["org_id"], endpoint, idempotency_key)
            raise

    @app.get("/api/v1/signature-requests/{request_id}/document", tags=["Signature Requests"])
    def download_signed_document(request_id: str, actor: Dict[str, Any] = Depends(get_current_actor)) -> Response:
        require_perm(actor, "documents:read")
        req = container.db.fetchone("SELECT * FROM signature_requests WHERE id = ? AND org_id = ?", (request_id, actor["org_id"]))
        if not req:
            raise HTTPException(status_code=404, detail="Signature request not found")
        # Issue 10: Strictly refuse unsigned downloads with 409 Conflict!
        if req["status"] != "completed" or not req.get("signed_storage_key"):
            raise HTTPException(
                status_code=409,
                detail=f"Signed PDF is only available after request completion (current status: {req['status']!r}).",
            )
        pdf_bytes = container.storage.get_decrypted(req["signed_storage_key"])
        sha = req["signed_document_sha256"] or sha256_bytes(pdf_bytes)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={
                "X-Content-SHA256": sha,
                "Content-Disposition": f'attachment; filename="{request_id}_signed.pdf"',
            },
        )

    @app.get("/api/v1/signature-requests/{request_id}/audit-certificate", tags=["Audit"])
    def download_audit_certificate(request_id: str, actor: Dict[str, Any] = Depends(get_current_actor)) -> Response:
        require_perm(actor, "audit:read")
        req = container.db.fetchone("SELECT * FROM signature_requests WHERE id = ? AND org_id = ?", (request_id, actor["org_id"]))
        if not req:
            raise HTTPException(status_code=404, detail="Signature request not found")
        if req.get("audit_cert_storage_key"):
            cert_bytes = container.storage.get_decrypted(req["audit_cert_storage_key"])
            sha = req["audit_certificate_sha256"] or sha256_bytes(cert_bytes)
        else:
            org = container.db.fetchone("SELECT * FROM organizations WHERE id = ?", (actor["org_id"],))
            doc = container.db.fetchone("SELECT * FROM documents WHERE id = ?", (req["document_id"],))
            signers = container.db.fetchall("SELECT * FROM request_signers WHERE request_id = ? ORDER BY routing_order ASC", (request_id,))
            events = container.audit.list_for_request(actor["org_id"], request_id)
            chain_ok, _, _ = container.audit.verify_org_chain(actor["org_id"])
            assert org is not None and doc is not None
            pinned_doc = {**doc, "sha256": req.get("pinned_document_sha256") or doc["sha256"]}
            cert_bytes = generate_audit_certificate_pdf(
                org_name=org["name"],
                request_record=req,
                document_record=pinned_doc,
                signers=signers,
                audit_events=events,
                chain_verified=chain_ok,
            )
            sha = sha256_bytes(cert_bytes)
        return Response(
            content=cert_bytes,
            media_type="application/pdf",
            headers={
                "X-Content-SHA256": sha,
                "Content-Disposition": f'attachment; filename="{request_id}_audit_certificate.pdf"',
            },
        )

    @app.get("/api/v1/audit/verify", tags=["Audit"])
    def verify_audit_chain(actor: Dict[str, Any] = Depends(get_current_actor)) -> Dict[str, Any]:
        require_perm(actor, "audit:read")
        ok, total, err = container.audit.verify_org_chain(actor["org_id"])
        return {"verified": ok, "total_events": total, "error": err}

    @app.post("/api/v1/maintenance/run", tags=["System"])
    def trigger_maintenance(actor: Dict[str, Any] = Depends(get_current_actor)) -> Dict[str, Any]:
        # Sixth Audit Item 1: Maintenance can send reminder/expiration emails and expire active requests -> human session only!
        require_human_session(actor, "Running maintenance manually")
        require_perm(actor, "org:admin")
        return run_maintenance_cycle(
            settings=cfg,
            db=container.db,
            storage=container.storage,
            audit=container.audit,
            emailer=container.emailer,
            webhooks=container.webhooks,
        )

    # =========================================================================
    # PUBLIC ACCOUNTLESS SIGNER PORTAL (/api/v1/public/sign/{token}/*)
    # =========================================================================

    def _resolve_signing_session(token: str, *, allow_completion_token: bool = False) -> Tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any]]:
        th = hash_token(token)
        signer = container.db.fetchone(
            "SELECT * FROM request_signers WHERE token_hash = ? OR pending_token_hash = ?",
            (th, th),
        )
        matched_pending = bool(signer and signer.get("pending_token_hash") == th and signer.get("token_hash") != th)
        is_completion_token = False
        if not signer and allow_completion_token:
            signer = container.db.fetchone("SELECT * FROM request_signers WHERE completion_token_hash = ?", (th,))
            is_completion_token = signer is not None
        if not signer:
            raise HTTPException(status_code=410, detail="Signing link is invalid or has been superseded")
        if not is_completion_token:
            if signer.get("token_revoked_at"):
                raise HTTPException(status_code=410, detail="This signing link has been revoked")
            exp_raw = signer.get("pending_token_expires_at") if matched_pending else signer.get("token_expires_at")
            if exp_raw:
                exp = datetime.fromisoformat(exp_raw.replace("Z", "+00:00"))
                if exp <= datetime.now(timezone.utc):
                    raise HTTPException(status_code=410, detail="This signing link has expired")
        req = container.db.fetchone("SELECT * FROM signature_requests WHERE id = ?", (signer["request_id"],))
        if not req:
            raise HTTPException(status_code=404, detail="Signature request not found")
        if req["status"] in {"canceled", "expired"}:
            raise HTTPException(status_code=410, detail=f"Signature request is {req['status']}")
        org = container.db.fetchone("SELECT * FROM organizations WHERE id = ?", (req["org_id"],))
        assert org is not None
        return signer, req, org

    def _require_otp_verified(signer: Dict[str, Any]) -> None:
        if bool(signer["require_otp"]) and not signer.get("otp_verified_at"):
            raise HTTPException(status_code=403, detail="Email OTP verification is required before this action")

    @app.get("/api/v1/public/sign/{token}", tags=["Public Signer Portal"])
    def get_public_signing_session(token: str, request: Request) -> Dict[str, Any]:
        ip, ua = _client_meta(request)
        signer, req, org = _resolve_signing_session(token, allow_completion_token=True)
        now = utc_now_iso()

        if signer["status"] == "invited":
            container.db.execute("UPDATE request_signers SET status = 'viewed', viewed_at = ? WHERE id = ?", (now, signer["id"]))
            if req["status"] == "sent":
                container.db.execute("UPDATE signature_requests SET status = 'viewed', updated_at = ? WHERE id = ?", (now, req["id"]))
            container.audit.record(
                org_id=org["id"],
                request_id=req["id"],
                document_id=req["document_id"],
                actor_type="signer",
                actor_id=signer["id"],
                actor_email=signer["email"],
                event_type="signer.viewed",
                ip_address=ip,
                user_agent=ua,
                document_sha256=req.get("pinned_document_sha256"),
            )
            signer = container.db.fetchone("SELECT * FROM request_signers WHERE id = ?", (signer["id"],))
            req = container.db.fetchone("SELECT * FROM signature_requests WHERE id = ?", (req["id"],))
            assert signer is not None and req is not None

        doc = container.db.fetchone("SELECT id, title, filename, page_count, sha256 FROM documents WHERE id = ?", (req["document_id"],))
        pinned_doc = {**doc, "sha256": req.get("pinned_document_sha256") or doc["sha256"]} if doc else None
        all_signers = container.db.fetchall("SELECT id FROM request_signers WHERE request_id = ?", (req["id"],))
        all_fields = json.loads(req.get("fields_json") or "[]")
        assigned_fields = _assigned_fields_for_signer(all_fields, signer, len(all_signers))
        otp_required = bool(signer["require_otp"]) and not bool(signer.get("otp_verified_at"))
        return {
            "request_id": req["id"],
            "title": req["title"],
            "status": req["status"],
            "organization": {"name": org["name"], "brand_color": org["brand_color"], "logo_url": org["logo_url"]},
            "document": pinned_doc,
            "signer": {
                "signer_id": signer["id"],
                "name": signer["name"],
                "email": signer["email"],
                "role": signer["role"],
                "status": signer["status"],
                "consent_accepted": bool(signer["consent_accepted"]),
                "otp_required": otp_required,
                "otp_verified": bool(signer.get("otp_verified_at")),
            },
            "consent_disclosure": CONSENT_DISCLOSURE_TEXT,
            "fields": [] if otp_required else assigned_fields,
        }

    @app.post("/api/v1/public/sign/{token}/otp/request", tags=["Public Signer Portal"])
    def request_signer_otp(token: str) -> Dict[str, Any]:
        signer, req, org = _resolve_signing_session(token)
        # Issue 7: Rate-limit OTP requests per signer & enforce cumulative lockout
        if int(signer.get("otp_failed_attempts") or 0) >= MAX_OTP_ATTEMPTS_PER_SIGNER:
            raise HTTPException(status_code=429, detail="OTP verification locked due to too many failed attempts")
        if int(signer.get("otp_request_count") or 0) >= MAX_OTP_REQUESTS_PER_SIGNER:
            raise HTTPException(status_code=429, detail="Too many verification code requests for this signing session")

        now = utc_now_iso()
        # Issue 7: Invalidate all previous unconsumed codes so ONLY the newest code is valid!
        container.db.execute(
            "UPDATE signer_otps SET consumed_at = ? WHERE signer_id = ? AND consumed_at IS NULL",
            (now, signer["id"]),
        )
        code = str(secrets.randbelow(900000) + 100000)
        exp = (datetime.now(timezone.utc) + timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        container.db.execute(
            "INSERT INTO signer_otps (id, signer_id, code_hash, expires_at, attempts, created_at) VALUES (?, ?, ?, ?, 0, ?)",
            (f"otp_{uuid.uuid4().hex[:12]}", signer["id"], hash_token(code), exp, now),
        )
        container.db.execute(
            "UPDATE request_signers SET otp_request_count = otp_request_count + 1, otp_last_requested_at = ? WHERE id = ?",
            (now, signer["id"]),
        )
        container.emailer.send_email(
            org=org,
            to_email=signer["email"],
            template_type="otp",
            context={"signer_name": signer["name"], "title": req["title"], "otp_code": code},
            request_id=req["id"],
            signer_id=signer["id"],
        )
        # Issue 7: NEVER return the OTP code in the API response!
        return {"sent": True, "expires_at": exp}

    @app.post("/api/v1/public/sign/{token}/otp/verify", tags=["Public Signer Portal"])
    def verify_signer_otp(token: str, body: PublicOTPVerifyBody, request: Request) -> Dict[str, Any]:
        ip, ua = _client_meta(request)
        signer, req, org = _resolve_signing_session(token)
        # Issue 7: Cumulative failure counter across ALL OTP codes for this signer!
        if int(signer.get("otp_failed_attempts") or 0) >= MAX_OTP_ATTEMPTS_PER_SIGNER:
            raise HTTPException(status_code=429, detail="Too many failed OTP attempts; verification locked")

        otp = container.db.fetchone(
            "SELECT * FROM signer_otps WHERE signer_id = ? AND consumed_at IS NULL ORDER BY created_at DESC LIMIT 1",
            (signer["id"],),
        )
        if not otp:
            raise HTTPException(status_code=400, detail="Request a verification code first")
        if datetime.fromisoformat(otp["expires_at"].replace("Z", "+00:00")) <= datetime.now(timezone.utc):
            raise HTTPException(status_code=400, detail="Verification code expired")
        if otp["code_hash"] != hash_token(body.code.strip()):
            container.db.execute("UPDATE signer_otps SET attempts = attempts + 1 WHERE id = ?", (otp["id"],))
            container.db.execute(
                "UPDATE request_signers SET otp_failed_attempts = otp_failed_attempts + 1 WHERE id = ?",
                (signer["id"],),
            )
            raise HTTPException(status_code=401, detail="Invalid verification code")

        now = utc_now_iso()
        container.db.execute("UPDATE signer_otps SET consumed_at = ? WHERE id = ?", (now, otp["id"]))
        container.db.execute("UPDATE request_signers SET otp_verified_at = ? WHERE id = ?", (now, signer["id"]))
        container.audit.record(
            org_id=org["id"],
            request_id=req["id"],
            document_id=req["document_id"],
            actor_type="signer",
            actor_id=signer["id"],
            actor_email=signer["email"],
            event_type="signer.otp_verified",
            ip_address=ip,
            user_agent=ua,
            document_sha256=req.get("pinned_document_sha256"),
        )
        return {"verified": True, "otp_verified_at": now}

    @app.get("/api/v1/public/sign/{token}/pdf", tags=["Public Signer Portal"])
    def get_public_signing_pdf(token: str) -> Response:
        signer, req, _ = _resolve_signing_session(token, allow_completion_token=True)
        _require_otp_verified(signer)
        if req["status"] == "completed" and req.get("signed_storage_key"):
            pdf_bytes = container.storage.get_decrypted(req["signed_storage_key"])
            sha = req["signed_document_sha256"] or sha256_bytes(pdf_bytes)
        else:
            # Issue 2: Always serve the PINNED immutable document version!
            doc = container.db.fetchone("SELECT storage_key, sha256 FROM documents WHERE id = ?", (req["document_id"],))
            assert doc is not None
            pinned_key = req.get("pinned_storage_key") or doc["storage_key"]
            pinned_sha = req.get("pinned_document_sha256") or doc["sha256"]
            pdf_bytes = container.storage.get_decrypted(pinned_key)
            sha = pinned_sha
        return Response(content=pdf_bytes, media_type="application/pdf", headers={"X-Content-SHA256": sha})

    @app.post("/api/v1/public/sign/{token}/consent", tags=["Public Signer Portal"])
    def record_public_consent(token: str, body: PublicConsentBody, request: Request) -> Dict[str, Any]:
        ip, ua = _client_meta(request)
        signer, req, org = _resolve_signing_session(token)
        # Issue 7: Require OTP verification BEFORE consent!
        _require_otp_verified(signer)
        if not body.accepted:
            raise HTTPException(status_code=400, detail="Electronic signing consent must be accepted to proceed")
        now = utc_now_iso()
        container.db.execute(
            """
            UPDATE request_signers
            SET consent_accepted = 1, consent_text_version = ?, consent_at = ?, consent_ip = ?, consent_user_agent = ?
            WHERE id = ?
            """,
            (body.consent_text_version, now, ip, ua, signer["id"]),
        )
        container.audit.record(
            org_id=org["id"],
            request_id=req["id"],
            document_id=req["document_id"],
            actor_type="signer",
            actor_id=signer["id"],
            actor_email=signer["email"],
            event_type="signer.consent_accepted",
            ip_address=ip,
            user_agent=ua,
            document_sha256=req.get("pinned_document_sha256"),
            payload={"consent_text_version": body.consent_text_version},
        )
        return {"consent_accepted": True, "consent_at": now}

    @app.post("/api/v1/public/sign/{token}/submit", tags=["Public Signer Portal"])
    def submit_public_signature(token: str, body: PublicSubmitSignatureBody, request: Request) -> Dict[str, Any]:
        ip, ua = _client_meta(request)
        signer, req, org = _resolve_signing_session(token)
        if signer["status"] == "signed":
            raise HTTPException(status_code=409, detail="You have already signed this document")
        if signer["status"] == "declined":
            raise HTTPException(status_code=409, detail="This document was declined")
        _require_otp_verified(signer)
        if not body.consent_accepted:
            raise HTTPException(status_code=400, detail="Explicit electronic signing consent is required")

        all_signers_before = container.db.fetchall(
            "SELECT * FROM request_signers WHERE request_id = ? ORDER BY routing_order ASC, created_at ASC",
            (req["id"],),
        )
        all_fields = json.loads(req.get("fields_json") or "[]")
        assigned = _assigned_fields_for_signer(all_fields, signer, len(all_signers_before))
        assigned_by_id = {f["field_id"]: f for f in assigned}

        # Issue 3: Reject ANY field_id not assigned to the current signer!
        for submitted_fid in body.field_values.keys():
            if submitted_fid not in assigned_by_id:
                raise HTTPException(
                    status_code=403,
                    detail=f"Field {submitted_fid!r} is not assigned to this signer.",
                )

        # Issue 8: Validate every field value (including typed text & image decode) BEFORE updating DB!
        validated_values: Dict[str, Any] = {}
        for f in assigned:
            fid = f["field_id"]
            raw_val = body.field_values.get(fid)
            try:
                clean_val = validate_field_value(
                    str(f.get("field_type", "text")),
                    raw_val,
                    required=bool(f.get("required", True)),
                    label=str(f.get("label") or fid),
                )
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            if clean_val is not None:
                validated_values[fid] = clean_val

        now_dt = datetime.now(timezone.utc)
        now = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        lease_until = (now_dt + timedelta(seconds=cfg.finalization_lease_seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")
        prev_status = signer["status"]

        # Third & Fifth Audit: Atomic signer commit + signer.signed audit + next-signer outbox / finalization claim in ONE transaction!
        claimed = False
        remaining: List[Dict[str, Any]] = []
        next_outbox_ids: List[str] = []
        with container.db.locked_org_transaction(org["id"]) as conn:
            cur_req = container.db.fetchone_in_conn(conn, "SELECT * FROM signature_requests WHERE id = ?", (req["id"],))
            if not cur_req or cur_req["status"] not in ACTIVE_REQUEST_STATUSES:
                raise HTTPException(
                    status_code=409,
                    detail=f"Signature request is already {cur_req['status'] if cur_req else 'unavailable'!r}",
                )
            cur_signer = container.db.fetchone_in_conn(conn, "SELECT * FROM request_signers WHERE id = ?", (signer["id"],))
            if not cur_signer or cur_signer["status"] in {"signed", "declined"} or cur_signer.get("token_revoked_at"):
                raise HTTPException(status_code=409, detail="Signature was already submitted or link was revoked")

            updated = container.db.execute_in_conn(
                conn,
                """
                UPDATE request_signers
                SET status = 'signed', signed_at = ?, consent_accepted = 1, consent_text_version = ?,
                    consent_at = COALESCE(consent_at, ?), consent_ip = COALESCE(consent_ip, ?),
                    consent_user_agent = COALESCE(consent_user_agent, ?), field_values_json = ?
                WHERE id = ? AND status NOT IN ('signed', 'declined') AND token_revoked_at IS NULL
                """,
                (now, body.consent_text_version, now, ip, ua, json.dumps(validated_values), signer["id"]),
            )
            if updated != 1:
                raise HTTPException(status_code=409, detail="Signature was already submitted")

            # Fifth Audit Item 3: Write signer.signed audit event in the EXACT SAME transaction as the signature!
            container.audit.record(
                org_id=org["id"],
                request_id=req["id"],
                document_id=req["document_id"],
                actor_type="signer",
                actor_id=signer["id"],
                actor_email=signer["email"],
                event_type="signer.signed",
                ip_address=ip,
                user_agent=ua,
                document_sha256=req.get("pinned_document_sha256"),
                payload={"field_count": len(validated_values), "consent_text_version": body.consent_text_version},
                conn=conn,
            )

            all_signers = container.db.fetchall_in_conn(
                conn,
                "SELECT * FROM request_signers WHERE request_id = ? ORDER BY routing_order ASC, created_at ASC",
                (req["id"],),
            )
            remaining = [s for s in all_signers if s["status"] != "signed"]
            if not remaining:
                updated_claim = container.db.execute_in_conn(
                    conn,
                    """
                    UPDATE signature_requests
                    SET finalizing_lease_until = ?, updated_at = ?
                    WHERE id = ? AND status IN ('sent', 'viewed', 'partially_signed')
                      AND (finalizing_lease_until IS NULL OR finalizing_lease_until <= ?)
                    """,
                    (lease_until, now, req["id"], now),
                )
                claimed = updated_claim == 1
            else:
                container.db.execute_in_conn(
                    conn,
                    "UPDATE signature_requests SET status = 'partially_signed', updated_at = ? WHERE id = ? AND status IN ('sent', 'viewed', 'partially_signed')",
                    (now, req["id"]),
                )
                if cur_req["workflow_mode"] == "sequential":
                    active_now = [s for s in remaining if s["status"] in {"invited", "viewed"}]
                    if not active_now:
                        next_order = min(int(s["routing_order"]) for s in remaining)
                        for nxt in remaining:
                            if int(nxt["routing_order"]) == next_order and nxt["status"] == "pending":
                                ob_id = outbox.enqueue_email_in_conn(
                                    container.db,
                                    conn,
                                    org_id=org["id"],
                                    request_id=req["id"],
                                    signer_id=nxt["id"],
                                    recipient_email=nxt["email"],
                                    template_type="invitation",
                                    send_key="initial",
                                    subject_override=cur_req.get("email_subject"),
                                    personal_message=nxt.get("personal_message") or cur_req.get("email_message"),
                                    max_attempts=cfg.email_max_attempts,
                                    retry_window_hours=cfg.email_retry_window_hours,
                                )
                                next_outbox_ids.append(ob_id)

        container.webhooks.dispatch(
            org["id"], "signer.signed", {"request_id": req["id"], "signer_id": signer["id"], "email": signer["email"]}
        )

        next_links: Dict[str, str] = {}
        if not remaining:
            if claimed:
                try:
                    fresh_req = container.db.fetchone("SELECT * FROM signature_requests WHERE id = ?", (req["id"],))
                    assert fresh_req is not None
                    _finalize_completed_request(org, fresh_req)
                except HTTPException as exc:
                    container.db.execute(
                        "UPDATE signature_requests SET finalizing_lease_until = NULL WHERE id = ? AND status != 'completed'",
                        (req["id"],),
                    )
                    if exc.status_code == 400:
                        container.db.execute(
                            "UPDATE request_signers SET status = ?, signed_at = NULL WHERE id = ?",
                            (prev_status, signer["id"]),
                        )
                    raise
                except Exception:
                    container.db.execute(
                        "UPDATE signature_requests SET finalizing_lease_until = NULL WHERE id = ? AND status != 'completed'",
                        (req["id"],),
                    )
                    raise
            else:
                # Another simultaneous signer holds the finalization lease; wait briefly, then read ACTUAL DB status!
                for _ in range(200):
                    cur_row = container.db.fetchone("SELECT status, finalizing_lease_until FROM signature_requests WHERE id = ?", (req["id"],))
                    if cur_row and cur_row["status"] == "completed":
                        break
                    if cur_row and cur_row.get("finalizing_lease_until") is None:
                        break
                    time.sleep(0.025)
        else:
            for ob_id in next_outbox_ids:
                res = outbox.deliver_outbox_row(
                    settings=cfg,
                    db=container.db,
                    audit=container.audit,
                    emailer=container.emailer,
                    outbox_id=ob_id,
                )
                if res and res.get("raw_token"):
                    next_links[res["email"]] = f"{cfg.public_base_url}/sign/{res['raw_token']}"

        # Third Audit Item 6: NEVER report 'completed' unless the database row actually says 'completed'!
        actual_row = container.db.fetchone("SELECT status FROM signature_requests WHERE id = ?", (req["id"],))
        final_status = str(actual_row["status"]) if actual_row else "partially_signed"

        resp: Dict[str, Any] = {"signed": True, "request_status": final_status, "signed_at": now}
        if cfg.env.strip().lower() != "production" and next_links:
            resp["dev_next_signing_links"] = next_links
        return resp

    @app.post("/api/v1/public/sign/{token}/decline", tags=["Public Signer Portal"])
    def decline_public_signature(token: str, body: PublicDeclineBody, request: Request) -> Dict[str, Any]:
        ip, ua = _client_meta(request)
        signer, req, org = _resolve_signing_session(token)
        # Issue 7: Require OTP verification BEFORE decline!
        _require_otp_verified(signer)
        if signer["status"] == "signed":
            raise HTTPException(status_code=409, detail="Cannot decline after signing")

        # Third Audit Item 2: Atomic conditional decline under the shared per-org DB lock!
        now = utc_now_iso()
        with container.db.locked_org_transaction(org["id"]) as conn:
            cur_signer = container.db.fetchone_in_conn(conn, "SELECT * FROM request_signers WHERE id = ?", (signer["id"],))
            if not cur_signer or cur_signer["status"] in {"signed", "declined"} or cur_signer.get("token_revoked_at"):
                raise HTTPException(status_code=409, detail="Cannot decline: signer already signed, declined, or link revoked")
            updated = container.db.execute_in_conn(
                conn,
                """
                UPDATE signature_requests
                SET status = 'declined', updated_at = ?
                WHERE id = ? AND status IN ('sent', 'viewed', 'partially_signed')
                  AND (finalizing_lease_until IS NULL OR finalizing_lease_until <= ?)
                """,
                (now, req["id"], now),
            )
            if updated != 1:
                raise HTTPException(status_code=409, detail="Request is already terminal or currently being finalized")
            container.db.execute_in_conn(
                conn,
                "UPDATE request_signers SET status = 'declined', declined_at = ?, decline_reason = ? WHERE id = ?",
                (now, body.reason, signer["id"]),
            )
            container.db.execute_in_conn(
                conn,
                "UPDATE request_signers SET token_revoked_at = ? WHERE request_id = ? AND status != 'signed'",
                (now, req["id"]),
            )
        container.audit.record(
            org_id=org["id"],
            request_id=req["id"],
            document_id=req["document_id"],
            actor_type="signer",
            actor_id=signer["id"],
            actor_email=signer["email"],
            event_type="signer.declined",
            ip_address=ip,
            user_agent=ua,
            document_sha256=req.get("pinned_document_sha256"),
            payload={"reason": body.reason},
        )
        container.webhooks.dispatch(
            org["id"], "request.declined", {"request_id": req["id"], "signer_email": signer["email"], "reason": body.reason}
        )
        return {"declined": True, "request_status": "declined"}

    @app.get("/api/v1/public/sign/{token}/completed-pdf", tags=["Public Signer Portal"])
    def download_public_completed_pdf(token: str) -> Response:
        signer, req, _ = _resolve_signing_session(token, allow_completion_token=True)
        if req["status"] != "completed" or not req.get("signed_storage_key"):
            raise HTTPException(status_code=409, detail="Completed signed PDF is not yet available")
        pdf_bytes = container.storage.get_decrypted(req["signed_storage_key"])
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={
                "X-Content-SHA256": req["signed_document_sha256"] or sha256_bytes(pdf_bytes),
                "Content-Disposition": f'attachment; filename="{req["id"]}_signed.pdf"',
            },
        )

    @app.get("/api/v1/public/sign/{token}/audit-certificate", tags=["Public Signer Portal"])
    def download_public_audit_certificate(token: str) -> Response:
        signer, req, _ = _resolve_signing_session(token, allow_completion_token=True)
        if req["status"] != "completed" or not req.get("audit_cert_storage_key"):
            raise HTTPException(status_code=409, detail="Audit certificate is not yet available")
        cert_bytes = container.storage.get_decrypted(req["audit_cert_storage_key"])
        return Response(
            content=cert_bytes,
            media_type="application/pdf",
            headers={
                "X-Content-SHA256": req["audit_certificate_sha256"] or sha256_bytes(cert_bytes),
                "Content-Disposition": f'attachment; filename="{req["id"]}_audit_certificate.pdf"',
            },
        )

    # =========================================================================
    # OPTIONAL SINGLE-APP REACT SPA HOSTING (Azure App Service / Single Container)
    # =========================================================================

    static_root = cfg.static_dir or (Path(__file__).resolve().parent.parent / "static")
    if static_root.is_dir() and (static_root / "index.html").is_file():
        # Ensure .mjs (e.g., PDF.js worker) is ALWAYS served as JavaScript, even on Windows where
        # mimetypes.init() reads HKCR\.mjs -> text/plain from the registry!
        mimetypes.init()
        mimetypes.add_type("text/javascript", ".mjs", strict=True)
        mimetypes.add_type("text/javascript", ".js", strict=True)

        class _SafeStaticFiles(StaticFiles):
            async def get_response(self, path: str, scope: Any) -> Response:
                resp = await super().get_response(path, scope)
                if path.lower().endswith(".mjs"):
                    resp.headers["content-type"] = "text/javascript; charset=utf-8"
                return resp

        assets_dir = static_root / "assets"
        if assets_dir.is_dir():
            app.mount("/assets", _SafeStaticFiles(directory=str(assets_dir)), name="assets")

        @app.get("/{full_path:path}", include_in_schema=False)
        def serve_spa(full_path: str) -> Response:
            if full_path.startswith("api/"):
                raise HTTPException(status_code=404, detail="API endpoint not found")
            candidate = (static_root / full_path).resolve()
            try:
                candidate.relative_to(static_root.resolve())
                if full_path and candidate.is_file():
                    return FileResponse(str(candidate))
            except ValueError:
                pass
            return FileResponse(str(static_root / "index.html"))

    return app


if os.getenv("ESIGN_SKIP_DEFAULT_APP") != "1":
    app = create_app()
