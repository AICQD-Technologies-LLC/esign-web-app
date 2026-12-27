"""Pluggable email notification service (SMTP, transactional API, console outbox) with
HTML escaping, delivery tracking, and strict OTP redaction in persisted records.
"""

from __future__ import annotations

import html
import json
import re
import smtplib
import uuid
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Any, Dict, Optional

import requests

from .config import Settings
from .database import Database, utc_now_iso
from .security import redact_signing_links

_HEX_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")

DEFAULT_TEMPLATES: Dict[str, Dict[str, str]] = {
    "invitation": {
        "subject": "Signature requested: {title}",
        "body": (
            "Hello {signer_name},\n\n"
            "{org_name} has requested your electronic signature on \"{title}\".\n"
            "{personal_message}\n\n"
            "Review and sign securely (no account required):\n{signing_url}\n\n"
            "This link expires on {expires_at}.\n\n{footer}"
        ),
    },
    "reminder": {
        "subject": "Reminder: Signature needed for {title}",
        "body": (
            "Hello {signer_name},\n\n"
            "This is a friendly reminder to review and sign \"{title}\" from {org_name}.\n"
            "{personal_message}\n\n"
            "Use this updated secure signing link (previous links have been superseded):\n{signing_url}\n\n{footer}"
        ),
    },
    "otp": {
        "subject": "Your verification code for {title}",
        "body": (
            "Hello {signer_name},\n\n"
            "Your one-time verification code to access \"{title}\" is:\n\n"
            "    {otp_code}\n\n"
            "This code expires in 10 minutes. Never share it with anyone.\n\n{footer}"
        ),
    },
    "completed": {
        "subject": "Completed: {title}",
        "body": (
            "Hello {signer_name},\n\n"
            "All signers have completed \"{title}\". You may download the completed PDF "
            "and audit certificate without an account using your secure download link:\n{signing_url}\n\n{footer}"
        ),
    },
    "expired": {
        "subject": "Expired: {title}",
        "body": (
            "Hello {signer_name},\n\n"
            "The signature request for \"{title}\" from {org_name} has expired.\n\n{footer}"
        ),
    },
    "canceled": {
        "subject": "Canceled: {title}",
        "body": (
            "Hello {signer_name},\n\n"
            "The signature request for \"{title}\" was canceled by {org_name}.\n"
            "Reason: {personal_message}\n\n{footer}"
        ),
    },
}


class EmailService:
    """Delivers branded, HTML-escaped emails and logs sanitized delivery records."""

    def __init__(self, settings: Settings, db: Database) -> None:
        self.settings = settings
        self.db = db

    def render_html(self, org: Dict[str, Any], text_body: str) -> str:
        """Render safe HTML email body with strict HTML escaping of org and body content."""
        raw_color = str(org.get("brand_color") or "#0F4C81").strip()
        safe_color = raw_color if _HEX_COLOR_RE.match(raw_color) else "#0F4C81"
        safe_org_name = html.escape(str(org.get("name") or "Open E-Sign"), quote=True)
        safe_body = html.escape(text_body, quote=True)
        return (
            "<div style='font-family:Arial,sans-serif;max-width:600px;margin:0 auto;"
            "border:1px solid #e5e7eb;border-radius:8px;overflow:hidden'>"
            f"<div style='background:{safe_color};color:#fff;padding:16px 24px;font-weight:700;font-size:18px'>"
            f"{safe_org_name}</div>"
            f"<div style='padding:24px;color:#111827;white-space:pre-line;line-height:1.6'>{safe_body}</div>"
            "</div>"
        )

    def _render(
        self,
        org: Dict[str, Any],
        template_type: str,
        context: Dict[str, Any],
        override_subject: Optional[str] = None,
    ) -> tuple[str, str]:
        custom_templates = json.loads(org.get("email_templates_json") or "{}")
        tpl = custom_templates.get(template_type) or DEFAULT_TEMPLATES.get(template_type, DEFAULT_TEMPLATES["invitation"])
        merged = {
            "org_name": org.get("name", "Example Organization"),
            "footer": org.get("email_footer", "Sent securely via Open E-Sign"),
            "personal_message": "",
            "expires_at": "N/A",
            "signing_url": "",
            "otp_code": "",
            "title": "Document",
            "signer_name": "Recipient",
        }
        merged.update({k: ("" if v is None else str(v)) for k, v in context.items()})
        subject = override_subject or tpl["subject"].format(**merged)
        body = tpl["body"].format(**merged)
        return subject, body

    def send_email(
        self,
        *,
        org: Dict[str, Any],
        to_email: str,
        template_type: str,
        context: Dict[str, Any],
        request_id: Optional[str] = None,
        signer_id: Optional[str] = None,
        override_subject: Optional[str] = None,
    ) -> Dict[str, Any]:
        delivery_id = f"eml_{uuid.uuid4().hex[:16]}"
        created_at = utc_now_iso()
        subject, text_body = self._render(org, template_type, context, override_subject=override_subject)
        html_body = self.render_html(org, text_body)

        status = "sent"
        error_msg: Optional[str] = None
        sent_at: Optional[str] = utc_now_iso()
        provider = self.settings.email_provider

        try:
            if provider == "smtp" and self.settings.smtp_host:
                msg = MIMEMultipart("alternative")
                msg["Subject"] = subject
                msg["From"] = f"{self.settings.email_from_name} <{self.settings.email_from}>"
                msg["To"] = to_email
                msg.attach(MIMEText(text_body, "plain", "utf-8"))
                msg.attach(MIMEText(html_body, "html", "utf-8"))
                with smtplib.SMTP(self.settings.smtp_host, self.settings.smtp_port, timeout=15) as server:
                    if self.settings.smtp_use_tls:
                        server.starttls()
                    if self.settings.smtp_username:
                        server.login(self.settings.smtp_username, self.settings.smtp_password)
                    server.sendmail(self.settings.email_from, [to_email], msg.as_string())
            elif provider == "webhook_api" and self.settings.email_api_url:
                headers = {"Content-Type": "application/json"}
                if self.settings.email_api_key:
                    headers["Authorization"] = f"Bearer {self.settings.email_api_key}"
                resp = requests.post(
                    self.settings.email_api_url,
                    headers=headers,
                    json={
                        "from": f"{self.settings.email_from_name} <{self.settings.email_from}>",
                        "to": [to_email],
                        "subject": subject,
                        "text": text_body,
                        "html": html_body,
                    },
                    timeout=15,
                )
                if resp.status_code >= 400:
                    raise RuntimeError(f"Email API returned HTTP {resp.status_code}: {resp.text[:200]}")
            else:
                provider = "console"
        except Exception as exc:
            status = "failed"
            error_msg = str(exc)[:500]
            sent_at = None

        # NEVER persist signing/completion tokens OR OTP codes in email_deliveries (subject or body_preview)!
        signing_url = str(context.get("signing_url") or "")
        stored_subject = redact_signing_links(subject, signing_url=signing_url)
        stored_preview = redact_signing_links(text_body, signing_url=signing_url)[:400]
        if template_type == "otp":
            otp_val = str(context.get("otp_code") or "")
            if otp_val:
                stored_subject = stored_subject.replace(otp_val, "[REDACTED]")
                stored_preview = stored_preview.replace(otp_val, "[REDACTED]")
            stored_subject = re.sub(r"\b\d{6}\b", "[REDACTED]", stored_subject)
            stored_preview = re.sub(r"\b\d{6}\b", "[REDACTED]", stored_preview)

        self.db.execute(
            """
            INSERT INTO email_deliveries (
                id, org_id, request_id, signer_id, recipient_email, template_type,
                subject, body_preview, provider, status, error_message, created_at, sent_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                delivery_id,
                org["id"],
                request_id,
                signer_id,
                to_email,
                template_type,
                stored_subject,
                stored_preview,
                provider,
                status,
                error_msg,
                created_at,
                sent_at,
            ),
        )
        return {
            "id": delivery_id,
            "recipient_email": to_email,
            "template_type": template_type,
            "subject": stored_subject,
            "status": status,
            "error_message": error_msg,
            "sent_at": sent_at,
        }
