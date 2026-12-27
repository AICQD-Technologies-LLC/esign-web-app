"""Pydantic v2 request/response schemas for Open E-Sign REST API."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field, field_validator

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class LoginRequest(BaseModel):
    email: str
    password: str
    totp_code: Optional[str] = None


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(min_length=1)
    new_password: str = Field(min_length=12, max_length=256)


class RegisterUserRequest(BaseModel):
    email: str
    full_name: str = Field(min_length=1)
    password: str = Field(min_length=12)
    role: Literal["owner", "admin", "member", "viewer"] = "member"
    locale: Literal["en", "zh-CN"] = "en"

    @field_validator("email")
    @classmethod
    def check_email(cls, v: str) -> str:
        c = v.strip().lower()
        if not EMAIL_RE.match(c):
            raise ValueError("Invalid email address")
        return c


class MFAVerifyRequest(BaseModel):
    code: str = Field(min_length=6, max_length=8)


class ApiKeyCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    scopes: Optional[List[str]] = None


class SignatureFieldModel(BaseModel):
    field_id: str = Field(min_length=1)
    field_type: Literal["signature", "initials", "name", "date", "checkbox", "text"]
    page: int = Field(ge=1)
    x: float = Field(ge=0)
    y: float = Field(ge=0)
    width: float = Field(gt=0)
    height: float = Field(gt=0)
    signer_role: Optional[str] = None
    signer_id: Optional[str] = None
    label: Optional[str] = None
    required: bool = True
    confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    source: Optional[str] = "user"


class ConfigureFieldsRequest(BaseModel):
    fields: List[SignatureFieldModel] = Field(min_length=1)
    replace_existing: bool = True
    confirmation_token: Optional[str] = None


class SignerInputModel(BaseModel):
    signer_id: Optional[str] = None
    name: str = Field(min_length=1)
    email: str
    role: str = "signer"
    routing_order: int = Field(default=1, ge=1)
    message: Optional[str] = None
    require_otp: Optional[bool] = None

    @field_validator("email")
    @classmethod
    def check_email(cls, v: str) -> str:
        c = v.strip().lower()
        if not EMAIL_RE.match(c):
            raise ValueError("Invalid email address")
        return c


class ReminderPolicyModel(BaseModel):
    enabled: bool = True
    first_reminder_days: int = Field(default=3, ge=1, le=90)
    repeat_interval_days: int = Field(default=3, ge=1, le=90)
    max_reminders: int = Field(default=3, ge=0, le=10)


class CreateSignatureRequestBody(BaseModel):
    document_id: Optional[str] = None
    template_id: Optional[str] = None
    title: str = Field(min_length=1)
    workflow_mode: Literal["sequential", "parallel"] = "sequential"
    signers: Optional[List[SignerInputModel]] = None
    fields: Optional[List[SignatureFieldModel]] = None
    email_subject: Optional[str] = None
    email_message: Optional[str] = None
    reminder_policy: Optional[ReminderPolicyModel] = None
    expires_at: Optional[str] = None
    metadata: Optional[Dict[str, Any]] = None


class UpdateDraftRequestBody(BaseModel):
    title: Optional[str] = None
    workflow_mode: Optional[Literal["sequential", "parallel"]] = None
    fields: Optional[List[SignatureFieldModel]] = None
    email_subject: Optional[str] = None
    email_message: Optional[str] = None
    reminder_policy: Optional[ReminderPolicyModel] = None
    expires_at: Optional[str] = None


class AddSignersBody(BaseModel):
    workflow_mode: Literal["sequential", "parallel"] = "sequential"
    signers: List[SignerInputModel] = Field(min_length=1)
    confirmation_token: Optional[str] = None


class SendRequestBody(BaseModel):
    email_subject: Optional[str] = None
    email_message: Optional[str] = None
    personalized_messages: Optional[Dict[str, str]] = None
    confirmation_token: Optional[str] = None


class SendReminderBody(BaseModel):
    signer_ids: Optional[List[str]] = None
    message: Optional[str] = None
    only_pending: bool = True
    confirmation_token: Optional[str] = None


class CancelRequestBody(BaseModel):
    reason: Optional[str] = None
    notify_signers: bool = True
    confirmation_token: Optional[str] = None


class CreateApprovalBody(BaseModel):
    action: Literal[
        "send_signature_request",
        "send_reminder",
        "cancel_signature_request",
        "add_signers",
        "configure_signature_fields",
    ]
    request_id: str = Field(min_length=1)
    payload: Dict[str, Any] = Field(default_factory=dict)


class CreateTemplateBody(BaseModel):
    name: str = Field(min_length=1)
    description: str = ""
    document_id: str
    default_workflow_mode: Literal["sequential", "parallel"] = "sequential"
    roles: List[str] = Field(min_length=1)
    fields: List[SignatureFieldModel] = Field(min_length=1)
    default_reminder_policy: Optional[ReminderPolicyModel] = None
    default_expiration_days: int = Field(default=14, ge=1, le=365)


class AnalyzeDocumentBody(BaseModel):
    field_types: Optional[List[str]] = None
    include_acroform: bool = True
    include_text_anchors: bool = True
    model_provider: Optional[str] = None


class OrgSettingsUpdateBody(BaseModel):
    name: Optional[str] = None
    brand_color: Optional[str] = None
    logo_url: Optional[str] = None
    email_footer: Optional[str] = None
    email_templates: Optional[Dict[str, Dict[str, str]]] = None
    retention_days: Optional[int] = Field(default=None, ge=1, le=36500)
    auto_delete_expired: Optional[bool] = None


class WebhookCreateBody(BaseModel):
    url: str
    events: List[str] = Field(default_factory=lambda: ["*"])


class PublicOTPVerifyBody(BaseModel):
    code: str = Field(min_length=6, max_length=8)


class PublicConsentBody(BaseModel):
    accepted: bool
    consent_text_version: str = "esign-ueta-v1.0"


class PublicSubmitSignatureBody(BaseModel):
    consent_accepted: bool
    consent_text_version: str = "esign-ueta-v1.0"
    field_values: Dict[str, Any]


class PublicDeclineBody(BaseModel):
    reason: str = Field(min_length=1, max_length=1000)
