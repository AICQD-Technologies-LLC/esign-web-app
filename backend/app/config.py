"""Configuration settings for Open E-Sign Web Application."""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import List
from urllib.parse import urlparse

_BUILTIN_SECRET_DEFAULT = "dev-only-change-me-in-production-32bytes!"
_BUILTIN_STORAGE_DEFAULT = "dev-only-storage-key-change-me-32bytes!!"
_WEAK_DB_PASSWORDS = {"", "postgres", "password", "admin", "esign", "esign", "secret"}


def _parse_bool(raw: str | None, default: bool = False) -> bool:
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _is_insecure_secret(value: str | None, *, builtins: set[str]) -> bool:
    if not value:
        return True
    cleaned = value.strip()
    if len(cleaned) < 32:
        return True
    if cleaned in builtins:
        return True
    if "CHANGE_ME" in cleaned.upper():
        return True
    return False


@dataclass
class Settings:
    env: str = "development"
    app_name: str = "Open E-Sign"
    public_base_url: str = "https://sign.example.com"
    cors_origins: List[str] = field(default_factory=lambda: ["http://localhost:5173", "https://sign.example.com"])
    database_url: str = "sqlite:///./data/esign.db"
    secret_key: str = _BUILTIN_SECRET_DEFAULT
    storage_encryption_key: str = _BUILTIN_STORAGE_DEFAULT
    access_token_minutes: int = 60
    signing_link_ttl_days: int = 14
    storage_backend: str = "local"
    local_storage_dir: Path = Path("./data/storage")
    s3_endpoint_url: str | None = None
    s3_bucket: str = "esign-docs"
    s3_region: str = "us-east-1"
    s3_access_key: str | None = None
    s3_secret_key: str | None = None
    redis_url: str | None = None
    email_provider: str = "console"
    email_from: str = "no-reply@sign.example.com"
    email_from_name: str = "Open E-Sign"
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_use_tls: bool = True
    email_api_url: str = ""
    email_api_key: str = ""
    max_upload_mb: int = 25
    rate_limit_per_minute: int = 120
    login_rate_limit_per_minute: int = 5
    resend_rate_limit_per_minute: int = 10
    idempotency_lease_seconds: int = 30
    finalization_lease_seconds: int = 30
    email_outbox_lease_seconds: int = 60
    email_max_attempts: int = 5
    email_retry_window_hours: int = 24
    trusted_proxies: List[str] = field(default_factory=list)
    allow_private_webhooks: bool = False
    clamav_host: str | None = None
    clamav_port: int = 3310
    default_retention_days: int = 2555
    # Demo seeding is OPT-IN (off by default) and strictly prohibited in production.
    seed_demo: bool = False
    org_name: str = "Example Organization"
    admin_email: str | None = None
    admin_password: str | None = None
    admin_name: str = "Organization Owner"
    static_dir: Path | None = None

    def validate_trusted_proxies(self) -> None:
        """Reject wildcard or overly broad trusted proxy configurations."""
        for entry in self.trusted_proxies:
            cleaned = (entry or "").strip()
            if not cleaned:
                continue
            if cleaned.lower() in {"*", "all", "any"}:
                raise ValueError("Wildcard trusted_proxies entry is forbidden; configure explicit proxy IPs or CIDRs.")
            try:
                net = ipaddress.ip_network(cleaned, strict=False)
            except ValueError as exc:
                raise ValueError(f"Invalid trusted_proxies entry {cleaned!r}: must be a valid IP or CIDR.") from exc
            if net.prefixlen == 0:
                raise ValueError(f"Overly broad trusted_proxies CIDR {cleaned!r} (trusting all addresses) is forbidden.")

    def validate_production_security(self) -> None:
        """Fail closed at startup if production configuration is insecure."""
        self.validate_trusted_proxies()
        if self.env.strip().lower() != "production":
            return
        if self.seed_demo:
            raise RuntimeError("Refusing to start in production with ESIGN_SEED_DEMO enabled.")
        if _is_insecure_secret(self.secret_key, builtins={_BUILTIN_SECRET_DEFAULT}):
            raise RuntimeError(
                "Insecure ESIGN_SECRET_KEY in production: must be >= 32 characters and not a default or CHANGE_ME value."
            )
        if _is_insecure_secret(self.storage_encryption_key, builtins={_BUILTIN_STORAGE_DEFAULT}):
            raise RuntimeError(
                "Insecure ESIGN_STORAGE_ENCRYPTION_KEY in production: must be >= 32 characters and not a default or CHANGE_ME value."
            )
        on_azure = bool(os.getenv("WEBSITE_SITE_NAME") or os.getenv("WEBSITE_INSTANCE_ID"))
        if self.database_url.startswith(("postgresql://", "postgres://")):
            parsed = urlparse(self.database_url)
            pw = parsed.password or ""
            if _is_insecure_secret(pw, builtins=_WEAK_DB_PASSWORDS):
                raise RuntimeError(
                    "Insecure PostgreSQL password in DATABASE_URL for production: must be >= 32 characters and not a default or CHANGE_ME value."
                )
        elif self.database_url.startswith("sqlite"):
            on_home_share = "/home/" in self.database_url.lower()
            if on_azure or on_home_share:
                raise RuntimeError(
                    "Refusing to start in production with SQLite on Azure App Service or the /home network share "
                    "(SQLite WAL/file locking is unsafe on SMB/CIFS shares). Configure PostgreSQL via DATABASE_URL "
                    "(e.g., Azure Database for PostgreSQL Flexible Server)."
                )
        if on_azure and self.storage_backend == "local":
            storage_posix = self.local_storage_dir.as_posix()
            if not (storage_posix == "/home" or storage_posix.startswith("/home/")):
                raise RuntimeError(
                    f"Refusing to start in production on Azure App Service with local storage outside /home "
                    f"(got {storage_posix!r}). Azure's /tmp app directory is ephemeral; set ESIGN_LOCAL_STORAGE_DIR "
                    f"to a persistent path under /home (e.g., /home/site/esign-data/storage) or use ESIGN_STORAGE_BACKEND=s3."
                )

    @classmethod
    def from_env(cls) -> "Settings":
        cors_raw = os.getenv("ESIGN_CORS_ORIGINS", "http://localhost:5173,https://sign.example.com")
        proxies_raw = os.getenv("ESIGN_TRUSTED_PROXIES", "")
        return cls(
            env=os.getenv("ESIGN_ENV", "development"),
            app_name=os.getenv("ESIGN_APP_NAME", "Open E-Sign"),
            public_base_url=os.getenv("ESIGN_PUBLIC_BASE_URL", "https://sign.example.com").rstrip("/"),
            cors_origins=[x.strip() for x in cors_raw.split(",") if x.strip()],
            database_url=os.getenv("DATABASE_URL", "sqlite:///./data/esign.db"),
            secret_key=os.getenv("ESIGN_SECRET_KEY", _BUILTIN_SECRET_DEFAULT),
            storage_encryption_key=os.getenv("ESIGN_STORAGE_ENCRYPTION_KEY", _BUILTIN_STORAGE_DEFAULT),
            access_token_minutes=int(os.getenv("ESIGN_ACCESS_TOKEN_MINUTES", "60")),
            signing_link_ttl_days=int(os.getenv("ESIGN_SIGNING_LINK_TTL_DAYS", "14")),
            storage_backend=os.getenv("ESIGN_STORAGE_BACKEND", "local").lower(),
            local_storage_dir=Path(os.getenv("ESIGN_LOCAL_STORAGE_DIR", "./data/storage")),
            s3_endpoint_url=os.getenv("ESIGN_S3_ENDPOINT_URL") or None,
            s3_bucket=os.getenv("ESIGN_S3_BUCKET", "esign-docs"),
            s3_region=os.getenv("ESIGN_S3_REGION", "us-east-1"),
            s3_access_key=os.getenv("ESIGN_S3_ACCESS_KEY") or None,
            s3_secret_key=os.getenv("ESIGN_S3_SECRET_KEY") or None,
            redis_url=os.getenv("REDIS_URL") or None,
            email_provider=os.getenv("ESIGN_EMAIL_PROVIDER", "console").lower(),
            email_from=os.getenv("ESIGN_EMAIL_FROM", "no-reply@sign.example.com"),
            email_from_name=os.getenv("ESIGN_EMAIL_FROM_NAME", "Open E-Sign"),
            smtp_host=os.getenv("ESIGN_SMTP_HOST", ""),
            smtp_port=int(os.getenv("ESIGN_SMTP_PORT", "587")),
            smtp_username=os.getenv("ESIGN_SMTP_USERNAME", ""),
            smtp_password=os.getenv("ESIGN_SMTP_PASSWORD", ""),
            smtp_use_tls=_parse_bool(os.getenv("ESIGN_SMTP_USE_TLS"), True),
            email_api_url=os.getenv("ESIGN_EMAIL_API_URL", ""),
            email_api_key=os.getenv("ESIGN_EMAIL_API_KEY", ""),
            max_upload_mb=int(os.getenv("ESIGN_MAX_UPLOAD_MB", "25")),
            rate_limit_per_minute=int(os.getenv("ESIGN_RATE_LIMIT_PER_MINUTE", "120")),
            login_rate_limit_per_minute=int(os.getenv("ESIGN_LOGIN_RATE_LIMIT_PER_MINUTE", "5")),
            resend_rate_limit_per_minute=int(os.getenv("ESIGN_RESEND_RATE_LIMIT_PER_MINUTE", "10")),
            idempotency_lease_seconds=int(os.getenv("ESIGN_IDEMPOTENCY_LEASE_SECONDS", "30")),
            finalization_lease_seconds=int(os.getenv("ESIGN_FINALIZATION_LEASE_SECONDS", "30")),
            email_outbox_lease_seconds=int(os.getenv("ESIGN_EMAIL_OUTBOX_LEASE_SECONDS", "60")),
            email_max_attempts=int(os.getenv("ESIGN_EMAIL_MAX_ATTEMPTS", "5")),
            email_retry_window_hours=int(os.getenv("ESIGN_EMAIL_RETRY_WINDOW_HOURS", "24")),
            trusted_proxies=[x.strip() for x in proxies_raw.split(",") if x.strip()],
            allow_private_webhooks=_parse_bool(os.getenv("ESIGN_ALLOW_PRIVATE_WEBHOOKS"), False),
            clamav_host=os.getenv("ESIGN_CLAMAV_HOST") or None,
            clamav_port=int(os.getenv("ESIGN_CLAMAV_PORT", "3310")),
            default_retention_days=int(os.getenv("ESIGN_DEFAULT_RETENTION_DAYS", "2555")),
            seed_demo=_parse_bool(os.getenv("ESIGN_SEED_DEMO"), default=False),
            org_name=os.getenv("ESIGN_ORG_NAME", "Example Organization"),
            admin_email=os.getenv("ESIGN_ADMIN_EMAIL") or None,
            admin_password=os.getenv("ESIGN_ADMIN_PASSWORD") or None,
            admin_name=os.getenv("ESIGN_ADMIN_NAME", "Organization Owner"),
            static_dir=Path(os.getenv("ESIGN_STATIC_DIR")) if os.getenv("ESIGN_STATIC_DIR") else None,
        )
