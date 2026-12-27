"""Security primitives: passwords, JWT/HMAC auth, RFC 6238 TOTP MFA, RBAC, rate limiting,
trusted proxy IP extraction, webhook SSRF validation, signature validation, and encryption.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import io
import ipaddress
import json
import re
import secrets
import socket
import struct
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Any, Deque, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import urlparse

from PIL import Image

# Known demo accounts whose default passwords must NEVER survive into production.
KNOWN_DEMO_DEFAULTS: List[Tuple[str, str]] = [
    ("admin@demo.example.com", "DemoAdmin!2026"),
    ("member@demo.example.com", "DemoMember!2026"),
    ("viewer@demo.example.com", "DemoViewer!2026"),
    ("admin@demo.example.com", "DemoAdmin!2026"),
    ("member@demo.example.com", "DemoMember!2026"),
    ("viewer@demo.example.com", "DemoViewer!2026"),
]

MAX_SIGNATURE_IMAGE_BYTES = 2 * 1024 * 1024  # 2 MB


# --- Password Hashing (PBKDF2-HMAC-SHA256) ---


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    iterations = 260_000
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        scheme, iter_s, salt_b64, dk_b64 = stored_hash.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, int(iter_s))
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


# --- Secure Random Tokens & Hashing ---


def generate_secure_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json_sha256(payload: Any) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


# --- Minimal Signed JWT (HS256, zero external deps) ---


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode((encoded + padding).encode("ascii"))


def create_access_token(payload: Dict[str, Any], secret: str, ttl_minutes: int = 60) -> Tuple[str, str, int]:
    now = int(time.time())
    exp = now + ttl_minutes * 60
    jti = secrets.token_hex(16)
    header = {"alg": "HS256", "typ": "JWT"}
    body = dict(payload)
    body.update({"iat": now, "exp": exp, "jti": jti})
    signing_input = (
        f"{_b64url_encode(json.dumps(header, separators=(',', ':')).encode())}."
        f"{_b64url_encode(json.dumps(body, separators=(',', ':')).encode())}"
    )
    sig = hmac.new(secret.encode("utf-8"), signing_input.encode("ascii"), hashlib.sha256).digest()
    return f"{signing_input}.{_b64url_encode(sig)}", jti, exp


def decode_access_token(token: str, secret: str) -> Optional[Dict[str, Any]]:
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
        expected_sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
        provided_sig = _b64url_decode(parts[2])
        if not hmac.compare_digest(expected_sig, provided_sig):
            return None
        payload = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        return payload
    except Exception:
        return None


# --- RFC 6238 TOTP MFA (Authenticator App Compatible, zero external deps) ---


def generate_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _totp_at(secret_b32: str, counter: int, digits: int = 6) -> str:
    padded = secret_b32.upper() + "=" * (-len(secret_b32) % 8)
    key = base64.b32decode(padded.encode("ascii"))
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code_int).zfill(digits)


def generate_totp_code(secret_b32: str, *, timestamp: Optional[int] = None, step: int = 30) -> str:
    ts = int(time.time()) if timestamp is None else timestamp
    return _totp_at(secret_b32, ts // step)


def verify_totp_code(secret_b32: str, code: str, *, window: int = 1, step: int = 30) -> bool:
    cleaned = (code or "").strip().replace(" ", "")
    if not cleaned.isdigit() or len(cleaned) != 6:
        return False
    counter = int(time.time()) // step
    for offset in range(-window, window + 1):
        if hmac.compare_digest(_totp_at(secret_b32, counter + offset), cleaned):
            return True
    return False


def build_otpauth_uri(secret_b32: str, email: str, issuer: str = "Open E-Sign") -> str:
    from urllib.parse import quote

    return f"otpauth://totp/{quote(issuer)}:{quote(email)}?secret={secret_b32}&issuer={quote(issuer)}&digits=6&period=30"


# --- Signing Link Redaction & Future Date Validation (Third Audit Items 1 & 5) ---

_SIGN_LINK_TOKEN_RE = re.compile(r"(/sign/)[A-Za-z0-9_\-]{8,}")


def redact_signing_links(text: str, *, signing_url: str = "") -> str:
    """Redact all live /sign/<token> signing or completion tokens before persisting or returning text."""
    out = _SIGN_LINK_TOKEN_RE.sub(r"\1[REDACTED]", text or "")
    if signing_url:
        marker = "/sign/"
        idx = signing_url.rfind(marker)
        if idx != -1:
            raw_tok = signing_url[idx + len(marker) :].split("?", 1)[0].split("#", 1)[0].strip("/")
            if raw_tok and len(raw_tok) >= 6:
                out = out.replace(raw_tok, "[REDACTED]")
    return out


def validate_future_tz_iso(value: Optional[str]) -> Optional[str]:
    """Validate expires_at is a real ISO-8601 datetime with explicit timezone strictly in the future."""
    if value is None:
        return None
    cleaned = str(value).strip()
    if not cleaned:
        raise ValueError("expires_at must be a non-empty ISO-8601 timestamp with timezone (e.g. 2027-01-15T00:00:00Z).")
    # Require explicit time component + timezone (Z or +/-HH:MM)
    if "T" not in cleaned and "t" not in cleaned and " " not in cleaned:
        raise ValueError("expires_at must include a time and timezone offset (e.g. 2027-01-15T00:00:00Z).")
    normalized = cleaned[:-1] + "+00:00" if cleaned.endswith(("Z", "z")) else cleaned
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ValueError(f"Invalid expires_at date/time {value!r}: {exc}") from exc
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError(f"expires_at {value!r} must include a timezone offset (e.g. Z or +00:00).")
    dt_utc = dt.astimezone(timezone.utc)
    if dt_utc <= datetime.now(timezone.utc):
        raise ValueError(f"expires_at {value!r} must be strictly in the future.")
    return dt_utc.strftime("%Y-%m-%dT%H:%M:%SZ")


# --- Trusted Proxy Client IP Extraction (Issue 13 & Third Audit Item 7) ---


def _strip_ip_port(raw: str) -> str:
    """Strip :port from IPv4:port or [IPv6]:port entries while preserving bare IPv4 and IPv6 addresses."""
    s = (raw or "").strip().strip('"').strip("'")
    if not s:
        return s
    # Bracketed IPv6: [2001:db8::1]:44321 or [2001:db8::1]
    if s.startswith("["):
        end = s.find("]")
        if end != -1:
            return s[1:end]
        return s
    # IPv4:port (exactly one colon and numeric port)
    if s.count(":") == 1:
        host, port = s.rsplit(":", 1)
        if port.isdigit():
            return host
    return s


def _ip_matches_trusted(peer_ip: str, trusted_entries: Iterable[str]) -> bool:
    try:
        addr = ipaddress.ip_address(_strip_ip_port(peer_ip))
    except ValueError:
        return False
    for entry in trusted_entries:
        cleaned = entry.strip()
        if not cleaned:
            continue
        try:
            if "/" in cleaned:
                if addr in ipaddress.ip_network(cleaned, strict=False):
                    return True
            else:
                if addr == ipaddress.ip_address(cleaned):
                    return True
        except ValueError:
            continue
    return False


def extract_client_ip(remote_host: str, xff_header: Optional[str], trusted_proxies: Iterable[str]) -> str:
    """Trust X-Forwarded-For ONLY when the immediate TCP peer is a configured trusted proxy.

    Strips ports from IPv4:port and [IPv6]:port hops BEFORE trust checks, rate limiting, and audit logs.
    """
    peer = _strip_ip_port(remote_host or "unknown") or "unknown"
    trusted = list(trusted_proxies)
    if not trusted or not xff_header or not _ip_matches_trusted(peer, trusted):
        return peer
    # Walk XFF from right to left, stopping at the first non-trusted hop.
    hops = [_strip_ip_port(h) for h in xff_header.split(",") if _strip_ip_port(h)]
    for hop in reversed(hops):
        if not _ip_matches_trusted(hop, trusted):
            return hop
    return hops[0] if hops else peer


# --- Webhook SSRF Protection (Issue 14) ---


def _is_non_public_ip(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str)
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_webhook_url(url: str, *, allow_private: bool = False) -> str:
    parsed = urlparse((url or "").strip())
    if parsed.scheme not in {"https", "http"}:
        raise ValueError("Webhook URL must use https://")
    if parsed.scheme != "https" and not allow_private:
        raise ValueError("Webhook URL must use https://")
    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise ValueError("Webhook URL is missing hostname")
    if not allow_private:
        if hostname in {"localhost", "localhost.localdomain", "metadata.google.internal"} or hostname.endswith(".local"):
            raise ValueError(f"Blocked internal webhook hostname: {hostname}")
        try:
            ip = ipaddress.ip_address(hostname)
            if _is_non_public_ip(str(ip)):
                raise ValueError(f"Blocked non-public webhook IP: {hostname}")
        except ValueError as exc:
            if "Blocked non-public" in str(exc):
                raise
            # Hostname -> resolve DNS and verify all IPs are public
            try:
                infos = socket.getaddrinfo(hostname, parsed.port or 443, type=socket.SOCK_STREAM)
            except socket.gaierror as gexc:
                raise ValueError(f"Unable to resolve webhook hostname: {hostname}") from gexc
            for info in infos:
                ip_str = info[4][0]
                if _is_non_public_ip(ip_str):
                    raise ValueError(f"Webhook hostname resolves to non-public IP: {ip_str}")
    return parsed.geturl()


# --- Signature Field Value Validation (Issue 8) ---


def validate_field_value(field_type: str, value: Any, *, required: bool, label: str) -> Any:
    """Validate signer field values BEFORE marking a signer signed or stamping PDFs."""
    if value is None:
        if required:
            raise ValueError(f"Required field missing: {label}")
        return None

    if field_type in {"signature", "initials"}:
        if isinstance(value, str):
            cleaned = value.strip()
            if not cleaned:
                if required:
                    raise ValueError(f"Signature text cannot be empty for field: {label}")
                return None
            return {"mode": "type", "text": cleaned[:120]}
        if not isinstance(value, dict):
            raise ValueError(f"Invalid signature value for field: {label}")
        mode = str(value.get("mode", "")).lower()
        if mode == "type":
            txt = str(value.get("text") or "").strip()
            if not txt:
                raise ValueError(f"Typed signature cannot be empty for field: {label}")
            return {"mode": "type", "text": txt[:120]}
        if mode in {"draw", "upload"}:
            data_url = str(value.get("image_data_url") or "").strip()
            if not data_url.startswith("data:image/"):
                raise ValueError(f"Signature image must be a valid image data URL for field: {label}")
            header, sep, b64_part = data_url.partition(",")
            if not sep or not b64_part or ";base64" not in header.lower():
                raise ValueError(f"Signature image must be base64-encoded for field: {label}")
            try:
                raw = base64.b64decode(b64_part, validate=True)
            except Exception as exc:
                raise ValueError(f"Malformed base64 signature image for field: {label}") from exc
            if not raw or len(raw) > MAX_SIGNATURE_IMAGE_BYTES:
                raise ValueError(f"Signature image size invalid (must be 1B..2MB) for field: {label}")
            try:
                with Image.open(io.BytesIO(raw)) as img:
                    img.verify()
                with Image.open(io.BytesIO(raw)) as img2:
                    if img2.format not in {"PNG", "JPEG", "WEBP"}:
                        raise ValueError(f"Unsupported signature image format {img2.format!r}")
                    rgba = img2.convert("RGBA")
                    w, h = rgba.size
                    if w < 2 or h < 2 or w > 4000 or h > 4000:
                        raise ValueError(f"Invalid signature image dimensions for field: {label}")
                    # Ensure drawn/uploaded image actually contains visible pixels (non-blank alpha)
                    if rgba.getchannel("A").getbbox() is None:
                        raise ValueError(f"Signature image is completely blank for field: {label}")
            except ValueError:
                raise
            except Exception as exc:
                raise ValueError(f"Corrupt signature image for field: {label}") from exc
            return {"mode": mode, "image_data_url": data_url}
        raise ValueError(f"Unsupported signature mode {mode!r} for field: {label}")

    if field_type == "checkbox":
        if isinstance(value, bool):
            checked = value
        elif isinstance(value, str):
            checked = value.strip().lower() in {"true", "1", "yes", "checked"}
        else:
            checked = bool(value)
        if required and not checked:
            raise ValueError(f"Required checkbox must be checked: {label}")
        return checked

    # name, date, text
    txt = str(value.get("text") if isinstance(value, dict) else value).strip()
    if required and not txt:
        raise ValueError(f"Required field cannot be empty: {label}")
    return txt[:500]


# --- Authenticated Document Storage Encryption ---


class DocumentCipher:
    MAGIC_AESGCM = b"ASGN1"
    MAGIC_ETM = b"ASGN2"

    def __init__(self, master_key: str) -> None:
        raw = master_key.encode("utf-8")
        self._enc_key = hashlib.sha256(b"esign-agent-skill-enc:" + raw).digest()
        self._mac_key = hashlib.sha256(b"esign-agent-skill-mac:" + raw).digest()
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # type: ignore[import-untyped]

            self._aesgcm = AESGCM(self._enc_key)
        except ImportError:
            self._aesgcm = None

    def encrypt(self, plaintext: bytes, *, aad: bytes = b"") -> bytes:
        if self._aesgcm is not None:
            nonce = secrets.token_bytes(12)
            ct = self._aesgcm.encrypt(nonce, plaintext, aad)
            return self.MAGIC_AESGCM + nonce + ct

        nonce = secrets.token_bytes(16)
        ct = self._xor_stream(plaintext, nonce)
        mac = hmac.new(self._mac_key, self.MAGIC_ETM + nonce + aad + ct, hashlib.sha256).digest()
        return self.MAGIC_ETM + nonce + mac + ct

    def decrypt(self, ciphertext: bytes, *, aad: bytes = b"") -> bytes:
        if ciphertext.startswith(self.MAGIC_AESGCM):
            if self._aesgcm is None:
                raise RuntimeError("Ciphertext requires cryptography package for AES-256-GCM decryption.")
            nonce = ciphertext[5:17]
            ct = ciphertext[17:]
            return self._aesgcm.decrypt(nonce, ct, aad)

        if ciphertext.startswith(self.MAGIC_ETM):
            nonce = ciphertext[5:21]
            mac = ciphertext[21:53]
            ct = ciphertext[53:]
            expected = hmac.new(self._mac_key, self.MAGIC_ETM + nonce + aad + ct, hashlib.sha256).digest()
            if not hmac.compare_digest(expected, mac):
                raise ValueError("Encrypted document integrity verification failed (MAC mismatch).")
            return self._xor_stream(ct, nonce)

        raise ValueError("Unrecognized encrypted blob format.")

    def _xor_stream(self, data: bytes, nonce: bytes) -> bytes:
        out = bytearray(len(data))
        block_index = 0
        pos = 0
        while pos < len(data):
            keystream = hashlib.sha256(self._enc_key + nonce + struct.pack(">Q", block_index)).digest()
            chunk = data[pos : pos + 32]
            for i, b in enumerate(chunk):
                out[pos + i] = b ^ keystream[i]
            pos += len(chunk)
            block_index += 1
        return bytes(out)


# --- Role-Based Access Control (RBAC) ---

ROLE_PERMISSIONS: Dict[str, Set[str]] = {
    "owner": {
        "documents:read",
        "documents:write",
        "requests:read",
        "requests:write",
        "requests:send",
        "requests:cancel",
        "templates:write",
        "audit:read",
        "org:admin",
        "users:manage",
        "webhooks:manage",
        "apikeys:manage",
    },
    "admin": {
        "documents:read",
        "documents:write",
        "requests:read",
        "requests:write",
        "requests:send",
        "requests:cancel",
        "templates:write",
        "audit:read",
        "org:admin",
        "users:manage",
        "webhooks:manage",
        "apikeys:manage",
    },
    "member": {
        "documents:read",
        "documents:write",
        "requests:read",
        "requests:write",
        "requests:send",
        "requests:cancel",
        "templates:write",
        "audit:read",
    },
    "viewer": {
        "documents:read",
        "requests:read",
        "audit:read",
    },
}


def has_permission(role: str, required: str, granted_scopes: Optional[Iterable[str]] = None) -> bool:
    if granted_scopes is not None:
        return required in set(granted_scopes)
    return required in ROLE_PERMISSIONS.get(role, set())


# --- Sliding-Window Rate Limiter ---


class RateLimiter:
    def __init__(self, max_requests: int = 120, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._buckets: Dict[str, Deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str) -> Tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            q = self._buckets[key]
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= self.max_requests:
                return False, 0
            q.append(now)
            return True, self.max_requests - len(q)
