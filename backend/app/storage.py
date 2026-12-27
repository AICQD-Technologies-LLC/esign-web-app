"""Encrypted document object storage abstraction (Local encrypted filesystem + S3-compatible)."""

from __future__ import annotations

from pathlib import Path
from typing import Protocol

from .config import Settings
from .security import DocumentCipher, sha256_bytes


class ObjectStorage(Protocol):
    def put_encrypted(self, key: str, plaintext: bytes) -> str:
        """Encrypt and store bytes under key; return SHA-256 hex of plaintext."""
        ...

    def get_decrypted(self, key: str) -> bytes:
        """Retrieve and decrypt bytes stored under key."""
        ...

    def delete(self, key: str) -> None:
        """Permanently delete object under key."""
        ...


class EncryptedLocalStorage:
    """Stores authenticated-encrypted blobs on disk (ideal for dev/single-node/CI)."""

    def __init__(self, base_dir: Path, cipher: DocumentCipher) -> None:
        self.base_dir = base_dir.expanduser().resolve()
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self.cipher = cipher

    def _resolve_key(self, key: str) -> Path:
        safe_parts = [p for p in key.replace("\\", "/").split("/") if p and p not in {".", ".."}]
        if not safe_parts:
            raise ValueError("Invalid storage key")
        target = (self.base_dir / Path(*safe_parts)).resolve()
        target.relative_to(self.base_dir)
        return target

    def put_encrypted(self, key: str, plaintext: bytes) -> str:
        target = self._resolve_key(key)
        target.parent.mkdir(parents=True, exist_ok=True)
        blob = self.cipher.encrypt(plaintext, aad=key.encode("utf-8"))
        target.write_bytes(blob)
        return sha256_bytes(plaintext)

    def get_decrypted(self, key: str) -> bytes:
        target = self._resolve_key(key)
        if not target.is_file():
            raise FileNotFoundError(f"Stored object not found: {key}")
        return self.cipher.decrypt(target.read_bytes(), aad=key.encode("utf-8"))

    def delete(self, key: str) -> None:
        target = self._resolve_key(key)
        if target.is_file():
            target.unlink()


class EncryptedS3Storage:
    """Client-side encrypted S3-compatible object storage (AWS S3, MinIO, Cloudflare R2, DigitalOcean Spaces)."""

    def __init__(
        self,
        *,
        bucket: str,
        region: str,
        endpoint_url: str | None,
        access_key: str | None,
        secret_key: str | None,
        cipher: DocumentCipher,
    ) -> None:
        import boto3  # type: ignore[import-untyped]

        self.bucket = bucket
        self.cipher = cipher
        self.client = boto3.client(
            "s3",
            region_name=region,
            endpoint_url=endpoint_url,
            aws_access_key_id=access_key,
            aws_secret_access_key=secret_key,
        )

    def put_encrypted(self, key: str, plaintext: bytes) -> str:
        blob = self.cipher.encrypt(plaintext, aad=key.encode("utf-8"))
        self.client.put_object(
            Bucket=self.bucket,
            Key=key,
            Body=blob,
            ContentType="application/octet-stream",
            Metadata={"esign-encrypted": "true"},
        )
        return sha256_bytes(plaintext)

    def get_decrypted(self, key: str) -> bytes:
        resp = self.client.get_object(Bucket=self.bucket, Key=key)
        blob = resp["Body"].read()
        return self.cipher.decrypt(blob, aad=key.encode("utf-8"))

    def delete(self, key: str) -> None:
        self.client.delete_object(Bucket=self.bucket, Key=key)


def build_storage(settings: Settings) -> ObjectStorage:
    cipher = DocumentCipher(settings.storage_encryption_key)
    if settings.storage_backend == "s3":
        return EncryptedS3Storage(
            bucket=settings.s3_bucket,
            region=settings.s3_region,
            endpoint_url=settings.s3_endpoint_url,
            access_key=settings.s3_access_key,
            secret_key=settings.s3_secret_key,
            cipher=cipher,
        )
    return EncryptedLocalStorage(settings.local_storage_dir, cipher)
