#!/usr/bin/env bash
# Open E-Sign Automated Backup Script (PostgreSQL + Encrypted Document Storage)
set -euo pipefail

BACKUP_ROOT="${BACKUP_ROOT:-./backups}"
TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
DEST="${BACKUP_ROOT}/${TIMESTAMP}"
mkdir -p "${DEST}"

echo "[backup] Dumping PostgreSQL database..."
docker compose exec -T postgres pg_dump -U esign -Fc esign > "${DEST}/postgres.dump"

echo "[backup] Archiving encrypted storage volume..."
docker compose exec -T api tar -czf - -C /app/data/storage . > "${DEST}/encrypted_storage.tar.gz"

echo "[backup] Computing SHA-256 manifest..."
(cd "${DEST}" && sha256sum postgres.dump encrypted_storage.tar.gz > SHA256SUMS.txt)

echo "[backup] Complete: ${DEST}"
echo "[backup] IMPORTANT: Store ESIGN_STORAGE_ENCRYPTION_KEY in an external KMS/vault separately from backups."
