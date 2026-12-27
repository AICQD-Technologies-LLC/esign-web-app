#!/usr/bin/env bash
# Open E-Sign Verified Restore Script
set -euo pipefail

if [ $# -lt 1 ]; then
  echo "Usage: $0 <backup_directory>"
  exit 1
fi

SRC="$1"
echo "[restore] Verifying SHA-256 checksums..."
(cd "${SRC}" && sha256sum -c SHA256SUMS.txt)

echo "[restore] Restoring PostgreSQL database..."
cat "${SRC}/postgres.dump" | docker compose exec -T postgres pg_restore -U esign -d esign --clean --if-exists

echo "[restore] Restoring encrypted storage..."
cat "${SRC}/encrypted_storage.tar.gz" | docker compose exec -T api tar -xzf - -C /app/data/storage

echo "[restore] Done. Run GET /api/v1/audit/verify to confirm SHA-256 audit hash chain integrity."
