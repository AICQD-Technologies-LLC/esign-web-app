# Production Deployment Guide — `sign.example.com`

## 1. Prerequisites
- Linux VPS or cloud VM (2 vCPU / 4 GB RAM minimum) with Docker Engine 24+ and Docker Compose v2.
- DNS `A` record pointing `sign.example.com` to your server's public IPv4 address (and optional `AAAA` for IPv6).
- Ports `80/tcp` and `443/tcp` open for automatic Let's Encrypt TLS provisioning via Caddy.
- Managed S3-compatible bucket (AWS S3, Cloudflare R2, or Backblaze B2) OR local encrypted volume / MinIO.
- Authenticated SMTP server (or transactional email API such as Postmark, Resend, Amazon SES, or Mailgun).

## 2. Environment Configuration

```bash
cd esign-web-app
cp .env.example .env
```

Generate cryptographically strong secrets:
```bash
python3 -c "import secrets; print('ESIGN_SECRET_KEY=' + secrets.token_urlsafe(48))"
python3 -c "import secrets; print('ESIGN_STORAGE_ENCRYPTION_KEY=' + secrets.token_urlsafe(48))"
```

Update `.env`:
- Set `ESIGN_ENV=production`
- Set `ESIGN_PUBLIC_BASE_URL=https://sign.example.com`
- Set `ESIGN_CORS_ORIGINS=https://sign.example.com`
- Set strong `POSTGRES_PASSWORD`, `ESIGN_SECRET_KEY`, and `ESIGN_STORAGE_ENCRYPTION_KEY`
- Set `ESIGN_TRUSTED_PROXIES` to your reverse proxy subnet (never `*` or `0.0.0.0/0`):
  - Docker Compose + Caddy: `172.16.0.0/12,10.0.0.0/8,127.0.0.1/32`
  - Azure App Service: `169.254.0.0/16,10.0.0.0/8,172.16.0.0/12,127.0.0.1/32`
- Configure `ESIGN_EMAIL_PROVIDER=smtp` (or `webhook_api`) with real credentials
- Optionally enable ClamAV (`ESIGN_CLAMAV_HOST=clamav`) for antivirus scanning

## 3. Launch Production Stack

```bash
docker compose up -d --build
docker compose ps
curl -fsS https://sign.example.com/api/v1/health
```

## 4. Azure App Service (Linux Python 3.12+) Deployment

### Packaging
Build the deployment ZIP (includes `azure-startup.sh`, `requirements.txt` with `psycopg[binary]` and `boto3`, backend `app/`, and compiled frontend `static/`):
```bash
cd frontend && npm ci && npm run build && cd ..
python deploy/package_azure_zip.py
```

### Exact Azure Startup Command
Configure **Configuration -> General settings -> Startup Command** to:
```bash
bash azure-startup.sh
```
*(Azure Oryx extracts and runs built Python apps from an ephemeral `/tmp/<uid>` directory rather than `/home/site/wwwroot`, so always use the relative `bash azure-startup.sh` command. `azure-startup.sh` automatically `cd`s into its own directory first and exports `ESIGN_LOCAL_STORAGE_DIR`.)*

This script runs both **Uvicorn** (with redacted access logs via `app/uvicorn_log_config.json`) and a **supervised `python -m app.worker` loop** that automatically restarts if the worker stops.

### Required Azure Application Settings
| Setting | Required Value / Notes |
|---|---|
| `ESIGN_ENV` | `production` |
| `DATABASE_URL` | **PostgreSQL required** (`postgresql://user:strong_32char_password@host:5432/dbname?sslmode=require`, e.g. Azure Database for PostgreSQL Flexible Server). Production startup **refuses SQLite on Azure / `/home`** because SMB/CIFS file locks are unsafe for SQLite WAL. |
| `ESIGN_SECRET_KEY` | Random >= 32-char secret (never a default or `CHANGE_ME`) |
| `ESIGN_STORAGE_ENCRYPTION_KEY` | Random >= 32-char secret stored separately from backups |
| `ESIGN_PUBLIC_BASE_URL` | `https://sign.example.com` |
| `ESIGN_CORS_ORIGINS` | `https://sign.example.com` |
| `ESIGN_TRUSTED_PROXIES` | `169.254.0.0/16,10.0.0.0/8,172.16.0.0/12,127.0.0.1/32` |
| `ESIGN_STORAGE_BACKEND` | `s3` (recommended, with `ESIGN_S3_BUCKET`, `ESIGN_S3_ENDPOINT_URL`, `ESIGN_S3_ACCESS_KEY`, `ESIGN_S3_SECRET_KEY`) or `local` |
| `ESIGN_LOCAL_STORAGE_DIR` | Required under `/home` if `ESIGN_STORAGE_BACKEND=local` (e.g., `/home/site/esign-data/storage`). Production on Azure **refuses** local storage outside `/home` because `/tmp/<uid>` is ephemeral. `azure-startup.sh` exports this variable for both Uvicorn and the worker. |
| `ESIGN_EMAIL_PROVIDER` | `smtp` or `webhook_api` with real credentials |
| `ESIGN_SEED_DEMO` | `false` |
| `SCM_DO_BUILD_DURING_DEPLOYMENT` | `true` (installs `requirements.txt` during Oryx deploy) |

## 5. Backup & Disaster Recovery
- Schedule daily cron execution of `backend/scripts/backup.sh` and sync encrypted archives off-site.
- Store `ESIGN_STORAGE_ENCRYPTION_KEY` in a separate secrets vault/KMS (never in the same bucket as backups).
- Test quarterly recovery using `backend/scripts/restore.sh <backup_dir>` followed by `GET /api/v1/audit/verify`.

## 6. Independent MCP Server Deployment
The `esign-agent-skill` Universal AI Agent Skill can run on any developer workstation, CI runner, or container with only `ESIGN_API_BASE_URL=https://sign.example.com/api/v1` and a scoped API key generated in **Settings & Security**.
