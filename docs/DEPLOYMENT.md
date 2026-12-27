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

## 4. Backup & Disaster Recovery
- Schedule daily cron execution of `backend/scripts/backup.sh` and sync encrypted archives off-site.
- Store `ESIGN_STORAGE_ENCRYPTION_KEY` in a separate secrets vault/KMS (never in the same bucket as backups).
- Test quarterly recovery using `backend/scripts/restore.sh <backup_dir>` followed by `GET /api/v1/audit/verify`.

## 5. Independent MCP Server Deployment
The `esign-agent-skill` Universal AI Agent Skill can run on any developer workstation, CI runner, or container with only `ESIGN_API_BASE_URL=https://sign.example.com/api/v1` and a scoped API key generated in **Settings & Security**.
