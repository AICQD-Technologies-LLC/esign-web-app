# Dependency License Evaluation for Commercial Distribution

Your Organization intends to own, operate, and commercially distribute **Open E-Sign** (`sign.example.com`) without viral copyleft disclosure obligations. Every runtime and build dependency was evaluated before selection.

## Key Commercial Substitutions Made

| Component | Candidate Mentioned | License Issue | Selected Commercial-Safe Alternative | License |
|---|---|---|---|---|
| PDF Processing (Backend) | PyMuPDF (`fitz`) | **AGPL-3.0** (requires full SaaS source disclosure or paid Artifex commercial license) | **`pypdf` + `reportlab` + `Pillow`** | **BSD-3-Clause / BSD-3-Clause / HPND** |
| Cache / Task Queue | Redis 7.4+ / 8.0 | **RSALv2 / SSPLv1 / AGPL-3.0** | **Valkey 8** (drop-in Redis-compatible) | **BSD-3-Clause** |
| Object Storage (Self-hosted S3) | MinIO (newer AGPL releases) | AGPL-3.0 for self-hosted server distribution | Standard **S3 API (`boto3`, Apache-2.0)** — use managed AWS S3 / Cloudflare R2 / Azure Blob in production; MinIO optional for local dev | **Apache-2.0 client** |

## Complete Stack License Matrix

| Layer | Package | License | Commercial SaaS Distribution |
|---|---|---|---|
| Frontend UI | React 18, React Router | MIT | Approved |
| Frontend Build | Vite, TypeScript, Tailwind CSS | MIT / Apache-2.0 | Approved |
| Frontend Icons | `lucide-react` | ISC | Approved |
| Frontend PDF Renderer | `pdfjs-dist` (Mozilla PDF.js) | Apache-2.0 | Approved |
| Backend Web Framework | FastAPI, Pydantic, Starlette | MIT | Approved |
| Backend ASGI Server | Uvicorn | BSD-3-Clause | Approved |
| Backend PDF Engine | `pypdf`, `reportlab`, `Pillow` | BSD-3-Clause / HPND | Approved |
| Cryptography | `cryptography` | Apache-2.0 / BSD-3-Clause | Approved |
| Database | PostgreSQL 16 | PostgreSQL License (permissive) | Approved |
| Database Driver | `psycopg` (dynamically linked) | LGPL-3.0 (MIT drop-in alternative: `pg8000`) | Approved (dynamic link) |
| Queue / Cache | Valkey 8 + `valkey-py` | BSD-3-Clause / MIT | Approved |
| Reverse Proxy | Caddy 2 / Nginx | Apache-2.0 / BSD-2-Clause | Approved |

## Legal Disclaimer Note

Open E-Sign is engineered to support electronic signature workflows consistent with U.S. **E-SIGN Act** and **UETA** principles (explicit consent, signer attribution, tamper-evident audit trails, SHA-256 integrity, downloadable records). Independent legal counsel review is required before making any formal regulatory or legal certification claims.
