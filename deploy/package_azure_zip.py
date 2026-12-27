"""Build a clean, production-ready deployment ZIP for Azure App Service (Linux Python 3.12+).

Includes azure-startup.sh (with LF line endings and executable bit), PostgreSQL driver (psycopg),
S3 object storage SDK (boto3), backend app/ (including migrations & log config), built frontend static/,
and sample_documents/.
"""

from __future__ import annotations

import argparse
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BACKEND_APP = ROOT / "backend" / "app"
FRONTEND_DIST = ROOT / "frontend" / "dist"
SAMPLES_DIR = ROOT / "sample_documents"
STARTUP_SCRIPT = ROOT / "deploy" / "azure-startup.sh"
OUT_ZIP = ROOT / "deploy-esign-azure.zip"

AZURE_REQUIREMENTS = """fastapi>=0.115.0
uvicorn[standard]>=0.30.0
pydantic>=2.7.0
python-multipart>=0.0.9
pypdf>=4.2.0
reportlab>=4.2.0
Pillow>=10.3.0
cryptography>=42.0.0
psycopg[binary]>=3.1.18
boto3>=1.34.0
requests>=2.31.0
"""


def build_zip(out_zip: Path | None = None, frontend_dist: Path | None = None) -> Path:
    target_zip = Path(out_zip) if out_zip is not None else OUT_ZIP
    dist_dir = Path(frontend_dist) if frontend_dist is not None else FRONTEND_DIST

    if not (dist_dir / "index.html").is_file():
        raise RuntimeError(f"Frontend dist not built: {dist_dir / 'index.html'}")
    if not STARTUP_SCRIPT.is_file():
        raise RuntimeError(f"Missing Azure startup script: {STARTUP_SCRIPT}")

    target_zip.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(target_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("requirements.txt", AZURE_REQUIREMENTS)

        # Include azure-startup.sh with Unix LF line endings and executable permissions (0755)
        startup_lf = STARTUP_SCRIPT.read_bytes().replace(b"\r\n", b"\n")
        info = zipfile.ZipInfo("azure-startup.sh")
        info.compress_type = zipfile.ZIP_DEFLATED
        info.external_attr = (0o100755) << 16
        zf.writestr(info, startup_lf)

        # Backend app/
        for p in BACKEND_APP.rglob("*"):
            if p.is_file() and "__pycache__" not in p.parts and p.suffix != ".pyc":
                arc = Path("app") / p.relative_to(BACKEND_APP)
                zf.write(p, arc.as_posix())

        # Frontend built SPA -> static/
        for p in dist_dir.rglob("*"):
            if p.is_file():
                arc = Path("static") / p.relative_to(dist_dir)
                zf.write(p, arc.as_posix())

        # Sample PDF generator (needed if seed module imported)
        for p in SAMPLES_DIR.glob("*.py"):
            arc = Path("sample_documents") / p.name
            zf.write(p, arc.as_posix())

    print(f"Created {target_zip} ({target_zip.stat().st_size / 1024:.1f} KB)")
    return target_zip


def main() -> None:
    parser = argparse.ArgumentParser(description="Package Azure App Service deployment ZIP")
    parser.add_argument("--output", type=Path, default=None, help="Optional output .zip path")
    args = parser.parse_args()
    build_zip(out_zip=args.output)


if __name__ == "__main__":
    main()
