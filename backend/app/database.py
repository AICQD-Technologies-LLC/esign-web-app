"""Unified PostgreSQL & SQLite database engine with migrations and cross-process DB locking."""

from __future__ import annotations

import hashlib
import re
import sqlite3
import struct
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional

MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _adapt_sql_for_postgres(sql: str) -> str:
    return sql.replace("INTEGER PRIMARY KEY AUTOINCREMENT", "BIGSERIAL PRIMARY KEY")


def _convert_qmark_to_percent(sql: str) -> str:
    return re.sub(r"\?", "%s", sql)


def _advisory_lock_key(org_id: str) -> int:
    """Derive a deterministic signed 64-bit integer advisory lock key per organization."""
    digest = hashlib.sha256(f"esign-audit-lock:{org_id}".encode("utf-8")).digest()[:8]
    return struct.unpack(">q", digest)[0]


class Database:
    """Thread- and multi-process-safe DB wrapper supporting PostgreSQL 16 and SQLite 3.35+."""

    def __init__(self, database_url: str) -> None:
        self.database_url = database_url
        self.is_postgres = database_url.startswith(("postgresql://", "postgres://"))
        self._lock = threading.RLock()
        self._sqlite_path: Optional[Path] = None

        if not self.is_postgres:
            raw = database_url.replace("sqlite:///", "", 1)
            if raw == ":memory:":
                self._sqlite_path = None
            else:
                self._sqlite_path = Path(raw).expanduser().resolve()
                self._sqlite_path.parent.mkdir(parents=True, exist_ok=True)

        self._mem_conn: Optional[sqlite3.Connection] = None
        if not self.is_postgres and self._sqlite_path is None:
            self._mem_conn = sqlite3.connect(":memory:", check_same_thread=False)
            self._mem_conn.row_factory = sqlite3.Row
            self._mem_conn.execute("PRAGMA foreign_keys = ON;")

    def _connect(self, *, manual_tx: bool = False) -> Any:
        if self.is_postgres:
            import psycopg  # type: ignore[import-untyped]
            from psycopg.rows import dict_row  # type: ignore[import-untyped]

            return psycopg.connect(self.database_url, row_factory=dict_row)

        if self._mem_conn is not None:
            return self._mem_conn
        assert self._sqlite_path is not None
        conn = sqlite3.connect(
            str(self._sqlite_path),
            timeout=30.0,
            isolation_level=None if manual_tx else "",
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA busy_timeout = 30000;")
        conn.execute("PRAGMA journal_mode = WAL;")
        return conn

    @contextmanager
    def connection(self) -> Iterator[Any]:
        with self._lock:
            conn = self._connect()
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                if self.is_postgres or self._mem_conn is None:
                    conn.close()

    @contextmanager
    def locked_org_transaction(self, org_id: str) -> Iterator[Any]:
        """Acquire a cross-process per-organization DB write lock inside one transaction.

        - PostgreSQL: transaction-scoped advisory lock (`pg_advisory_xact_lock`).
        - SQLite: `BEGIN IMMEDIATE` (acquires RESERVED write lock before reading) with busy retry.
        """
        with self._lock:
            if self.is_postgres:
                conn = self._connect()
                try:
                    cur = conn.cursor()
                    cur.execute("SELECT pg_advisory_xact_lock(%s)", (_advisory_lock_key(org_id),))
                    yield conn
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise
                finally:
                    conn.close()
                return

            # SQLite path
            if self._mem_conn is not None:
                conn = self._mem_conn
                try:
                    yield conn
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise
                return

            conn = self._connect(manual_tx=True)
            try:
                for attempt in range(40):
                    try:
                        conn.execute("BEGIN IMMEDIATE")
                        break
                    except sqlite3.OperationalError as exc:
                        if "locked" in str(exc).lower() and attempt < 39:
                            time.sleep(0.02 * (attempt + 1))
                            continue
                        raise
                yield conn
                conn.execute("COMMIT")
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except Exception:
                    pass
                raise
            finally:
                conn.close()

    def _query(self, sql: str) -> str:
        return _convert_qmark_to_percent(sql) if self.is_postgres else sql

    def execute_in_conn(self, conn: Any, sql: str, params: Iterable[Any] = ()) -> int:
        cur = conn.cursor()
        cur.execute(self._query(sql), tuple(params))
        return cur.rowcount

    def fetchone_in_conn(self, conn: Any, sql: str, params: Iterable[Any] = ()) -> Optional[Dict[str, Any]]:
        cur = conn.cursor()
        cur.execute(self._query(sql), tuple(params))
        row = cur.fetchone()
        return dict(row) if row is not None else None

    def fetchall_in_conn(self, conn: Any, sql: str, params: Iterable[Any] = ()) -> List[Dict[str, Any]]:
        cur = conn.cursor()
        cur.execute(self._query(sql), tuple(params))
        rows = cur.fetchall()
        return [dict(r) for r in rows]

    def execute(self, sql: str, params: Iterable[Any] = ()) -> int:
        params_tuple = tuple(params)
        with self.connection() as conn:
            cur = conn.cursor()
            cur.execute(self._query(sql), params_tuple)
            return cur.rowcount

    def fetchone(self, sql: str, params: Iterable[Any] = ()) -> Optional[Dict[str, Any]]:
        params_tuple = tuple(params)
        with self.connection() as conn:
            cur = conn.cursor()
            cur.execute(self._query(sql), params_tuple)
            row = cur.fetchone()
            return dict(row) if row is not None else None

    def fetchall(self, sql: str, params: Iterable[Any] = ()) -> List[Dict[str, Any]]:
        params_tuple = tuple(params)
        with self.connection() as conn:
            cur = conn.cursor()
            cur.execute(self._query(sql), params_tuple)
            rows = cur.fetchall()
            return [dict(r) for r in rows]

    def run_migrations(self) -> List[str]:
        """Apply all unapplied .sql files in migrations/ in lexicographical order."""
        applied: List[str] = []
        sql_files = sorted(MIGRATIONS_DIR.glob("*.sql"))
        with self.connection() as conn:
            cur = conn.cursor()
            cur.execute(
                "CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL)"
            )
            cur.execute("SELECT version FROM schema_migrations")
            existing = {dict(r)["version"] if not isinstance(r, tuple) else r[0] for r in cur.fetchall()}

            for path in sql_files:
                version = path.name
                if version in existing:
                    continue
                if version == "003_security_third_audit.sql":
                    # Regex-preserving redaction of legacy /sign/<token> links on BOTH SQLite and PostgreSQL
                    sign_re = re.compile(r"(/sign/)[A-Za-z0-9_\-]{8,}")
                    cur.execute(
                        self._query(
                            "SELECT id, subject, body_preview FROM email_deliveries "
                            "WHERE body_preview LIKE '%/sign/%' OR subject LIKE '%/sign/%'"
                        )
                    )
                    for row in [dict(r) for r in cur.fetchall()]:
                        new_subj = sign_re.sub(r"\1[REDACTED]", row.get("subject") or "")
                        new_prev = sign_re.sub(r"\1[REDACTED]", row.get("body_preview") or "")
                        cur.execute(
                            self._query("UPDATE email_deliveries SET subject = ?, body_preview = ? WHERE id = ?"),
                            (new_subj, new_prev, row["id"]),
                        )
                raw_sql = path.read_text(encoding="utf-8")
                if self.is_postgres:
                    ddl = _adapt_sql_for_postgres(raw_sql)
                    ddl_clean = "\n".join(
                        line for line in ddl.splitlines() if not line.lstrip().startswith("--")
                    )
                    for stmt in [s.strip() for s in ddl_clean.split(";") if s.strip()]:
                        cur.execute(stmt)
                    cur.execute(
                        "INSERT INTO schema_migrations (version, applied_at) VALUES (%s, %s)",
                        (version, utc_now_iso()),
                    )
                else:
                    conn.executescript(raw_sql)
                    cur.execute(
                        "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                        (version, utc_now_iso()),
                    )
                applied.append(version)
        return applied
