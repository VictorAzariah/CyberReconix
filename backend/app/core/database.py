"""
Dual-engine Database Layer supporting PostgreSQL (Docker Compose) and SQLite WAL (native mode).
Automatically adapts placeholders, schema DDL, and handles startup task recovery.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from app.config import DATABASE_URL, DB_PATH, ensure_data_directories

try:
    import psycopg
    from psycopg.rows import dict_row
    HAS_PSYCOPG = True
except ImportError:
    psycopg = None  # type: ignore[assignment]
    dict_row = None  # type: ignore[assignment]
    HAS_PSYCOPG = False


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _build_schema_statements(is_postgres: bool) -> List[str]:
    auto_pk = "SERIAL PRIMARY KEY" if is_postgres else "INTEGER PRIMARY KEY AUTOINCREMENT"
    return [
        """
        CREATE TABLE IF NOT EXISTS projects (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            description TEXT DEFAULT '',
            notes TEXT DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS scopes (
            project_id TEXT PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
            authorized_ips TEXT NOT NULL DEFAULT '[]',
            authorized_cidrs TEXT NOT NULL DEFAULT '[]',
            authorized_domains TEXT NOT NULL DEFAULT '[]',
            excluded_ips TEXT NOT NULL DEFAULT '[]',
            excluded_domains TEXT NOT NULL DEFAULT '[]',
            permitted_categories TEXT NOT NULL DEFAULT '["port_scan","service_enum","web_assessment","directory_discovery","subdomain_passive","cloud_passive","container_scan","auth_posture","network_audit","dns_tls_audit"]',
            testing_window_enabled INTEGER NOT NULL DEFAULT 0,
            testing_window_start TEXT NOT NULL DEFAULT '00:00',
            testing_window_end TEXT NOT NULL DEFAULT '23:59',
            rate_limit_rps REAL NOT NULL DEFAULT 2.0,
            max_concurrent_targets INTEGER NOT NULL DEFAULT 1,
            authorization_notes TEXT DEFAULT '',
            contact_info TEXT DEFAULT '',
            updated_at TEXT NOT NULL
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS assets (
            id TEXT PRIMARY KEY,
            project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            asset_type TEXT NOT NULL,
            value TEXT NOT NULL,
            normalized_value TEXT NOT NULL,
            ip_address TEXT DEFAULT '',
            domain TEXT DEFAULT '',
            port INTEGER,
            protocol TEXT DEFAULT '',
            service_name TEXT DEFAULT '',
            service_version TEXT DEFAULT '',
            url TEXT DEFAULT '',
            verification_status TEXT NOT NULL DEFAULT 'verified',
            discovery_source TEXT DEFAULT '',
            metadata_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE(project_id, asset_type, normalized_value)
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS asset_edges (
            id TEXT PRIMARY KEY,
            project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            source_asset_id TEXT NOT NULL,
            target_asset_id TEXT NOT NULL,
            relation TEXT NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE(project_id, source_asset_id, target_asset_id, relation)
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS tasks (
            id TEXT PRIMARY KEY,
            project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            parent_task_id TEXT,
            mode TEXT NOT NULL,
            phase TEXT NOT NULL DEFAULT 'initializing',
            target TEXT NOT NULL,
            tool TEXT NOT NULL,
            operation TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'queued',
            progress REAL,
            progress_indeterminate INTEGER NOT NULL DEFAULT 1,
            current_rate REAL NOT NULL DEFAULT 0.0,
            ports_discovered INTEGER NOT NULL DEFAULT 0,
            urls_discovered INTEGER NOT NULL DEFAULT 0,
            findings_discovered INTEGER NOT NULL DEFAULT 0,
            executed_command TEXT DEFAULT '',
            working_directory TEXT DEFAULT '',
            tool_version TEXT DEFAULT '',
            exit_code INTEGER,
            scan_config_json TEXT NOT NULL DEFAULT '{}',
            results_json TEXT NOT NULL DEFAULT '{}',
            stdout_tail TEXT DEFAULT '',
            stderr_tail TEXT DEFAULT '',
            error_message TEXT DEFAULT '',
            log_file_path TEXT DEFAULT '',
            checkpoint_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL,
            started_at TEXT,
            finished_at TEXT
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS task_logs (
            id {auto_pk},
            task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
            timestamp TEXT NOT NULL,
            level TEXT NOT NULL DEFAULT 'INFO',
            message TEXT NOT NULL
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS findings (
            id TEXT PRIMARY KEY,
            project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            fingerprint TEXT NOT NULL,
            asset TEXT NOT NULL,
            ip_address TEXT DEFAULT '',
            domain TEXT DEFAULT '',
            port INTEGER,
            service TEXT DEFAULT '',
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            technical_impact TEXT DEFAULT '',
            severity TEXT NOT NULL,
            confidence TEXT NOT NULL DEFAULT 'medium',
            cve TEXT DEFAULT '',
            cwe TEXT DEFAULT '',
            owasp_category TEXT DEFAULT '',
            cvss REAL,
            evidence TEXT DEFAULT '',
            raw_output TEXT DEFAULT '',
            screenshot_path TEXT DEFAULT '',
            affected_endpoint TEXT DEFAULT '',
            detection_tool TEXT NOT NULL,
            tool_version TEXT DEFAULT '',
            detection_timestamp TEXT NOT NULL,
            assessment_method TEXT DEFAULT '',
            recommended_fix TEXT DEFAULT '',
            references_json TEXT NOT NULL DEFAULT '[]',
            verification_status TEXT NOT NULL DEFAULT 'new',
            assigned_to TEXT DEFAULT '',
            notes TEXT DEFAULT '',
            assessment_run_id TEXT DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE(project_id, fingerprint)
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS assessment_runs (
            id TEXT PRIMARY KEY,
            project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            mode TEXT NOT NULL,
            summary TEXT DEFAULT '',
            status TEXT NOT NULL DEFAULT 'running',
            targets_count INTEGER NOT NULL DEFAULT 0,
            findings_count INTEGER NOT NULL DEFAULT 0,
            started_at TEXT NOT NULL,
            finished_at TEXT
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS evidence_artifacts (
            id TEXT PRIMARY KEY,
            project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            task_id TEXT DEFAULT '',
            artifact_type TEXT NOT NULL,
            tool TEXT NOT NULL,
            tool_version TEXT DEFAULT '',
            target TEXT NOT NULL,
            executed_command TEXT DEFAULT '',
            file_path TEXT DEFAULT '',
            summary TEXT DEFAULT '',
            created_at TEXT NOT NULL
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS scan_profiles (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL UNIQUE,
            description TEXT DEFAULT '',
            profile_type TEXT NOT NULL DEFAULT 'custom',
            config_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS activity_logs (
            id {auto_pk},
            project_id TEXT DEFAULT '',
            task_id TEXT DEFAULT '',
            event_type TEXT NOT NULL,
            actor TEXT NOT NULL DEFAULT 'system',
            detail TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value_json TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """,
    ]


class _DBSession:
    """Thin uniform query wrapper normalizing `?` placeholders across SQLite and PostgreSQL."""

    def __init__(self, raw_conn: Any, is_postgres: bool) -> None:
        self._conn = raw_conn
        self.is_postgres = is_postgres

    def _adapt_sql(self, sql: str) -> str:
        if not self.is_postgres:
            return sql
        # Adapt SQLite INSERT OR IGNORE to PostgreSQL ON CONFLICT DO NOTHING
        adapted = sql.replace("?", "%s")
        if "INSERT OR IGNORE INTO" in adapted:
            adapted = adapted.replace("INSERT OR IGNORE INTO", "INSERT INTO")
            if "VALUES" in adapted and "ON CONFLICT" not in adapted:
                adapted = adapted.rstrip().rstrip(";") + " ON CONFLICT DO NOTHING"
        return adapted

    def execute(self, sql: str, params: Any = ()) -> Any:
        q = self._adapt_sql(sql)
        return self._conn.execute(q, params or ())

    def executescript(self, script: str) -> None:
        if self.is_postgres:
            for stmt in script.split(";"):
                s = stmt.strip()
                if s:
                    self._conn.execute(s)
        else:
            self._conn.executescript(script)


class Database:
    """Unified thread-safe database manager supporting PostgreSQL and SQLite WAL."""

    def __init__(self, db_path: Optional[Path] = None, database_url: Optional[str] = None) -> None:
        self.database_url = (database_url if database_url is not None else DATABASE_URL).strip()
        self.is_postgres = self.database_url.startswith("postgres") and db_path is None
        if self.is_postgres and not HAS_PSYCOPG:
            raise RuntimeError("CYBERRECONIX_DATABASE_URL points to PostgreSQL, but psycopg is not installed.")
        self.db_path = Path(db_path) if db_path else DB_PATH
        self._lock = threading.RLock()
        self.init_schema()

    @contextmanager
    def connection(self) -> Iterator[_DBSession]:
        with self._lock:
            if self.is_postgres:
                conn = psycopg.connect(self.database_url, row_factory=dict_row)  # type: ignore[union-attr]
                session = _DBSession(conn, is_postgres=True)
                try:
                    yield session
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise
                finally:
                    conn.close()
            else:
                self.db_path.parent.mkdir(parents=True, exist_ok=True)
                conn = sqlite3.connect(str(self.db_path), timeout=30.0, check_same_thread=False)
                conn.row_factory = sqlite3.Row
                conn.execute("PRAGMA journal_mode = WAL;")
                conn.execute("PRAGMA foreign_keys = ON;")
                session = _DBSession(conn, is_postgres=False)
                try:
                    yield session
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise
                finally:
                    conn.close()

    def init_schema(self) -> None:
        ensure_data_directories()
        stmts = _build_schema_statements(self.is_postgres)
        with self.connection() as conn:
            for stmt in stmts:
                conn.execute(stmt)
            self._migrate_sqlite_columns(conn)
            self._seed_default_profiles(conn)

    def _migrate_sqlite_columns(self, conn: _DBSession) -> None:
        if self.is_postgres:
            return
        # Safe additive migrations for pre-existing CyberReconix/legacy databases
        migrations = [
            ("tasks", "checkpoint_json", "TEXT NOT NULL DEFAULT '{}'"),
            ("findings", "technical_impact", "TEXT DEFAULT ''"),
            ("findings", "owasp_category", "TEXT DEFAULT ''"),
            ("findings", "raw_output", "TEXT DEFAULT ''"),
            ("findings", "screenshot_path", "TEXT DEFAULT ''"),
            ("findings", "tool_version", "TEXT DEFAULT ''"),
        ]
        for tbl, col, col_def in migrations:
            cols = [r["name"] for r in conn.execute(f"PRAGMA table_info({tbl})").fetchall()]
            if col not in cols:
                conn.execute(f"ALTER TABLE {tbl} ADD COLUMN {col} {col_def}")

    def _seed_default_profiles(self, conn: _DBSession) -> None:
        defaults = [
            ("prof-passive", "Passive Reconnaissance", "Zero active packets; passive CT, DNS metadata, and EndpointGalaxy passive lookup.", "passive", {"mode": "enterprise", "active": False}),
            ("prof-network", "Network Assessment", "Conservative Nmap Profile A + non-destructive SSH/SMB/LDAP/SNMP/FTP/NFS posture checks.", "network", {"nmap_profile": "default_ports", "network_audit": True}),
            ("prof-web", "Web Assessment", "Protocol-aware HTTP/TLS/Headers/CORS/Nuclei safe tags + PathPlunderer common.txt discovery.", "web", {"dir_discovery": True, "nuclei_safe": True}),
            ("prof-cloud", "Cloud Assessment", "Cloud DNS/CNAME correlation, scoped storage metadata checks, and Trivy IaC/container scan.", "cloud", {"trivy": True, "metadata_only": True}),
            ("prof-full", "Full Authorised Assessment", "Profile B Nmap + network service posture + web/TLS + safe directory discovery.", "full", {"nmap_profile": "all_ports", "web": True, "network_audit": True}),
            ("prof-redteam", "Red Team Reconnaissance", "9-stage passive-first organization discovery, EndpointGalaxy, cloud, and consolidated review.", "redteam", {"endpoint_galaxy": True, "require_active_approval": True}),
        ]
        now = utcnow_iso()
        for pid, name, desc, ptype, cfg in defaults:
            conn.execute(
                """
                INSERT OR IGNORE INTO scan_profiles (id, name, description, profile_type, config_json, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (pid, name, desc, ptype, json.dumps(cfg), now, now),
            )

    def recover_stale_tasks(self) -> int:
        now = utcnow_iso()
        with self.connection() as conn:
            cur = conn.execute(
                """
                UPDATE tasks
                SET status = 'failed',
                    finished_at = COALESCE(finished_at, ?),
                    error_message = CASE
                        WHEN error_message = '' THEN 'Task interrupted by unexpected application or worker restart.'
                        ELSE error_message || ' | Interrupted by restart.'
                    END
                WHERE status IN ('running', 'validating', 'paused')
                """,
                (now,),
            )
            count = cur.rowcount or 0
            if count > 0:
                conn.execute(
                    """
                    INSERT INTO activity_logs (project_id, task_id, event_type, actor, detail, created_at)
                    VALUES ('', '', 'startup_recovery', 'system', ?, ?)
                    """,
                    (f"Recovered {count} stale task(s) from prior shutdown.", now),
                )
            return count

    def log_activity(self, event_type: str, detail: str, project_id: str = "", task_id: str = "", actor: str = "system") -> None:
        with self.connection() as conn:
            conn.execute(
                """
                INSERT INTO activity_logs (project_id, task_id, event_type, actor, detail, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (project_id, task_id, event_type, actor, detail, utcnow_iso()),
            )

    def get_setting(self, key: str, default: Any = None) -> Any:
        with self.connection() as conn:
            row = conn.execute("SELECT value_json FROM settings WHERE key = ?", (key,)).fetchone()
            if not row:
                return default
            try:
                return json.loads(row["value_json"])
            except Exception:
                return default

    def set_setting(self, key: str, value: Any) -> None:
        with self.connection() as conn:
            conn.execute(
                """
                INSERT INTO settings (key, value_json, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at
                """,
                (key, json.dumps(value), utcnow_iso()),
            )


def row_to_dict(row: Any) -> Optional[Dict[str, Any]]:
    if row is None:
        return None
    return dict(row)


def rows_to_dicts(rows: List[Any]) -> List[Dict[str, Any]]:
    return [dict(r) for r in rows]
