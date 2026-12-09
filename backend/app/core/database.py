"""SQLite database management and schema definitions for AegisScope."""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from app.config import DB_PATH, ensure_data_directories


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


SCHEMA_SQL = """
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT DEFAULT '',
    notes TEXT DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scopes (
    project_id TEXT PRIMARY KEY,
    authorized_ips TEXT NOT NULL DEFAULT '[]',
    authorized_cidrs TEXT NOT NULL DEFAULT '[]',
    authorized_domains TEXT NOT NULL DEFAULT '[]',
    excluded_ips TEXT NOT NULL DEFAULT '[]',
    excluded_domains TEXT NOT NULL DEFAULT '[]',
    permitted_categories TEXT NOT NULL DEFAULT '["port_scan","service_enum","web_assessment","directory_discovery","subdomain_passive","cloud_passive","container_scan","auth_posture"]',
    testing_window_enabled INTEGER NOT NULL DEFAULT 0,
    testing_window_start TEXT NOT NULL DEFAULT '00:00',
    testing_window_end TEXT NOT NULL DEFAULT '23:59',
    rate_limit_rps REAL NOT NULL DEFAULT 2.0,
    max_concurrent_targets INTEGER NOT NULL DEFAULT 1,
    authorization_notes TEXT DEFAULT '',
    contact_info TEXT DEFAULT '',
    updated_at TEXT NOT NULL,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS assets (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    asset_type TEXT NOT NULL,        -- ip, domain, subdomain, service, cloud_resource, web_app
    value TEXT NOT NULL,
    normalized_value TEXT NOT NULL,
    ip_address TEXT DEFAULT '',
    domain TEXT DEFAULT '',
    port INTEGER,
    protocol TEXT DEFAULT '',
    service_name TEXT DEFAULT '',
    service_version TEXT DEFAULT '',
    url TEXT DEFAULT '',
    verification_status TEXT NOT NULL DEFAULT 'verified', -- verified, unverified, excluded
    discovery_source TEXT DEFAULT '',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(project_id, asset_type, normalized_value),
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS asset_edges (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    source_asset_id TEXT NOT NULL,
    target_asset_id TEXT NOT NULL,
    relation TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(project_id, source_asset_id, target_asset_id, relation),
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS tasks (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    parent_task_id TEXT,
    mode TEXT NOT NULL,              -- mode1_ip, mode2_ports, mode3_web, subdomain, cloud, enterprise, auth_posture
    phase TEXT NOT NULL DEFAULT 'initializing',
    target TEXT NOT NULL,
    tool TEXT NOT NULL,
    operation TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued', -- queued, validating, running, paused, completed, failed, cancelled, waiting_for_approval
    progress REAL,                   -- NULL when indeterminate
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
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS task_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    level TEXT NOT NULL DEFAULT 'INFO',
    message TEXT NOT NULL,
    FOREIGN KEY (task_id) REFERENCES tasks(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    asset TEXT NOT NULL,
    ip_address TEXT DEFAULT '',
    domain TEXT DEFAULT '',
    port INTEGER,
    service TEXT DEFAULT '',
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    severity TEXT NOT NULL,          -- critical, high, medium, low, informational
    confidence TEXT NOT NULL DEFAULT 'medium', -- high, medium, low
    cve TEXT DEFAULT '',
    cwe TEXT DEFAULT '',
    cvss REAL,
    evidence TEXT DEFAULT '',
    affected_endpoint TEXT DEFAULT '',
    detection_tool TEXT NOT NULL,
    detection_timestamp TEXT NOT NULL,
    assessment_method TEXT DEFAULT '',
    recommended_fix TEXT DEFAULT '',
    references_json TEXT NOT NULL DEFAULT '[]',
    verification_status TEXT NOT NULL DEFAULT 'open', -- open, confirmed, false_positive, accepted_risk, remediated
    assigned_to TEXT DEFAULT '',
    notes TEXT DEFAULT '',
    assessment_run_id TEXT DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(project_id, fingerprint),
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS assessment_runs (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    mode TEXT NOT NULL,
    summary TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'running',
    targets_count INTEGER NOT NULL DEFAULT 0,
    findings_count INTEGER NOT NULL DEFAULT 0,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS activity_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id TEXT DEFAULT '',
    task_id TEXT DEFAULT '',
    event_type TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT 'system',
    detail TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""


class Database:
    """Thread-safe SQLite wrapper with initialization and recovery."""

    def __init__(self, db_path: Optional[Path] = None) -> None:
        self.db_path = Path(db_path) if db_path else DB_PATH
        self._lock = threading.RLock()
        self.init_schema()

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(str(self.db_path), timeout=30.0, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON;")
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def init_schema(self) -> None:
        ensure_data_directories()
        with self.connection() as conn:
            conn.executescript(SCHEMA_SQL)

    def recover_stale_tasks(self) -> int:
        """
        Mark any tasks left in active states from an unexpected shutdown as failed,
        preventing tasks from remaining stuck as 'running'.
        """
        now = utcnow_iso()
        with self.connection() as conn:
            cur = conn.execute(
                """
                UPDATE tasks
                SET status = 'failed',
                    finished_at = COALESCE(finished_at, ?),
                    error_message = CASE
                        WHEN error_message = '' THEN 'Task interrupted by unexpected application shutdown.'
                        ELSE error_message || ' | Interrupted by application shutdown.'
                    END
                WHERE status IN ('running', 'validating', 'paused')
                """,
                (now,),
            )
            count = cur.rowcount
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


def row_to_dict(row: Optional[sqlite3.Row]) -> Optional[Dict[str, Any]]:
    if row is None:
        return None
    return dict(row)


def rows_to_dicts(rows: List[sqlite3.Row]) -> List[Dict[str, Any]]:
    return [dict(r) for r in rows]
