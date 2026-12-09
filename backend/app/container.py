"""Dependency container wiring AegisScope core services."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from app.adapters.tool_manager import ToolManager
from app.core.database import Database
from app.core.rate_limiter import HostRateGovernor
from app.core.scope_engine import ScopeEngine
from app.core.security import SecretVault
from app.core.task_engine import TaskEngine
from app.reports.generator import ReportGenerator
from app.services.ai_service import AIService
from app.services.enterprise_intel import AssetRepository
from app.services.findings_service import FindingsService
from app.services.scan_orchestrator import ScanOrchestrator
from app.services.updater import UpdaterService


class AppContainer:
    """Isolated application service container (supports clean test injection)."""

    def __init__(self, db_path: Optional[Path] = None, vault_path: Optional[Path] = None) -> None:
        self.db = Database(db_path=db_path)
        self.db.recover_stale_tasks()
        self.vault = SecretVault(vault_path=vault_path)
        self.scope_engine = ScopeEngine(self.db)

        gs = self.db.get_setting("global_settings", {}) or {}
        self.rate_governor = HostRateGovernor(
            global_rps=float(gs.get("global_rate_limit_rps", 5.0)),
            max_concurrent_per_host=2,
        )
        self.task_engine = TaskEngine(
            self.db,
            self.rate_governor,
            max_concurrent_tasks=int(gs.get("max_concurrent_tasks", 3)),
        )
        self.findings_service = FindingsService(self.db)
        self.asset_repo = AssetRepository(self.db, self.scope_engine)
        self.orchestrator = ScanOrchestrator(
            self.db,
            self.scope_engine,
            self.rate_governor,
            self.task_engine,
            self.findings_service,
            self.asset_repo,
        )
        self.tool_manager = ToolManager()
        self.reports = ReportGenerator(self.db, self.scope_engine, self.vault)
        self.ai = AIService(self.db, self.vault)
        self.updater = UpdaterService(self.db)
