"""Dependency container wiring FlawHawk core services."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from app.adapters.tool_help import ToolHelpService
from app.adapters.tool_manager import ToolManager
from app.core.database import Database
from app.core.rate_limiter import HostRateGovernor
from app.core.scope_engine import ScopeEngine
from app.core.security import SecretVault
from app.core.task_engine import TaskEngine
from app.reports.generator import ReportGenerator
from app.services.ai_service import AIService
from app.services.burp_service import BurpService
from app.services.docker_service import DockerService
from app.services.enterprise_intel import AssetRepository
from app.services.findings_service import FindingsService
from app.services.gcloud_service import GCloudSyncService
from app.services.email_service import EmailReportService
from app.services.scan_orchestrator import ScanOrchestrator
from app.services.updater import UpdaterService


class AppContainer:
    """Isolated application service container supporting native and Docker modes."""

    def __init__(
        self,
        db_path: Optional[Path] = None,
        vault_path: Optional[Path] = None,
        database_url: Optional[str] = None,
        recover_stale: bool = True,
    ) -> None:
        self.db = Database(db_path=db_path, database_url=database_url)
        if recover_stale:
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
            max_concurrent_tasks=int(gs.get("max_concurrent_tasks", 2)),
            max_ram_percent=float(gs.get("max_ram_percent_threshold", 94.0)),
        )
        self.findings_service = FindingsService(self.db)
        self.asset_repo = AssetRepository(self.db, self.scope_engine)
        self.burp = BurpService(self.db, self.vault, self.scope_engine, self.findings_service)
        self.email = EmailReportService(self.db, self.vault)
        self.orchestrator = ScanOrchestrator(
            self.db,
            self.scope_engine,
            self.rate_governor,
            self.task_engine,
            self.findings_service,
            self.asset_repo,
            self.burp,
            email_service=self.email,
        )
        self.tool_manager = ToolManager(self.db)
        self.tool_help = ToolHelpService(self.db, self.tool_manager)
        self.reports = ReportGenerator(self.db, self.scope_engine, self.vault)
        self.email.reports = self.reports
        self.ai = AIService(self.db, self.vault)
        self.updater = UpdaterService(self.db)
        self.docker = DockerService()
        self.gcloud = GCloudSyncService(self.db)
