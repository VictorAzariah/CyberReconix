"""Passive-only EndpointGalaxy adapter for optional external enrichment."""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path
from typing import List, Optional

from app.adapters.base import ExecutionResult, probe_version, run_managed_subprocess
from app.config import find_executable
from app.core.task_engine import TaskContext


def find_endpoint_galaxy(custom_path: Optional[str] = None) -> Optional[str]:
    extras = [Path(custom_path)] if custom_path else []
    extras.extend([
        Path.home() / "EndpointGalaxy" / "endpoint_galaxy.py",
        Path.home() / "tools" / "EndpointGalaxy" / "endpoint_galaxy.py",
        Path("/opt/EndpointGalaxy/endpoint_galaxy.py"),
    ])
    return find_executable(["endpoint_galaxy", "endpoint-galaxy"], extras)


def build_passive_endpoint_galaxy_command(tool_path: str, domain: str, company_name: str = "") -> List[str]:
    """
    Build strictly passive EndpointGalaxy command based on verified CLI parser flags.
    Active bruteforcing, zone transfers, permutations, and external active tools are disabled.
    """
    prefix = [sys.executable, tool_path] if tool_path.lower().endswith(".py") else [tool_path]
    args = prefix + [
        domain,
        "--mode",
        "subdomains",
        "--no-external-tools",
        "--no-amass-active",
        "--no-zone-transfer",
        "--no-bruteforce",
        "--no-permutations",
    ]
    if company_name.strip():
        args.extend(["--company", company_name.strip()])
    return args


class EndpointGalaxyAdapter:
    def __init__(self, custom_path: Optional[str] = None) -> None:
        self.binary = find_endpoint_galaxy(custom_path)

    def is_available(self) -> bool:
        return self.binary is not None

    async def get_version(self) -> str:
        if not self.binary:
            return "not_installed"
        return (await probe_version(self.binary, ["--help"])) and "4.x" or "installed"

    async def run_passive(
        self,
        ctx: Optional[TaskContext],
        domain: str,
        company_name: str = "",
    ) -> tuple[ExecutionResult, List[str]]:
        if not self.binary:
            raise FileNotFoundError("EndpointGalaxy is not installed on this host.")
        args = build_passive_endpoint_galaxy_command(self.binary, domain, company_name)
        with tempfile.TemporaryDirectory(prefix="aegis_eg_") as tmpdir:
            res = await run_managed_subprocess(ctx, args, cwd=tmpdir, timeout_sec=180.0, tool_version="4.x")
            sub_file = Path(tmpdir) / domain / "subdomains.txt"
            subs: List[str] = []
            if sub_file.is_file():
                subs = [ln.strip().lower() for ln in sub_file.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.strip()]
            return res, sorted(set(subs))
