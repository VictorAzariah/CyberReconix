"""Safe, rate-limited Nuclei adapter strictly restricted to non-intrusive templates."""

from __future__ import annotations

import json
import os
import platform
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.adapters.base import ExecutionResult, UnsafeArgumentError, probe_version, run_managed_subprocess
from app.config import EXCLUDED_NUCLEI_TAGS, SAFE_NUCLEI_TAGS, find_executable
from app.core.risk_profiles import ALWAYS_FORBIDDEN_NUCLEI_TAGS, get_risk_profile
from app.core.task_engine import TaskContext

FORBIDDEN_NUCLEI_TAGS = {"dos", "fuzz", "intrusive", "exploit", "bruteforce", "brute-force", "sqli", "rce", "xss"}


@dataclass
class NucleiFindingRecord:
    template_id: str
    name: str
    severity: str
    matched_at: str
    host: str
    description: str = ""
    reference: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    matcher_name: str = ""
    cve: str = ""
    cwe: str = ""


def find_nuclei(custom_path: Optional[str] = None) -> Optional[str]:
    extras = []
    if custom_path:
        extras.append(Path(custom_path))
    extras.extend([
        Path.home() / "go" / "bin" / ("nuclei.exe" if platform.system() == "Windows" else "nuclei"),
        Path("/usr/bin/nuclei"),
        Path("/usr/local/bin/nuclei"),
    ])
    return find_executable(["nuclei", "nuclei.exe"], extras)


def find_nuclei_templates() -> Optional[Path]:
    env_dir = os.environ.get("NUCLEI_TEMPLATES_DIR", "").strip()
    candidates = ([Path(env_dir)] if env_dir else []) + [
        Path.home() / "nuclei-templates",
        Path.home() / ".local" / "share" / "nuclei-templates",
        Path("/root/nuclei-templates"),
        Path("/usr/share/nuclei-templates"),
        Path("/opt/nuclei-templates"),
    ]
    for d in candidates:
        try:
            if d.is_dir() and any(d.iterdir()):
                return d
        except OSError:
            continue
    return None


def build_safe_nuclei_command(
    nuclei_bin: str,
    target_url: str,
    *,
    rate_limit_rps: Optional[float] = None,
    concurrency: Optional[int] = None,
    tags: Optional[List[str]] = None,
    risk_level: str = "low",
    extra_args: Optional[List[str]] = None,
) -> List[str]:
    """
    Construct risk-aware Nuclei invocation:
    - LOW: safe tags only (`misconfig,exposure,ssl,tls,tech`), conservative 1 req/s
    - MEDIUM: full standard target scan (`nuclei -u <target>`) excluding `dos,exploit,bruteforce,fuzz`
    - HIGH: intensive non-DoS coverage excluding `dos,exploit,bruteforce`
    """
    prof = get_risk_profile(risk_level)
    chosen_tags = [t.strip().lower() for t in (tags if tags is not None else prof.nuclei_tags) if t.strip()]
    for t in chosen_tags:
        if t in ALWAYS_FORBIDDEN_NUCLEI_TAGS or (prof.level == "low" and t in FORBIDDEN_NUCLEI_TAGS):
            raise UnsafeArgumentError(f"Disallowed Nuclei tag requested: {t}")

    safe_rps = max(1, min(int(round(rate_limit_rps if rate_limit_rps is not None else prof.nuclei_rate_limit)), 15))
    safe_conc = max(1, min(int(concurrency if concurrency is not None else prof.nuclei_concurrency), 8))

    cmd = [nuclei_bin, "-u", target_url]
    if chosen_tags:
        cmd.extend(["-tags", ",".join(chosen_tags)])
    cmd.extend(["-etags", ",".join(prof.nuclei_exclude_tags)])
    cmd.extend([
        "-rl",
        str(safe_rps),
        "-c",
        str(safe_conc),
        "-timeout",
        "5",
        "-retries",
        "1",
        "-duc",
        "-jsonl",
        "-silent",
        "-nc",
    ])
    for tok in extra_args or []:
        t = tok.strip()
        if not t:
            continue
        if any(c in t for c in (";", "&", "|", "`", "$", "\n", "\r")):
            raise UnsafeArgumentError(f"Disallowed shell character in Nuclei arg: {t}")
        cmd.append(t)
    return cmd


def parse_nuclei_jsonl(raw_output: str) -> List[NucleiFindingRecord]:
    findings: List[NucleiFindingRecord] = []
    for line in raw_output.splitlines():
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            obj: Dict[str, Any] = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = obj.get("info") or {}
        cls = info.get("classification") or {}
        cves = cls.get("cve-id") or []
        cwes = cls.get("cwe-id") or []
        cve_str = cves[0] if isinstance(cves, list) and cves else (str(cves) if cves else "")
        cwe_str = cwes[0] if isinstance(cwes, list) and cwes else (str(cwes) if cwes else "")
        findings.append(
            NucleiFindingRecord(
                template_id=str(obj.get("template-id", "")),
                name=str(info.get("name", obj.get("template-id", "Nuclei Detection"))),
                severity=str(info.get("severity", "informational")).lower(),
                matched_at=str(obj.get("matched-at", obj.get("host", ""))),
                host=str(obj.get("host", "")),
                description=str(info.get("description", "")),
                reference=list(info.get("reference") or []),
                tags=list(info.get("tags") or []),
                matcher_name=str(obj.get("matcher-name", "")),
                cve=cve_str,
                cwe=cwe_str,
            )
        )
    return findings


class NucleiAdapter:
    """Optional external Nuclei adapter with conservative defaults."""

    def __init__(self, custom_path: Optional[str] = None) -> None:
        self.binary = find_nuclei(custom_path)

    def is_available(self) -> bool:
        return self.binary is not None

    async def get_version(self) -> str:
        if not self.binary:
            return "not_installed"
        return (await probe_version(self.binary, ["-version"])) or "unknown"

    async def scan_target(
        self,
        ctx: Optional[TaskContext],
        target_url: str,
        *,
        rate_limit_rps: Optional[float] = None,
        risk_level: str = "low",
        timeout_sec: float = 300.0,
    ) -> tuple[ExecutionResult, List[NucleiFindingRecord]]:
        if not self.binary:
            raise FileNotFoundError("Nuclei binary is not installed on this host.")
        ver = await self.get_version()
        if not find_nuclei_templates():
            from app.core.database import utcnow_iso
            now = utcnow_iso()
            return (
                ExecutionResult(
                    command=[self.binary, "-u", target_url, "-duc"],
                    cwd=".",
                    tool_version=ver,
                    exit_code=0,
                    stdout="",
                    stderr="Nuclei templates not installed locally (~/nuclei-templates); skipping template download during scan.",
                    started_at=now,
                    finished_at=now,
                    duration_sec=0.0,
                ),
                [],
            )
        args = build_safe_nuclei_command(self.binary, target_url, rate_limit_rps=rate_limit_rps, risk_level=risk_level)
        with tempfile.TemporaryDirectory(prefix="cyberreconix_nuclei_") as tmpdir:
            res = await run_managed_subprocess(ctx, args, cwd=tmpdir, timeout_sec=timeout_sec, tool_version=ver)
        return res, parse_nuclei_jsonl(res.stdout)
