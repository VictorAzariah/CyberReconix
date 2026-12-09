"""
Directory discovery adapters (PathPlunderer, Gobuster, Feroxbuster) + built-in safe checker.
Strictly disables 403 bypasses, parameter fuzzing, credential guessing, and secret extraction.
"""

from __future__ import annotations

import json
import platform
import random
import string
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse

import httpx

from app.adapters.base import ExecutionResult, UnsafeArgumentError, probe_version, run_managed_subprocess
from app.config import detect_common_wordlist, find_executable
from app.core.rate_limiter import HostRateGovernor
from app.core.task_engine import TaskContext

FORBIDDEN_PATHPLUNDERER_FLAGS = {
    "--bypass-403",
    "--bypass-only",
    "--param-mine",
    "--secrets",
    "--thorough",
    "--smart",
    "fuzz",
    "xmlrpc",
    "cloud",
}


@dataclass
class DiscoveredEndpoint:
    url: str
    path: str
    status_code: int
    content_length: int
    content_type: str = ""
    source_tool: str = "builtin_safe_dir"


def find_pathplunderer(custom_path: Optional[str] = None) -> Optional[str]:
    extras = []
    if custom_path:
        extras.append(Path(custom_path))
    extras.extend([
        Path.home() / "PathPlunderer" / "PathPlunderer.py",
        Path.home() / "tools" / "PathPlunderer" / "PathPlunderer.py",
        Path("/opt/PathPlunderer/PathPlunderer.py"),
    ])
    found = find_executable(["pathplunderer", "pathplunderer.exe"], extras)
    return found


def find_gobuster(custom_path: Optional[str] = None) -> Optional[str]:
    extras = [Path(custom_path)] if custom_path else []
    extras.extend([
        Path.home() / "go" / "bin" / ("gobuster.exe" if platform.system() == "Windows" else "gobuster"),
        Path("/usr/bin/gobuster"),
    ])
    return find_executable(["gobuster", "gobuster.exe"], extras)


def find_feroxbuster(custom_path: Optional[str] = None) -> Optional[str]:
    extras = [Path(custom_path)] if custom_path else []
    extras.extend([Path("/usr/bin/feroxbuster"), Path("/usr/local/bin/feroxbuster")])
    return find_executable(["feroxbuster", "feroxbuster.exe"], extras)


def build_safe_pathplunderer_command(
    tool_path: str,
    target_url: str,
    wordlist_path: str,
    output_file: str,
    *,
    rate_limit_rps: float = 2.0,
    threads: int = 2,
    timeout_sec: int = 10,
) -> List[str]:
    """
    Build strictly constrained PathPlunderer `-m dir` command matching verified upstream CLI flags:
    - Forces `--no-recurse` and `--no-crawl` (defaults in upstream are ON!)
    - Forces explicit `--rate-limit` and small `-t` (upstream default is 50 threads, 0 rate limit!)
    - Never enables `--bypass-403`, `--param-mine`, `--secrets`, or `-m xmlrpc/fuzz/cloud`
    """
    safe_rps = max(0.5, min(float(rate_limit_rps), 10.0))
    safe_threads = max(1, min(int(threads), 4))
    prefix = [sys.executable, tool_path] if tool_path.lower().endswith(".py") else [tool_path]
    args = prefix + [
        "-m",
        "dir",
        "-u",
        target_url,
        "-w",
        wordlist_path,
        "-t",
        str(safe_threads),
        "--rate-limit",
        str(safe_rps),
        "--timeout",
        str(max(2, min(int(timeout_sec), 30))),
        "--no-recurse",
        "--no-crawl",
        "--np",
        "--nc",
        "-q",
        "-o",
        output_file,
        "--json",
    ]
    for tok in args:
        if tok in FORBIDDEN_PATHPLUNDERER_FLAGS:
            raise UnsafeArgumentError(f"Disallowed PathPlunderer argument: {tok}")
    return args


def build_safe_gobuster_command(
    gobuster_bin: str,
    target_url: str,
    wordlist_path: str,
    *,
    rate_limit_rps: float = 2.0,
    threads: int = 2,
) -> List[str]:
    safe_threads = max(1, min(int(threads), 4))
    delay_ms = max(100, int((1.0 / max(0.2, rate_limit_rps)) * 1000 * safe_threads))
    return [
        gobuster_bin,
        "dir",
        "-u",
        target_url,
        "-w",
        wordlist_path,
        "-t",
        str(safe_threads),
        "--delay",
        f"{delay_ms}ms",
        "--no-progress",
        "-q",
    ]


def build_safe_feroxbuster_command(
    ferox_bin: str,
    target_url: str,
    wordlist_path: str,
    *,
    rate_limit_rps: float = 2.0,
    threads: int = 2,
) -> List[str]:
    safe_rps = max(1, min(int(round(rate_limit_rps)), 10))
    safe_threads = max(1, min(int(threads), 4))
    return [
        ferox_bin,
        "-u",
        target_url,
        "-w",
        wordlist_path,
        "-t",
        str(safe_threads),
        "--rate-limit",
        str(safe_rps),
        "-n",
        "--silent",
        "--json",
    ]


class BuiltinSafeDirectoryScanner:
    """
    Cross-platform, rate-governed directory/endpoint posture checker using HTTPX.
    Performs wildcard/soft-404 calibration before checking entries from the approved wordlist.
    """

    def __init__(self, rate_governor: HostRateGovernor) -> None:
        self.rate_governor = rate_governor

    async def scan(
        self,
        ctx: Optional[TaskContext],
        base_url: str,
        wordlist_path: str,
        *,
        rate_limit_rps: float = 2.0,
        timeout_sec: float = 8.0,
        max_entries: int = 5000,
    ) -> List[DiscoveredEndpoint]:
        wl_file = Path(wordlist_path)
        if not wl_file.is_file():
            raise FileNotFoundError(f"Wordlist not found: {wordlist_path}")

        words: List[str] = []
        for raw_line in wl_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            w = raw_line.strip().lstrip("/")
            if w and not w.startswith("#"):
                words.append(w)
                if len(words) >= max_entries:
                    break

        parsed = urlparse(base_url)
        host = parsed.hostname or base_url
        normalized_base = base_url.rstrip("/") + "/"

        discovered: List[DiscoveredEndpoint] = []
        async with httpx.AsyncClient(verify=False, follow_redirects=False, timeout=timeout_sec) as client:
            # Calibrate wildcard / soft-404 response
            rand_token = "".join(random.choices(string.ascii_lowercase + string.digits, k=14))
            soft_404_len: Optional[int] = None
            soft_404_status: Optional[int] = None
            try:
                async with self.rate_governor.throttle(host, per_host_rps=rate_limit_rps):
                    calib = await client.get(urljoin(normalized_base, f"__aegis_nonexistent_{rand_token}"))
                    if calib.status_code in (200, 301, 302):
                        soft_404_status = calib.status_code
                        soft_404_len = len(calib.content)
                        if ctx:
                            ctx.log(
                                f"Calibrated wildcard/catch-all response ({calib.status_code}, {soft_404_len} bytes); filtering identical hits.",
                                level="WARN",
                            )
            except httpx.HTTPError:
                pass

            total = len(words)
            for idx, word in enumerate(words, 1):
                if ctx:
                    await ctx.checkpoint()
                target_u = urljoin(normalized_base, word)
                try:
                    async with self.rate_governor.throttle(host, per_host_rps=rate_limit_rps):
                        resp = await client.get(target_u)
                except httpx.HTTPError:
                    continue

                if resp.status_code in (200, 204, 301, 302, 307, 401, 403):
                    body_len = len(resp.content)
                    if soft_404_status == resp.status_code and soft_404_len is not None and abs(body_len - soft_404_len) <= 16:
                        continue
                    discovered.append(
                        DiscoveredEndpoint(
                            url=target_u,
                            path="/" + word,
                            status_code=resp.status_code,
                            content_length=body_len,
                            content_type=resp.headers.get("content-type", ""),
                            source_tool="builtin_safe_dir",
                        )
                    )
                    if ctx:
                        ctx.log(f"[{resp.status_code}] {target_u} ({body_len} bytes)")
                if ctx and total > 0 and (idx % 10 == 0 or idx == total):
                    pct = round((idx / total) * 100.0, 1)
                    ctx.update(
                        progress=pct,
                        progress_indeterminate=0,
                        urls_discovered=len(discovered),
                        current_rate=self.rate_governor.current_observed_rps(),
                    )
        return discovered


class DirectoryDiscoveryService:
    """
    Orchestrates directory discovery with strict preference & fallback order:
    1. PathPlunderer (-m dir safe flags)
    2. Gobuster
    3. Feroxbuster
    4. Built-in safe rate-governed HTTPX checker (always available)
    """

    def __init__(self, rate_governor: HostRateGovernor) -> None:
        self.rate_governor = rate_governor
        self.builtin = BuiltinSafeDirectoryScanner(rate_governor)

    async def discover(
        self,
        ctx: Optional[TaskContext],
        base_url: str,
        *,
        preference: str = "auto",
        custom_wordlist: Optional[str] = None,
        rate_limit_rps: float = 2.0,
        custom_paths: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        wl_info = detect_common_wordlist(custom_wordlist)
        wordlist_path = wl_info.get("path")
        if not wordlist_path:
            raise FileNotFoundError("No common.txt or fallback directory wordlist found.")

        custom_paths = custom_paths or {}
        attempts: List[Dict[str, str]] = []
        order = (
            [preference]
            if preference in ("builtin", "pathplunderer", "gobuster", "feroxbuster")
            else ["pathplunderer", "gobuster", "feroxbuster", "builtin"]
        )
        if preference != "builtin" and "builtin" not in order:
            order.append("builtin")

        for tool in order:
            if ctx:
                await ctx.checkpoint()
            if tool == "pathplunderer":
                bin_path = find_pathplunderer(custom_paths.get("pathplunderer"))
                if not bin_path:
                    attempts.append({"tool": "pathplunderer", "status": "unavailable", "detail": "PathPlunderer not installed"})
                    if ctx:
                        ctx.log("PathPlunderer unavailable; falling back to next compatible tool.", level="WARN")
                    continue
                try:
                    with tempfile.TemporaryDirectory(prefix="aegis_pp_") as tmpdir:
                        out_txt = str(Path(tmpdir) / "pp_out.txt")
                        args = build_safe_pathplunderer_command(bin_path, base_url, wordlist_path, out_txt, rate_limit_rps=rate_limit_rps)
                        ver = (await probe_version(bin_path, ["--version"])) or "4.x"
                        res = await run_managed_subprocess(ctx, args, cwd=tmpdir, timeout_sec=300.0, tool_version=ver)
                        if res.exit_code == 0:
                            eps = self._parse_pathplunderer_output(tmpdir, base_url, res.stdout)
                            return {"tool_used": "pathplunderer", "wordlist": wl_info, "attempts": attempts, "endpoints": eps, "execution": res}
                        attempts.append({"tool": "pathplunderer", "status": "failed", "detail": f"Exit code {res.exit_code}"})
                except Exception as exc:
                    attempts.append({"tool": "pathplunderer", "status": "failed", "detail": str(exc)})

            elif tool == "gobuster":
                bin_path = find_gobuster(custom_paths.get("gobuster"))
                if not bin_path:
                    attempts.append({"tool": "gobuster", "status": "unavailable", "detail": "Gobuster not installed"})
                    continue
                try:
                    with tempfile.TemporaryDirectory(prefix="aegis_gb_") as tmpdir:
                        args = build_safe_gobuster_command(bin_path, base_url, wordlist_path, rate_limit_rps=rate_limit_rps)
                        ver = (await probe_version(bin_path, ["version"])) or "unknown"
                        res = await run_managed_subprocess(ctx, args, cwd=tmpdir, timeout_sec=300.0, tool_version=ver)
                        if res.exit_code == 0:
                            eps = self._parse_gobuster_output(res.stdout, base_url)
                            return {"tool_used": "gobuster", "wordlist": wl_info, "attempts": attempts, "endpoints": eps, "execution": res}
                        attempts.append({"tool": "gobuster", "status": "failed", "detail": f"Exit code {res.exit_code}"})
                except Exception as exc:
                    attempts.append({"tool": "gobuster", "status": "failed", "detail": str(exc)})

            elif tool == "feroxbuster":
                bin_path = find_feroxbuster(custom_paths.get("feroxbuster"))
                if not bin_path:
                    attempts.append({"tool": "feroxbuster", "status": "unavailable", "detail": "Feroxbuster not installed"})
                    continue
                try:
                    with tempfile.TemporaryDirectory(prefix="aegis_fx_") as tmpdir:
                        args = build_safe_feroxbuster_command(bin_path, base_url, wordlist_path, rate_limit_rps=rate_limit_rps)
                        ver = (await probe_version(bin_path, ["--version"])) or "unknown"
                        res = await run_managed_subprocess(ctx, args, cwd=tmpdir, timeout_sec=300.0, tool_version=ver)
                        if res.exit_code == 0:
                            eps = self._parse_ferox_output(res.stdout)
                            return {"tool_used": "feroxbuster", "wordlist": wl_info, "attempts": attempts, "endpoints": eps, "execution": res}
                        attempts.append({"tool": "feroxbuster", "status": "failed", "detail": f"Exit code {res.exit_code}"})
                except Exception as exc:
                    attempts.append({"tool": "feroxbuster", "status": "failed", "detail": str(exc)})

            elif tool == "builtin":
                if ctx:
                    ctx.log(f"Running built-in rate-governed directory discovery using wordlist ({wl_info['source']}: {wordlist_path})")
                    ctx.update(executed_command=f"builtin_safe_dir --url {base_url} --wordlist {wordlist_path} --rate {rate_limit_rps}/s", status="running")
                eps = await self.builtin.scan(ctx, base_url, wordlist_path, rate_limit_rps=rate_limit_rps)
                attempts.append({"tool": "builtin_safe_dir", "status": "completed", "detail": f"Found {len(eps)} endpoints"})
                return {"tool_used": "builtin_safe_dir", "wordlist": wl_info, "attempts": attempts, "endpoints": eps, "execution": None}

        return {"tool_used": "none", "wordlist": wl_info, "attempts": attempts, "endpoints": [], "execution": None}

    @staticmethod
    def _parse_pathplunderer_output(tmpdir: str, base_url: str, stdout: str) -> List[DiscoveredEndpoint]:
        eps: List[DiscoveredEndpoint] = []
        for jf in Path(tmpdir).glob("*.json"):
            try:
                data = json.loads(jf.read_text(encoding="utf-8", errors="ignore"))
                items = data if isinstance(data, list) else data.get("results", [])
                for item in items:
                    u = str(item.get("url", ""))
                    if u:
                        eps.append(
                            DiscoveredEndpoint(
                                url=u,
                                path=urlparse(u).path or "/",
                                status_code=int(item.get("status", 200)),
                                content_length=int(item.get("length", 0)),
                                source_tool="pathplunderer",
                            )
                        )
            except Exception:
                continue
        return eps

    @staticmethod
    def _parse_gobuster_output(stdout: str, base_url: str) -> List[DiscoveredEndpoint]:
        eps: List[DiscoveredEndpoint] = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line or "(Status:" not in line:
                continue
            parts = line.split()
            path = parts[0]
            status = 200
            for p in parts:
                if p.rstrip(")").isdigit():
                    status = int(p.rstrip(")"))
                    break
            eps.append(
                DiscoveredEndpoint(
                    url=urljoin(base_url.rstrip("/") + "/", path.lstrip("/")),
                    path=path,
                    status_code=status,
                    content_length=0,
                    source_tool="gobuster",
                )
            )
        return eps

    @staticmethod
    def _parse_ferox_output(stdout: str) -> List[DiscoveredEndpoint]:
        eps: List[DiscoveredEndpoint] = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                obj = json.loads(line)
                if obj.get("type") == "response" or "url" in obj:
                    u = str(obj.get("url", ""))
                    if u:
                        eps.append(
                            DiscoveredEndpoint(
                                url=u,
                                path=urlparse(u).path or "/",
                                status_code=int(obj.get("status", 200)),
                                content_length=int(obj.get("content_length", 0)),
                                source_tool="feroxbuster",
                            )
                        )
            except Exception:
                continue
        return eps
