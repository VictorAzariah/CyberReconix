"""
CyberReconix Tool Help & Documentation Engine:
Retrieves authentic installed `--help` / `-h` / subcommand usage and versions
cleanly without ever launching a scan or executing arbitrary shell strings.
"""

from __future__ import annotations

import asyncio
import os
import platform
import re
import shutil
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.adapters.base import extract_clean_version
from app.adapters.tool_registry import TOOL_BY_NAME, TOOL_REGISTRY
from app.config import PROJECT_ROOT
from app.core.database import Database, utcnow_iso

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text or "")


def _format_cmd(args: List[str]) -> str:
    return " ".join(args)


def _read_burp_install_version(exe_path: str) -> str:
    try:
        conf = Path(exe_path).resolve().parent / ".install4j" / "i4jparams.conf"
        if conf.is_file():
            txt = conf.read_text(encoding="utf-8", errors="ignore")
            m = re.search(r'applicationVersion="([^"]+)"', txt)
            if m:
                return m.group(1)
    except Exception:
        pass
    return "installed"


class ToolHelpService:
    """Fetches, caches, and formats real CLI help output and metadata for every integrated tool."""

    def __init__(self, db: Database, tool_manager: Any) -> None:
        self.db = db
        self.tool_manager = tool_manager

    async def _exec_help_args(self, args: List[str], *, via_wsl: bool = False, timeout: float = 10.0) -> tuple[int, str]:
        full_args = args
        child_env: Optional[Dict[str, str]] = None
        if via_wsl:
            # Map Windows execution into Kali WSL safely using array args without shell interpolation
            full_args = ["wsl", "-d", "kali-linux", "-e", *args]
        else:
            child_env = os.environ.copy()
            vendor_paths = [
                str(PROJECT_ROOT / "backend"),
                str(PROJECT_ROOT / "backend" / "vendor" / "pathplunderer"),
                str(PROJECT_ROOT / "backend" / "vendor" / "endpointgalaxy"),
            ]
            existing_pp = child_env.get("PYTHONPATH", "")
            child_env["PYTHONPATH"] = os.pathsep.join(vendor_paths + ([existing_pp] if existing_pp else []))
        proc = None
        try:
            proc = await asyncio.create_subprocess_exec(
                *full_args,
                env=child_env,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
            text = (out or b"").decode("utf-8", errors="replace")
            err_text = (err or b"").decode("utf-8", errors="replace")
            combined = text if len(text.strip()) >= len(err_text.strip()) else (f"{text}\n{err_text}".strip())
            if text.strip() and err_text.strip() and err_text.strip() not in text:
                combined = f"{text.strip()}\n\n{err_text.strip()}"
            return (proc.returncode if proc.returncode is not None else 0), strip_ansi(combined).strip()
        except asyncio.TimeoutError:
            if proc is not None and proc.returncode is None:
                try:
                    proc.kill()
                    await proc.communicate()
                except Exception:
                    pass
            return -1, "Timed out retrieving tool help output."
        except Exception as exc:
            return -1, f"Failed executing help command: {exc}"

    async def get_tool_help(
        self,
        tool_name: str,
        *,
        subcommand: str = "",
        refresh: bool = False,
        custom_paths: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        key = tool_name.strip().lower()
        meta = TOOL_BY_NAME.get(key)
        if not meta:
            raise ValueError(f"Unknown tool: {tool_name}")

        sub = (subcommand or "").strip()
        sub_map: Dict[str, List[str]] = meta.get("subcommands") or {}
        if sub and sub not in sub_map:
            raise ValueError(f"Unsupported subcommand '{sub}' for {key}. Valid: {list(sub_map.keys())}")

        cache_key = f"{key}:{sub or '_default'}"
        if not refresh:
            cached = self.db.get_cached_tool_help(cache_key)
            if cached and cached.get("raw_output"):
                info = await self.tool_manager.check_tool(key, custom_paths or {})
                return {
                    **self._build_metadata_payload(meta, info, sub),
                    "version": cached.get("version") or info.get("version") or "",
                    "executable_path": cached.get("executable_path") or info.get("executable_path") or "",
                    "help_source": cached.get("help_source") or "cache",
                    "raw_output": cached["raw_output"],
                    "cached": True,
                    "cached_at": cached["cached_at"],
                }

        wsl_map = self.tool_manager._probe_kali_wsl_binaries() if platform.system() == "Windows" else None
        info = await self.tool_manager.check_tool(key, custom_paths or {}, wsl_map=wsl_map)

        help_flags = list(sub_map[sub]) if sub else list(meta.get("help_command") or ["--help"])
        exe = info.get("executable_path")
        help_source = "fallback_docs"
        cmd_display = _format_cmd([key, *help_flags])
        raw_output = ""
        version_str = info.get("version") or ""

        if key == "burpsuite":
            if exe:
                version_str = _read_burp_install_version(exe)
                help_source = "local_metadata"
            raw_output = (
                f"Burp Suite Integration Help ({version_str or 'Not detected locally'})\n"
                f"Executable: {exe or 'Not configured'}\n\n"
                "Operational Modes in CyberReconix:\n"
                "  1. Proxy Forwarding Mode (Community & Professional):\n"
                "     - Dedicated proxy listener (default http://127.0.0.1:8080)\n"
                "     - CyberReconix routes authorized web/crawler HTTP requests ONLY when Burp Integration is enabled\n"
                "     - Global Windows OS proxy settings are NEVER modified\n"
                "     - Supports custom Burp CA certificate path (.der/.pem) for controlled HTTPS interception\n\n"
                "  2. REST API Correlation Mode (Burp Suite Professional / Custom Montoya API Extensions):\n"
                "     - Default loopback URL: http://127.0.0.1:1337\n"
                "     - Endpoints used: GET /<api_key>/v0.1/, GET /<api_key>/v0.1/scan/<id>\n"
                "     - API keys are encrypted via OS DPAPI / 0o600 SecretVault and never logged\n"
                "     - Burp Suite Community Edition does NOT bundle the native Pro REST API daemon\n"
            )
        elif key in ("pathplunderer", "endpoint_galaxy"):
            mod_name = "pathplunderer" if key == "pathplunderer" else "endpointgalaxy"
            cmd = [sys.executable, "-m", mod_name, *help_flags]
            cmd_display = _format_cmd(cmd)
            _, out = await self._exec_help_args(cmd, via_wsl=False)
            if out:
                raw_output = out
                help_source = "local"
        elif exe:
            cmd = [exe, *help_flags]
            cmd_display = _format_cmd(cmd)
            _, out = await self._exec_help_args(cmd, via_wsl=False)
            if out:
                raw_output = out
                help_source = "local"
        elif platform.system() == "Windows" and wsl_map and shutil.which("wsl"):
            wsl_bin = next((wsl_map.get(b) for b in meta.get("bin_names", []) if wsl_map.get(b)), None)
            if wsl_bin:
                cmd = [wsl_bin, *help_flags]
                cmd_display = f"wsl -d kali-linux -e {_format_cmd(cmd)}"
                _, out = await self._exec_help_args(cmd, via_wsl=True, timeout=18.0)
                if out:
                    raw_output = out
                    help_source = "kali_wsl"
                    if not version_str:
                        raw_vcmd = meta.get("version_command")
                        vflags = list(raw_vcmd) if raw_vcmd is not None else ["--version"]
                        if vflags:
                            _, vout = await self._exec_help_args([wsl_bin, *vflags], via_wsl=True, timeout=10.0)
                            if vout:
                                version_str = extract_clean_version(vout)
                        elif key == "rpcinfo":
                            version_str = "rpcbind (system)"

        docker_service = meta.get("docker_service")
        if not raw_output and docker_service and docker_service != "backend":
            container_name = f"cyberreconix-{docker_service}"
            d_help = await asyncio.to_thread(
                self._exec_docker_help_sync,
                container_name,
                list(meta.get("bin_names") or [key]),
                help_flags,
                meta.get("version_command"),
            )
            if d_help.get("raw_output"):
                raw_output = d_help["raw_output"]
                help_source = f"docker:{docker_service}"
                cmd_display = d_help.get("cmd_display") or cmd_display
                exe = exe or d_help.get("executable_path") or ""
                if not version_str and d_help.get("version"):
                    version_str = d_help["version"]

        if not raw_output:
            help_source = "missing_tool_docs"
            ex_lines = "\n".join(f"  $ {ex}" for ex in (meta.get("usage_examples") or []))
            raw_output = (
                f"[{meta['display_name']}] Binary is not installed natively in this environment.\n\n"
                f"Summary: {meta['description']}\n"
                f"Risk Classification: {meta.get('risk_classification', 'low')}\n"
                f"Default Rate Limit: {meta.get('default_rate_limit', 'conservative')}\n"
                f"Windows Install: {meta['install'].get('windows', 'N/A')}\n"
                f"Linux / Kali Install: {meta['install'].get('linux', 'N/A')}\n\n"
                f"Reference Usage Examples:\n{ex_lines}\n"
            )

        saved = self.db.save_cached_tool_help(
            cache_key=cache_key,
            tool_name=key,
            subcommand=sub,
            version=version_str,
            executable_path=exe or "",
            help_source=help_source,
            raw_output=raw_output,
        )
        return {
            **self._build_metadata_payload(meta, info, sub),
            "version": version_str,
            "executable_path": exe or "",
            "help_source": help_source,
            "help_command_str": cmd_display,
            "raw_output": raw_output,
            "cached": False,
            "cached_at": saved["cached_at"],
        }

    def _exec_docker_help_sync(
        self,
        container_name: str,
        bin_names: List[str],
        help_flags: List[str],
        version_command: Any,
    ) -> Dict[str, str]:
        try:
            import docker  # type: ignore

            client = docker.from_env(timeout=5)
            try:
                container = client.containers.get(container_name)
                if getattr(container, "status", "") != "running":
                    return {}
                found_bin = ""
                for candidate in bin_names:
                    rc, out_b = container.exec_run(["sh", "-c", f'command -v "$1"', "_", candidate], demux=False)
                    if rc == 0 and out_b:
                        found_bin = out_b.decode("utf-8", errors="ignore").strip().splitlines()[0]
                        if found_bin:
                            break
                if not found_bin:
                    return {}
                _, help_bytes = container.exec_run([found_bin, *help_flags], demux=False)
                raw_help = strip_ansi((help_bytes or b"").decode("utf-8", errors="replace")).strip()
                ver_str = ""
                vflags = list(version_command) if version_command is not None else ["--version"]
                if vflags:
                    _, ver_bytes = container.exec_run([found_bin, *vflags], demux=False)
                    ver_str = extract_clean_version((ver_bytes or b"").decode("utf-8", errors="replace"))
                return {
                    "raw_output": raw_help,
                    "executable_path": found_bin,
                    "cmd_display": f"docker exec {container_name} {found_bin} {' '.join(help_flags)}",
                    "version": ver_str,
                }
            finally:
                client.close()
        except Exception:
            return {}

    def _build_metadata_payload(self, meta: Dict[str, Any], info: Dict[str, Any], subcommand: str) -> Dict[str, Any]:
        return {
            "tool": meta["name"],
            "display_name": meta["display_name"],
            "category": meta.get("category", "web"),
            "categories": meta.get("categories", []),
            "installed": bool(info.get("installed")),
            "kali_wsl_available": info.get("kali_wsl_available"),
            "docker_available": info.get("docker_available"),
            "description": meta["description"],
            "subcommands": sorted((meta.get("subcommands") or {}).keys()),
            "active_subcommand": subcommand,
            "help_flags": meta.get("help_command", ["--help"]),
            "usage_examples": meta.get("usage_examples", []),
            "official_repo": meta.get("official_repo", ""),
            "docs_url": meta.get("docs_url", ""),
            "license": meta.get("license", ""),
            "supported_os": meta.get("supported_os", []),
            "supported_install_modes": meta.get("supported_install_modes", []),
            "input_formats": meta.get("input_formats", []),
            "output_formats": meta.get("output_formats", []),
            "default_rate_limit": meta.get("default_rate_limit", ""),
            "timeout_sec": meta.get("timeout_sec", 120),
            "risk_classification": meta.get("risk_classification", "low"),
            "supported_profiles": meta.get("supported_profiles", []),
            "install_instructions": meta.get("install", {}),
        }

    def list_help_catalog(self) -> List[Dict[str, Any]]:
        return [
            {
                "name": e["name"],
                "display_name": e["display_name"],
                "category": e.get("category", "web"),
                "categories": e.get("categories", []),
                "description": e["description"],
                "subcommands": sorted((e.get("subcommands") or {}).keys()),
                "risk_classification": e.get("risk_classification", "low"),
                "official_repo": e.get("official_repo", ""),
            }
            for e in TOOL_REGISTRY
        ]
