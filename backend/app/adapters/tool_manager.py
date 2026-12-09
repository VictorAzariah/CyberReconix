"""Cross-platform Tool Manager: detection, version reporting, compatibility, and install verification."""

from __future__ import annotations

import platform
from dataclasses import asdict
from typing import Any, Dict, List, Optional

from app.adapters.base import ToolInfo, probe_version
from app.adapters.endpoint_galaxy import find_endpoint_galaxy
from app.adapters.nmap_adapter import find_nmap, has_raw_socket_privileges
from app.adapters.nuclei_adapter import find_nuclei
from app.adapters.path_discovery import find_feroxbuster, find_gobuster, find_pathplunderer
from app.adapters.trivy_adapter import find_trivy
from app.config import detect_common_wordlist, find_executable


TOOL_REGISTRY = [
    {
        "name": "nmap",
        "display_name": "Nmap",
        "mandatory": False,
        "latest": "7.95",
        "description": "Network port discovery and safe -sV -sC service enumeration.",
        "install": {
            "windows": "winget install Insecure.Nmap",
            "linux": "sudo apt update && sudo apt install -y nmap",
        },
    },
    {
        "name": "nuclei",
        "display_name": "Nuclei",
        "mandatory": False,
        "latest": "3.3.x",
        "description": "Template-based scanner restricted in AegisScope to safe misconfig/exposure/TLS/tech tags.",
        "install": {
            "windows": "go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
            "linux": "sudo apt install -y nuclei  # or official GitHub release",
        },
    },
    {
        "name": "pathplunderer",
        "display_name": "PathPlunderer",
        "mandatory": False,
        "latest": "4.2",
        "description": "Primary external directory discovery adapter (run strictly with -m dir --no-recurse --no-crawl).",
        "install": {
            "windows": "git clone https://github.com/VictorAzariah/PathPlunderer && pip install -r PathPlunderer/requirements.txt",
            "linux": "git clone https://github.com/VictorAzariah/PathPlunderer && pip3 install -r PathPlunderer/requirements.txt",
        },
    },
    {
        "name": "gobuster",
        "display_name": "Gobuster",
        "mandatory": False,
        "latest": "3.6",
        "description": "Fallback directory discovery tool.",
        "install": {
            "windows": "go install github.com/OJ/gobuster/v3@latest",
            "linux": "sudo apt install -y gobuster",
        },
    },
    {
        "name": "feroxbuster",
        "display_name": "Feroxbuster",
        "mandatory": False,
        "latest": "2.11",
        "description": "Secondary fallback directory discovery tool.",
        "install": {
            "windows": "winget install epi052.feroxbuster",
            "linux": "sudo apt install -y feroxbuster",
        },
    },
    {
        "name": "endpoint_galaxy",
        "display_name": "EndpointGalaxy",
        "mandatory": False,
        "latest": "4.0",
        "description": "Optional passive subdomain & attack surface enrichment tool.",
        "install": {
            "windows": "git clone https://github.com/VictorAzariah/EndpointGalaxy && pip install -r EndpointGalaxy/requirements.txt",
            "linux": "git clone https://github.com/VictorAzariah/EndpointGalaxy && pip3 install -r EndpointGalaxy/requirements.txt",
        },
    },
    {
        "name": "trivy",
        "display_name": "Trivy",
        "mandatory": False,
        "latest": "0.58.x",
        "description": "Container image, repository, and Infrastructure-as-Code vulnerability scanner.",
        "install": {
            "windows": "winget install AquaSecurity.Trivy",
            "linux": "sudo apt install -y trivy  # or Aqua Security official apt repo",
        },
    },
    {
        "name": "git",
        "display_name": "Git",
        "mandatory": False,
        "latest": "2.47+",
        "description": "Version control for repository management and release updates.",
        "install": {
            "windows": "winget install Git.Git",
            "linux": "sudo apt install -y git",
        },
    },
]


class ToolManager:
    """Detects installed tools, reports versions/compatibility, and surfaces official install paths."""

    def _resolve_tool_path(self, name: str, custom_paths: Dict[str, str]) -> Optional[str]:
        custom = custom_paths.get(name)
        if name == "nmap":
            return find_nmap(custom)
        if name == "nuclei":
            return find_nuclei(custom)
        if name == "pathplunderer":
            return find_pathplunderer(custom)
        if name == "gobuster":
            return find_gobuster(custom)
        if name == "feroxbuster":
            return find_feroxbuster(custom)
        if name == "endpoint_galaxy":
            return find_endpoint_galaxy(custom)
        if name == "trivy":
            return find_trivy(custom)
        if name == "git":
            from pathlib import Path
            extras = [Path(custom)] if custom else []
            if platform.system() == "Windows":
                extras.extend([
                    Path(r"C:\Program Files\Git\cmd\git.exe"),
                    Path(r"C:\Program Files\Microsoft Visual Studio\18\Community\Common7\IDE\CommonExtensions\Microsoft\TeamFoundation\Team Explorer\Git\cmd\git.exe"),
                ])
            return find_executable(["git", "git.exe"], extras)
        return None

    async def check_tool(self, name: str, custom_paths: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        custom_paths = custom_paths or {}
        meta = next((t for t in TOOL_REGISTRY if t["name"] == name), None)
        if not meta:
            raise ValueError(f"Unknown tool: {name}")

        exe = self._resolve_tool_path(name, custom_paths)
        installed = exe is not None
        version: Optional[str] = None
        compat_note = "Compatible"

        if installed and exe:
            if name == "nmap":
                version = await probe_version(exe, ["--version"])
                if not has_raw_socket_privileges():
                    compat_note = "Installed (unprivileged: TCP Connect -sT fallback active; run with admin/Npcap or root for -sS)"
            elif name == "nuclei":
                version = await probe_version(exe, ["-version"])
            elif name == "gobuster":
                version = await probe_version(exe, ["version"])
            elif name in ("pathplunderer", "endpoint_galaxy"):
                version = meta["latest"]
            else:
                version = await probe_version(exe, ["--version"])
        else:
            compat_note = "Not installed — built-in AegisScope safe internal checks remain active where applicable."

        info = ToolInfo(
            name=name,
            display_name=meta["display_name"],
            mandatory=bool(meta["mandatory"]),
            installed=installed,
            executable_path=exe,
            version=version,
            latest_known_version=meta["latest"],
            update_available=False,
            compatible=True,
            compatibility_note=compat_note,
            install_instructions=meta["install"],
        )
        out = asdict(info)
        out["description"] = meta["description"]
        return out

    async def check_all(self, custom_paths: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        import asyncio
        tools = list(await asyncio.gather(*(self.check_tool(entry["name"], custom_paths) for entry in TOOL_REGISTRY)))
        # Add built-in capabilities & wordlist status
        wl = detect_common_wordlist((custom_paths or {}).get("wordlist"))
        return {
            "platform": platform.system(),
            "tools": tools,
            "wordlist": wl,
            "builtin_modules": [
                {"name": "scope_engine", "status": "active", "description": "Deterministic IP / CIDR / domain scope & rate governor"},
                {"name": "web_assessor", "status": "active", "description": "Built-in HTTP / TLS / headers / CORS / cookie / config inspector"},
                {"name": "discovery_osint", "status": "active", "description": "Built-in DNS / CT passive subdomain & wildcard analyzer"},
                {"name": "builtin_safe_dir", "status": "active", "description": "Built-in rate-governed directory discovery fallback"},
                {"name": "report_generator", "status": "active", "description": "Built-in HTML, DOCX, and PDF report engine"},
            ],
        }
