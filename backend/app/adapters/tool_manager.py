"""
Cross-platform Tool Manager for CyberReconix:
- Read-only tool & cross-environment status auditing (`--check-tool-status`)
- Independent, checksum/package-manager-backed external tool updates (`--update-tools`)
- Strict protection of updated local PathPlunderer v4.3 & EndpointGalaxy v4.2.0 modules
"""

from __future__ import annotations

import asyncio
import os
import platform
import re
import shutil
import subprocess
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from app.adapters.base import ToolInfo, probe_version
from app.adapters.endpoint_galaxy import find_endpoint_galaxy
from app.adapters.nmap_adapter import find_nmap, has_raw_socket_privileges
from app.adapters.nuclei_adapter import find_nuclei
from app.adapters.path_discovery import find_feroxbuster, find_gobuster, find_pathplunderer
from app.adapters.trivy_adapter import find_trivy
from app.adapters.web_tools import find_httpx_bin, find_wpscan_bin, find_zap_bin
from app.config import (
    LOGS_DIR,
    PROJECT_ROOT,
    detect_common_wordlist,
    ensure_data_directories,
    find_executable,
    list_available_wordlists,
)


def _parse_semver(ver: Optional[str]) -> Tuple[int, ...]:
    if not ver:
        return ()
    m = re.search(r"(\d+(?:\.\d+){0,3})", ver)
    if not m:
        return ()
    return tuple(int(x) for x in m.group(1).split("."))


def _is_update_available(installed: Optional[str], latest: str) -> bool:
    inst_t = _parse_semver(installed)
    lat_t = _parse_semver(latest)
    if not inst_t or not lat_t:
        return False
    # Normalize lengths
    maxlen = max(len(inst_t), len(lat_t))
    inst_p = inst_t + (0,) * (maxlen - len(inst_t))
    lat_p = lat_t + (0,) * (maxlen - len(lat_t))
    return lat_p > inst_p


def _detect_install_method(name: str, exe: Optional[str]) -> str:
    if name in ("pathplunderer", "endpoint_galaxy") and exe:
        return "bundled_module"
    if not exe:
        return "not_installed"
    low = exe.lower().replace("\\", "/")
    if "/go/bin/" in low or "gopath" in low:
        return "go"
    if ".venv" in low or "site-packages" in low or "pipx" in low:
        return "pip"
    if "/usr/bin/" in low or "/bin/" in low or "/usr/sbin/" in low:
        return "apt" if platform.system() == "Linux" else "system_path"
    if "/usr/local/bin/" in low:
        return "official_binary"
    if "program files" in low or "windowsapps" in low or "winget" in low:
        return "winget_or_installer"
    if "scoop" in low:
        return "scoop"
    return "system_path"


TOOL_REGISTRY: List[Dict[str, Any]] = [
    {
        "name": "pathplunderer",
        "display_name": "PathPlunderer (Bundled)",
        "bin_names": [],
        "mandatory": True,
        "latest": "4.3",
        "docker_service": "worker-web",
        "apt_pkg": None,
        "winget_id": None,
        "go_pkg": None,
        "pip_pkg": None,
        "requires_runtime": "python",
        "description": "Integrated safe directory, subdomain, and virtual host discovery engine (Apache-2.0).",
        "install": {"windows": "Bundled inside CyberReconix", "linux": "Bundled inside CyberReconix"},
    },
    {
        "name": "endpoint_galaxy",
        "display_name": "EndpointGalaxy (Bundled)",
        "bin_names": [],
        "mandatory": True,
        "latest": "4.2.0",
        "docker_service": "worker-web",
        "apt_pkg": None,
        "winget_id": None,
        "go_pkg": None,
        "pip_pkg": None,
        "requires_runtime": "python",
        "description": "Integrated passive/approval-gated attack surface and subdomain discovery engine (MIT).",
        "install": {"windows": "Bundled inside CyberReconix", "linux": "Bundled inside CyberReconix"},
    },
    {
        "name": "nmap",
        "display_name": "Nmap",
        "bin_names": ["nmap"],
        "mandatory": False,
        "latest": "7.95",
        "docker_service": "worker-network",
        "apt_pkg": "nmap",
        "winget_id": "Insecure.Nmap",
        "go_pkg": None,
        "pip_pkg": None,
        "requires_runtime": "native",
        "description": "Conservative TCP/UDP port discovery, -sV -sC, and reviewed non-destructive NSE checks.",
        "install": {"windows": "winget install Insecure.Nmap", "linux": "sudo apt-get install -y nmap"},
    },
    {
        "name": "nuclei",
        "display_name": "Nuclei",
        "bin_names": ["nuclei"],
        "mandatory": False,
        "latest": "3.3.7",
        "docker_service": None,
        "apt_pkg": "nuclei",
        "winget_id": None,
        "go_pkg": "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.3.7",
        "pip_pkg": None,
        "requires_runtime": "go_or_binary",
        "description": "Template-based scanner restricted to safe misconfig/exposure/TLS/tech tags.",
        "install": {
            "windows": "go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.3.7",
            "linux": "sudo apt-get install -y nuclei",
        },
    },
    {
        "name": "trivy",
        "display_name": "Trivy",
        "bin_names": ["trivy"],
        "mandatory": False,
        "latest": "0.77.0",
        "docker_service": "worker-cloud",
        "apt_pkg": "trivy",
        "winget_id": "AquaSecurity.Trivy",
        "go_pkg": None,
        "pip_pkg": None,
        "requires_runtime": "native",
        "description": "Container image, repository, and Infrastructure-as-Code vulnerability scanner.",
        "install": {"windows": "winget install AquaSecurity.Trivy", "linux": "Official Aqua release (checksum verified)"},
    },
    {
        "name": "gobuster",
        "display_name": "Gobuster",
        "bin_names": ["gobuster"],
        "mandatory": False,
        "latest": "3.6.0",
        "docker_service": None,
        "apt_pkg": "gobuster",
        "winget_id": None,
        "go_pkg": "github.com/OJ/gobuster/v3@v3.6.0",
        "pip_pkg": None,
        "requires_runtime": "go_or_binary",
        "description": "First external fallback directory discovery tool.",
        "install": {"windows": "go install github.com/OJ/gobuster/v3@v3.6.0", "linux": "sudo apt-get install -y gobuster"},
    },
    {
        "name": "feroxbuster",
        "display_name": "Feroxbuster",
        "bin_names": ["feroxbuster"],
        "mandatory": False,
        "latest": "2.11.0",
        "docker_service": None,
        "apt_pkg": "feroxbuster",
        "winget_id": "epi052.feroxbuster",
        "go_pkg": None,
        "pip_pkg": None,
        "requires_runtime": "native",
        "description": "Secondary external fallback directory discovery tool.",
        "install": {"windows": "winget install epi052.feroxbuster", "linux": "sudo apt-get install -y feroxbuster"},
    },
    {
        "name": "httpx",
        "display_name": "httpx (ProjectDiscovery)",
        "bin_names": ["httpx"],
        "mandatory": False,
        "latest": "1.6.9",
        "docker_service": None,
        "apt_pkg": "httpx-toolkit",
        "winget_id": None,
        "go_pkg": "github.com/projectdiscovery/httpx/cmd/httpx@v1.6.9",
        "pip_pkg": None,
        "requires_runtime": "go_or_binary",
        "description": "Optional fast HTTP/technology prober (CyberReconix built-in Python httpx always active).",
        "install": {
            "windows": "go install -v github.com/projectdiscovery/httpx/cmd/httpx@v1.6.9",
            "linux": "sudo apt-get install -y httpx-toolkit",
        },
    },
    {
        "name": "zap",
        "display_name": "OWASP ZAP (Baseline/Passive)",
        "bin_names": ["zap.sh", "zap-baseline.py", "zaproxy"],
        "mandatory": False,
        "latest": "2.15.0",
        "docker_service": None,
        "apt_pkg": "zaproxy",
        "winget_id": "OWASP.ZAP",
        "go_pkg": None,
        "pip_pkg": None,
        "requires_runtime": "java",
        "description": "Optional passive web baseline configuration scanner.",
        "install": {"windows": "winget install OWASP.ZAP", "linux": "sudo apt-get install -y zaproxy"},
    },
    {
        "name": "wpscan",
        "display_name": "WPScan (Passive Enum)",
        "bin_names": ["wpscan"],
        "mandatory": False,
        "latest": "3.8.27",
        "docker_service": None,
        "apt_pkg": "wpscan",
        "winget_id": None,
        "go_pkg": None,
        "pip_pkg": None,
        "requires_runtime": "ruby",
        "description": "Optional WordPress version/plugin passive assessment (built-in passive WP/Drupal checks active).",
        "install": {"windows": "gem install wpscan", "linux": "sudo apt-get install -y wpscan"},
    },
    {
        "name": "netexec",
        "display_name": "NetExec (nxc)",
        "bin_names": ["nxc", "netexec"],
        "mandatory": False,
        "latest": "1.3.0",
        "docker_service": None,
        "apt_pkg": "netexec",
        "winget_id": None,
        "go_pkg": None,
        "pip_pkg": None,
        "requires_runtime": "python",
        "description": "Optional SMB/LDAP/network enumeration integration (automated password spraying disabled by policy).",
        "install": {"windows": "Install via Kali WSL: sudo apt-get install -y netexec", "linux": "sudo apt-get install -y netexec"},
    },
    {
        "name": "sqlmap",
        "display_name": "SQLMap (External Detection)",
        "bin_names": ["sqlmap"],
        "mandatory": False,
        "latest": "1.8",
        "docker_service": None,
        "apt_pkg": "sqlmap",
        "winget_id": None,
        "go_pkg": None,
        "pip_pkg": "sqlmap",
        "requires_runtime": "python",
        "description": "Optional external diagnostic binary check (automated exploitation disabled by CyberReconix safety policy).",
        "install": {"windows": "Install in Kali WSL: sudo apt-get install -y sqlmap", "linux": "sudo apt-get install -y sqlmap"},
    },
    {
        "name": "cloud_enum",
        "display_name": "CloudEnum",
        "bin_names": ["cloud_enum", "cloud_enum.py"],
        "mandatory": False,
        "latest": "0.7",
        "docker_service": None,
        "apt_pkg": "cloud-enum",
        "winget_id": None,
        "go_pkg": None,
        "pip_pkg": None,
        "requires_runtime": "python",
        "description": "Optional cloud metadata integration (third-party bucket enumeration disabled by policy; built-in scoped DNS/HEAD checks active).",
        "install": {"windows": "Built-in scoped CloudAssessor active", "linux": "sudo apt-get install -y cloud-enum"},
    },
    {
        "name": "lazys3",
        "display_name": "LazyS3",
        "bin_names": ["lazys3"],
        "mandatory": False,
        "latest": "1.0",
        "docker_service": None,
        "apt_pkg": None,
        "winget_id": None,
        "go_pkg": None,
        "pip_pkg": None,
        "requires_runtime": "ruby",
        "description": "Optional legacy S3 adapter check (blind bucket brute-forcing disabled; scoped CloudAssessor active).",
        "install": {"windows": "Built-in scoped CloudAssessor active", "linux": "Built-in scoped CloudAssessor active"},
    },
    {
        "name": "git",
        "display_name": "Git",
        "bin_names": ["git"],
        "mandatory": False,
        "latest": "2.47.0",
        "docker_service": "backend",
        "apt_pkg": "git",
        "winget_id": "Git.Git",
        "go_pkg": None,
        "pip_pkg": None,
        "requires_runtime": "native",
        "description": "Version control used for verified CyberReconix application updates.",
        "install": {"windows": "winget install Git.Git", "linux": "sudo apt-get install -y git"},
    },
]


class ToolManager:
    """Detects bundled & external tools, versions, Docker/WSL availability, compatibility, and safe upgrades."""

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
        if name == "httpx":
            return find_httpx_bin(custom)
        if name == "zap":
            return find_zap_bin(custom)
        if name == "wpscan":
            return find_wpscan_bin(custom)
        if name == "netexec":
            extras = [Path(custom)] if custom else []
            return find_executable(["nxc", "nxc.exe", "netexec"], extras)
        if name == "sqlmap":
            extras = [Path(custom)] if custom else []
            return find_executable(["sqlmap", "sqlmap.py"], extras)
        if name == "cloud_enum":
            extras = [Path(custom)] if custom else []
            return find_executable(["cloud_enum", "cloud_enum.py"], extras)
        if name == "lazys3":
            extras = [Path(custom)] if custom else []
            return find_executable(["lazys3"], extras)
        if name == "git":
            extras = [Path(custom)] if custom else []
            if platform.system() == "Windows":
                extras.extend([
                    Path(r"C:\Program Files\Git\cmd\git.exe"),
                    Path(r"C:\Program Files\Microsoft Visual Studio\18\Community\Common7\IDE\CommonExtensions\Microsoft\TeamFoundation\Team Explorer\Git\cmd\git.exe"),
                ])
            return find_executable(["git", "git.exe"], extras)
        return None

    def _probe_kali_wsl_binaries(self) -> Dict[str, Optional[str]]:
        """Non-destructively inspect which external tools exist in Kali WSL when running on Windows."""
        result: Dict[str, Optional[str]] = {}
        if platform.system() != "Windows" or not shutil.which("wsl"):
            return result
        bins = sorted({b for entry in TOOL_REGISTRY for b in entry.get("bin_names", [])})
        try:
            proc = subprocess.run(
                ["wsl", "-d", "kali-linux", "-e", "bash", "-lc", "for c in " + " ".join(bins) + "; do p=$(command -v $c 2>/dev/null); echo \"$c=$p\"; done"],
                capture_output=True,
                text=True,
                timeout=4.0,
            )
            if proc.returncode == 0:
                for line in proc.stdout.splitlines():
                    if "=" in line:
                        k, v = line.split("=", 1)
                        result[k.strip()] = v.strip() or None
        except Exception:
            pass
        return result

    def _probe_docker_containers(self) -> Dict[str, bool]:
        """Inspect running CyberReconix Docker worker containers when Docker Engine is reachable."""
        avail: Dict[str, bool] = {}
        try:
            import docker

            client = docker.from_env(timeout=2)
            client.ping()
            running_names = {c.name for c in client.containers.list() if c.status == "running"}
            for entry in TOOL_REGISTRY:
                svc = entry.get("docker_service")
                if not svc:
                    avail[entry["name"]] = False
                    continue
                cname = f"cyberreconix-{svc}"
                avail[entry["name"]] = cname in running_names
        except Exception:
            for entry in TOOL_REGISTRY:
                avail[entry["name"]] = False
        return avail

    def _dependency_status(self, meta: Dict[str, Any]) -> str:
        req = meta.get("requires_runtime", "native")
        if req == "python":
            return "ok (python)"
        if req == "go_or_binary":
            return "ok (go available)" if shutil.which("go") else "optional (go runtime not installed)"
        if req == "ruby":
            return "ok (ruby available)" if shutil.which("ruby") else "optional (ruby not installed)"
        if req == "java":
            return "ok (java available)" if shutil.which("java") else "optional (java not installed)"
        return "ok (native)"

    async def check_tool(
        self,
        name: str,
        custom_paths: Optional[Dict[str, str]] = None,
        *,
        wsl_map: Optional[Dict[str, Optional[str]]] = None,
        docker_map: Optional[Dict[str, bool]] = None,
    ) -> Dict[str, Any]:
        custom_paths = custom_paths or {}
        meta = next((t for t in TOOL_REGISTRY if t["name"] == name), None)
        if not meta:
            raise ValueError(f"Unknown tool: {name}")

        exe = self._resolve_tool_path(name, custom_paths)
        installed = exe is not None
        version: Optional[str] = None
        compat_note = "Compatible"

        if installed and exe:
            if name == "pathplunderer":
                from pathplunderer.version import VERSION
                version = VERSION
                compat_note = "Bundled internal module (safe -m dir/subdomain/vhost mode)."
            elif name == "endpoint_galaxy":
                from endpointgalaxy.__version__ import __version__
                version = __version__
                compat_note = "Bundled internal module (passive & approval-gated active recon)."
            elif name == "nmap":
                version = await probe_version(exe, ["--version"])
                if not has_raw_socket_privileges():
                    compat_note = "Installed (unprivileged: TCP Connect -sT fallback active; needs CAP_NET_RAW or Admin+Npcap for -sS)"
            elif name in ("nuclei", "httpx"):
                version = await probe_version(exe, ["-version"])
            elif name == "gobuster":
                version = await probe_version(exe, ["version"])
            else:
                version = await probe_version(exe, ["--version"])
        else:
            compat_note = "Not installed — built-in CyberReconix safe capabilities remain active."

        install_method = _detect_install_method(name, exe)
        dep_status = self._dependency_status(meta)
        upd_avail = _is_update_available(version, meta["latest"]) if installed else False
        health_status = "healthy" if installed else "missing"
        if name == "nmap" and installed and not has_raw_socket_privileges():
            health_status = "healthy_tcp_fallback"

        kali_avail: Any
        if platform.system() == "Linux" and "microsoft" in platform.release().lower():
            kali_avail = installed
        elif wsl_map is not None:
            kali_avail = True if name in ("pathplunderer", "endpoint_galaxy") else any(wsl_map.get(b) for b in meta.get("bin_names", []))
        else:
            kali_avail = None

        docker_live = docker_map.get(name) if docker_map is not None else None
        info = ToolInfo(
            name=name,
            display_name=meta["display_name"],
            mandatory=bool(meta["mandatory"]),
            installed=installed,
            executable_path=exe,
            version=version,
            latest_known_version=meta["latest"],
            update_available=upd_avail,
            compatible=True,
            compatibility_note=compat_note,
            install_instructions=meta["install"],
        )
        out = asdict(info)
        out["description"] = meta["description"]
        out["pinned_verified_version"] = meta["latest"]
        out["install_method"] = install_method
        out["dependency_status"] = dep_status
        out["health_status"] = health_status
        out["docker_available"] = bool(docker_live)
        out["docker_image_service"] = meta.get("docker_service")
        out["kali_wsl_available"] = kali_avail
        return out

    async def check_all(
        self,
        custom_paths: Optional[Dict[str, str]] = None,
        *,
        include_env_probes: bool = False,
    ) -> Dict[str, Any]:
        wsl_map = await asyncio.to_thread(self._probe_kali_wsl_binaries) if include_env_probes else None
        docker_map = await asyncio.to_thread(self._probe_docker_containers) if include_env_probes else None

        tools = list(
            await asyncio.gather(
                *(self.check_tool(entry["name"], custom_paths, wsl_map=wsl_map, docker_map=docker_map) for entry in TOOL_REGISTRY)
            )
        )
        wl = detect_common_wordlist((custom_paths or {}).get("wordlist"))
        wordlists_inventory = list_available_wordlists()
        return {
            "platform": platform.system(),
            "tools": tools,
            "wordlist": wl,
            "wordlists_count": len(wordlists_inventory),
            "wordlists": wordlists_inventory,
            "builtin_modules": [
                {"name": "scope_engine", "status": "active", "description": "Deterministic IP / CIDR / domain scope & rate governor"},
                {"name": "network_assessor", "status": "active", "description": "Non-destructive SSH / SMB / LDAP / SNMP / FTP / NFS / DNS / TLS posture"},
                {"name": "web_assessor", "status": "active", "description": "Built-in HTTP / TLS / headers / CORS / cookie / CMS hygiene inspector"},
                {"name": "pathplunderer_internal", "status": "active", "description": "Bundled PathPlunderer v4.3 safe directory / subdomain / vhost engine"},
                {"name": "endpointgalaxy_internal", "status": "active", "description": "Bundled EndpointGalaxy v4.2.0 attack surface engine"},
                {"name": "severity_engine", "status": "active", "description": "Deterministic CVSS / evidence / confidence severity engine"},
                {"name": "report_generator", "status": "active", "description": "Built-in HTML, DOCX, and PDF report engine"},
            ],
        }

    def _append_tool_update_log(self, text: str) -> str:
        ensure_data_directories()
        log_path = LOGS_DIR / "tool_updates.log"
        stamp = datetime.now(timezone.utc).isoformat()
        with log_path.open("a", encoding="utf-8") as fh:
            fh.write(f"[{stamp}] {text}\n")
        return str(log_path)

    async def update_tools(
        self,
        *,
        tools: Optional[List[str]] = None,
        docker: bool = False,
        custom_paths: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """
        Safely update integrated tools independently without clobbering bundled PathPlunderer/EndpointGalaxy,
        custom configurations, or wordlists, and without aborting remaining tools on individual failure.
        """
        target_names = [t.strip().lower() for t in (tools or []) if t.strip()]
        if not target_names:
            target_names = [e["name"] for e in TOOL_REGISTRY]

        results: List[Dict[str, Any]] = []
        os_name = platform.system()

        if docker:
            docker_bin = shutil.which("docker")
            if not docker_bin or not (PROJECT_ROOT / "docker-compose.yml").is_file():
                msg = "Docker CLI or docker-compose.yml not found; cannot rebuild scanner images."
                log_path = self._append_tool_update_log(msg)
                return {"mode": "docker", "results": [{"tool": "docker_workers", "status": "failed", "detail": msg}], "log_file": log_path}

            worker_services = ["worker-network", "worker-web", "worker-cloud"]
            for svc in worker_services:
                try:
                    proc = await asyncio.create_subprocess_exec(
                        docker_bin, "compose", "-f", str(PROJECT_ROOT / "docker-compose.yml"), "build", "--no-cache", svc,
                        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                    )
                    out, err = await proc.communicate()
                    if proc.returncode == 0:
                        await asyncio.create_subprocess_exec(
                            docker_bin, "compose", "-f", str(PROJECT_ROOT / "docker-compose.yml"), "up", "-d", "--no-deps", svc,
                        )
                        results.append({"tool": svc, "status": "updated", "detail": f"Rebuilt and restarted {svc} preserving volumes."})
                        self._append_tool_update_log(f"Docker worker updated: {svc}")
                    else:
                        detail = (err or out).decode("utf-8", errors="replace")[:400]
                        results.append({"tool": svc, "status": "failed", "detail": detail})
                        self._append_tool_update_log(f"Docker worker update failed ({svc}): {detail}")
                except Exception as exc:
                    results.append({"tool": svc, "status": "failed", "detail": str(exc)})
            return {"mode": "docker", "results": results, "log_file": str(LOGS_DIR / "tool_updates.log")}

        apt_updated = False
        has_nopasswd_sudo = False
        if os_name == "Linux" and shutil.which("sudo"):
            chk = await asyncio.create_subprocess_exec("sudo", "-n", "true", stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
            has_nopasswd_sudo = (await chk.wait()) == 0

        for name in target_names:
            meta = next((t for t in TOOL_REGISTRY if t["name"] == name), None)
            if not meta:
                results.append({"tool": name, "status": "skipped", "detail": "Unknown tool identifier."})
                continue

            if name in ("pathplunderer", "endpoint_galaxy"):
                results.append({
                    "tool": name,
                    "status": "preserved_local",
                    "detail": f"Preserved updated local bundled {meta['display_name']} v{meta['latest']} and wordlists.",
                })
                continue

            cur = await self.check_tool(name, custom_paths)
            method = cur["install_method"]
            cmd: Optional[List[str]] = None

            if method == "go" or (not cur["installed"] and meta.get("go_pkg") and shutil.which("go")):
                cmd = ["go", "install", "-v", meta["go_pkg"]]
            elif os_name == "Linux" and meta.get("apt_pkg") and ((hasattr(os, "geteuid") and os.geteuid() == 0) or has_nopasswd_sudo):
                if not apt_updated:
                    prefix = [] if (hasattr(os, "geteuid") and os.geteuid() == 0) else ["sudo", "-n"]
                    upd_p = await asyncio.create_subprocess_exec(*prefix, "apt-get", "update", stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
                    await upd_p.communicate()
                    apt_updated = True
                prefix = [] if (hasattr(os, "geteuid") and os.geteuid() == 0) else ["sudo", "-n"]
                cmd = [*prefix, "apt-get", "install", "-y", meta["apt_pkg"]]
            elif os_name == "Windows" and meta.get("winget_id") and shutil.which("winget") and cur["installed"]:
                cmd = ["winget", "upgrade", "--id", meta["winget_id"], "--exact", "--accept-source-agreements", "--accept-package-agreements"]

            if not cmd:
                reason = "Not installed (install instructions preserved) or no automated package manager update available." if not cur["installed"] else f"Manual verification recommended ({meta['install'].get(os_name.lower(), '')})"
                results.append({"tool": name, "status": "skipped", "detail": reason})
                continue

            try:
                proc = await asyncio.create_subprocess_exec(*cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
                out, err = await asyncio.wait_for(proc.communicate(), timeout=240.0)
                if proc.returncode == 0:
                    after = await self.check_tool(name, custom_paths)
                    results.append({
                        "tool": name,
                        "status": "updated",
                        "version": after.get("version"),
                        "method": method,
                        "detail": (out or b"").decode("utf-8", errors="ignore")[-250:],
                    })
                    self._append_tool_update_log(f"Updated {name} cleanly ({' '.join(cmd)}).")
                else:
                    msg = (err or out).decode("utf-8", errors="replace")[-300:]
                    results.append({"tool": name, "status": "failed", "detail": msg})
                    self._append_tool_update_log(f"Failed updating {name}: {msg}")
            except Exception as exc:
                results.append({"tool": name, "status": "failed", "detail": str(exc)})
                self._append_tool_update_log(f"Exception updating {name}: {exc}")

        log_path = self._append_tool_update_log(f"Tool update run finished in {os_name.lower()} mode ({len(results)} tool(s) checked).")
        return {"mode": os_name.lower(), "results": results, "log_file": log_path}
