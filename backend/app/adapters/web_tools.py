"""
Optional Web Reconnaissance Tools (httpx, OWASP ZAP baseline/passive, CMS hygiene checks)
and Validated Custom Command Preview Builder.
"""

from __future__ import annotations

import platform
import re
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin

import httpx

from app.adapters.base import UnsafeArgumentError, format_command_display, probe_version, run_managed_subprocess
from app.adapters.endpoint_galaxy import build_passive_endpoint_galaxy_command, find_endpoint_galaxy
from app.adapters.nmap_adapter import build_tcp_profile_command, find_nmap
from app.adapters.nuclei_adapter import build_safe_nuclei_command, find_nuclei
from app.adapters.path_discovery import (
    build_safe_feroxbuster_command,
    build_safe_gobuster_command,
    build_safe_pathplunderer_command,
    find_feroxbuster,
    find_gobuster,
    find_pathplunderer,
)
from app.adapters.trivy_adapter import build_trivy_command, find_trivy
from app.config import detect_common_wordlist, find_executable
from app.core.task_engine import TaskContext


def find_httpx_bin(custom_path: Optional[str] = None) -> Optional[str]:
    import subprocess

    extras = [Path(custom_path)] if custom_path else []
    extras.extend([
        Path("/usr/bin/httpx-toolkit"),
        Path("/usr/local/bin/httpx"),
        Path.home() / "go" / "bin" / ("httpx.exe" if platform.system() == "Windows" else "httpx"),
    ])
    names_to_try = [["httpx-toolkit"], ["httpx"], ["httpx.exe"]]
    for name_group in names_to_try:
        candidate = find_executable(name_group, extras)
        if not candidate:
            continue
        # Distinguish ProjectDiscovery Go `httpx` from Python's pip `httpx` CLI
        try:
            proc = subprocess.run([candidate, "-version"], capture_output=True, text=True, timeout=3.0)
            combined = (proc.stdout + proc.stderr).lower()
            if "the httpx command line" in combined or "usage: httpx" in combined:
                continue
            if "projectdiscovery" in combined or "current version" in combined or proc.returncode == 0:
                return candidate
        except Exception:
            continue
    return None


def find_zap_bin(custom_path: Optional[str] = None) -> Optional[str]:
    extras = [Path(custom_path)] if custom_path else []
    extras.extend([
        Path("/usr/share/zaproxy/zap.sh"),
        Path("/opt/zaproxy/zap.sh"),
        Path(r"C:\Program Files\ZAP\Zed Attack Proxy\zap.bat"),
    ])
    return find_executable(["zap.sh", "zap-baseline.py", "zaproxy"], extras)


def find_wpscan_bin(custom_path: Optional[str] = None) -> Optional[str]:
    extras = [Path(custom_path)] if custom_path else []
    return find_executable(["wpscan"], extras)


async def run_cms_passive_hygiene(base_url: str, client: httpx.AsyncClient) -> List[Dict[str, Any]]:
    """
    Non-destructive CMS configuration & exposure checks for WordPress and Drupal
    without brute-forcing or exploitation.
    """
    findings: List[Dict[str, Any]] = []
    root = base_url.rstrip("/") + "/"

    # WordPress passive hygiene checks
    try:
        r_wp = await client.get(urljoin(root, "wp-json/wp/v2/users"), follow_redirects=False)
        if r_wp.status_code == 200 and '"slug"' in r_wp.text:
            findings.append({
                "title": "WordPress REST API User Enumeration Exposed",
                "severity": "low",
                "confidence": "high",
                "cwe": "CWE-200",
                "affected_endpoint": urljoin(root, "wp-json/wp/v2/users"),
                "evidence": f"HTTP 200 JSON user list exposed ({len(r_wp.content)} bytes).",
                "description": "The public WordPress REST endpoint exposes registered usernames.",
                "recommended_fix": "Restrict wp/v2/users endpoint to authenticated administrative roles.",
            })
    except httpx.HTTPError:
        pass

    try:
        r_readme = await client.get(urljoin(root, "readme.html"), follow_redirects=False)
        if r_readme.status_code == 200 and "wordpress" in r_readme.text.lower():
            ver_match = re.search(r"Version\s+([0-9.]+)", r_readme.text, re.I)
            findings.append({
                "title": "WordPress Core readme.html Version Disclosure",
                "severity": "informational",
                "confidence": "high",
                "cwe": "CWE-200",
                "affected_endpoint": urljoin(root, "readme.html"),
                "evidence": f"Exposed WordPress readme.html ({ver_match.group(0) if ver_match else 'version metadata'}).",
                "description": "Default WordPress readme.html file discloses installation metadata.",
                "recommended_fix": "Remove or deny external access to default readme.html and license.txt files.",
            })
    except httpx.HTTPError:
        pass

    # Drupal passive hygiene checks
    try:
        r_dr = await client.get(urljoin(root, "CHANGELOG.txt"), follow_redirects=False)
        if r_dr.status_code == 200 and "drupal" in r_dr.text.lower():
            findings.append({
                "title": "Drupal CHANGELOG.txt Version Disclosure",
                "severity": "low",
                "confidence": "high",
                "cwe": "CWE-200",
                "affected_endpoint": urljoin(root, "CHANGELOG.txt"),
                "evidence": f"Exposed Drupal CHANGELOG.txt ({r_dr.text.splitlines()[0][:80]}).",
                "description": "Public Drupal CHANGELOG.txt discloses exact core patch level.",
                "recommended_fix": "Remove CHANGELOG.txt or block access at the web server configuration.",
            })
    except httpx.HTTPError:
        pass

    return findings


def build_validated_custom_command(tool: str, target: str, options: Dict[str, Any]) -> Dict[str, Any]:
    """
    Construct a structured, validated argument array for preview/execution.
    Blocks shell injection and ensures custom arguments cannot bypass rate limits or safety rules.
    """
    t = target.strip()
    if not t or any(ch in t for ch in (";", "&", "|", "`", "$", "\n", "\r")):
        raise UnsafeArgumentError("Invalid characters in target.")

    wl = detect_common_wordlist(options.get("wordlist")).get("path") or "wordlists/pathplunderer/common.txt"
    rate = float(options.get("rate_limit_rps", 2.0))
    rate = max(0.5, min(rate, 25.0))

    if tool == "nmap":
        b = find_nmap() or "nmap"
        prof = "all_ports" if options.get("profile") == "all_ports" else "default_ports"
        args = build_tcp_profile_command(b, [t], profile=prof, rate_pps=rate, use_syn=False)
    elif tool == "nuclei":
        b = find_nuclei() or "nuclei"
        args = build_safe_nuclei_command(b, t, rate_limit_rps=min(rate, 5.0))
    elif tool == "pathplunderer":
        b = find_pathplunderer() or "pathplunderer"
        args = build_safe_pathplunderer_command(b, t, wl, "pp_out.txt", rate_limit_rps=min(rate, 10.0), threads=min(int(options.get("threads", 2)), 4))
    elif tool == "endpointgalaxy":
        b = find_endpoint_galaxy() or "endpointgalaxy"
        args = build_passive_endpoint_galaxy_command(b, t, str(options.get("company", "")))
    elif tool == "trivy":
        b = find_trivy() or "trivy"
        ttype = str(options.get("target_type", "fs"))
        args = build_trivy_command(b, ttype, t)
    elif tool == "gobuster":
        b = find_gobuster() or "gobuster"
        args = build_safe_gobuster_command(b, t, wl, rate_limit_rps=min(rate, 10.0))
    elif tool == "feroxbuster":
        b = find_feroxbuster() or "feroxbuster"
        args = build_safe_feroxbuster_command(b, t, wl, rate_limit_rps=min(rate, 10.0))
    elif tool == "httpx":
        b = find_httpx_bin() or "httpx"
        args = [b, "-u", t, "-title", "-tech-detect", "-status-code", "-rl", str(int(max(1, min(rate, 10)))), "-silent", "-json"]
    elif tool == "zap":
        b = find_zap_bin() or "zap-baseline.py"
        args = [b, "-t", t, "-m", "3", "-I"]
    elif tool == "katana":
        from app.adapters.katana_adapter import build_safe_katana_command, find_katana
        b = find_katana() or "katana"
        args = build_safe_katana_command(b, t, depth=int(options.get("depth", 2)), rate_limit_rps=min(rate, 10.0))
    elif tool == "wapiti":
        from app.adapters.wapiti_adapter import build_safe_wapiti_command, find_wapiti
        b = find_wapiti() or "wapiti"
        args = build_safe_wapiti_command(b, t, "wapiti.json", modules=options.get("modules"), approve_intrusive=False)
    elif tool == "offat":
        from app.adapters.offat_adapter import find_offat
        b = find_offat() or "offat"
        args = [b, "-f", str(options.get("spec_file") or "openapi.json"), "--server", t, "-of", "json", "-o", "offat.json"]
    elif tool == "ssh_audit":
        args = ["ssh-audit", "-j", "-p", str(int(options.get("port", 22))), t]
    elif tool == "sslscan":
        args = ["sslscan", "--no-colour", f"{t}:{int(options.get('port', 443))}"]
    elif tool == "subfinder":
        args = ["subfinder", "-d", t, "-oJ", "-silent"]
    elif tool == "dnsx":
        args = ["dnsx", "-d", t, "-a", "-aaaa", "-cname", "-mx", "-ns", "-txt", "-resp", "-json", "-silent"]
    elif tool == "whatweb":
        args = ["whatweb", "-a", "1", "--color=never", "--log-json=-", t]
    elif tool == "sqlmap":
        from app.adapters.sqli_adapter import build_safe_sqlmap_command, find_sqlmap
        b = find_sqlmap() or "sqlmap"
        args = build_safe_sqlmap_command(b, t, parameter=str(options.get("parameter") or ""))
    elif tool == "ghauri":
        from app.adapters.sqli_adapter import build_safe_ghauri_command, find_ghauri
        b = find_ghauri() or "ghauri"
        args = build_safe_ghauri_command(b, t, parameter=str(options.get("parameter") or ""))
    elif tool == "kiterunner":
        from app.adapters.kiterunner_adapter import build_safe_kiterunner_command, default_api_wordlist, find_kiterunner
        b = find_kiterunner() or "kr"
        args = build_safe_kiterunner_command(b, t, str(options.get("wordlist") or default_api_wordlist() or "api-endpoints.txt"))
    elif tool == "arjun":
        args = ["arjun", "-u", t, "-t", "2", "--rate-limit", str(int(min(rate, 5))), "-oJ", "arjun.json"]
    elif tool == "bloodhound_python":
        from app.adapters.bloodhound_adapter import build_safe_bloodhound_python_command, find_bloodhound_python
        b = find_bloodhound_python() or "bloodhound-python"
        args = build_safe_bloodhound_python_command(b, domain=t, collection_methods=str(options.get("collection_methods") or "DCOnly"), output_dir=".")
    else:
        raise ValueError(f"Unsupported tool: {tool}")

    return {
        "tool": tool,
        "argv": args,
        "command_preview": format_command_display(args),
        "safety_enforced": True,
    }
