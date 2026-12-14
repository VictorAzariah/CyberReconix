"""
Optional BloodHound & bloodhound-python Integration Adapter:
- Never automatically installs or starts heavyweight BloodHound/Neo4j services
- Detects binary availability and installation guidance cleanly
- Enforces explicit domain scope & explicit user authorization for collection
- Parses existing/collected BloodHound JSON datasets (`*_users.json`, `*_groups.json`, `*_computers.json`, `*_domains.json`)
  and preserves collection files under EVIDENCE_DIR for Red Team Assessment reports.
"""

from __future__ import annotations

import json
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.adapters.base import UnsafeArgumentError, probe_version, run_managed_subprocess
from app.config import EVIDENCE_DIR, find_executable
from app.core.task_engine import TaskContext


def find_bloodhound_gui(custom_path: Optional[str] = None) -> Optional[str]:
    extras = [Path(custom_path)] if custom_path else []
    extras.extend([Path("/usr/bin/bloodhound"), Path("/usr/local/bin/bloodhound")])
    return find_executable(["bloodhound", "bloodhound-ce"], extras)


def find_bloodhound_python(custom_path: Optional[str] = None) -> Optional[str]:
    extras = [Path(custom_path)] if custom_path else []
    extras.extend([Path("/usr/bin/bloodhound-python"), Path("/usr/local/bin/bloodhound-python")])
    return find_executable(["bloodhound-python", "bloodhound-ce-python"], extras)


def build_safe_bloodhound_python_command(
    bh_bin: str,
    *,
    domain: str,
    nameserver: str = "",
    username: str = "",
    password: str = "",
    collection_methods: str = "Default",
    output_dir: str,
) -> List[str]:
    if not domain.strip() or any(c in domain for c in (";", "&", "|", "`", "$", " ")):
        raise UnsafeArgumentError("Invalid AD domain name.")
    allowed_methods = {"Default", "DCOnly", "Group", "LocalAdmin", "Session", "Trusts", "ACL", "ObjectProps", "RDP", "DCOM", "All"}
    methods = [m.strip() for m in collection_methods.split(",") if m.strip()]
    for m in methods:
        if m not in allowed_methods:
            raise UnsafeArgumentError(f"Unsupported BloodHound collection method: {m}")

    args = [
        bh_bin,
        "-d",
        domain.strip(),
        "-c",
        ",".join(methods or ["Default"]),
        "--zip",
        "--dns-timeout",
        "5",
    ]
    if nameserver.strip():
        args.extend(["-ns", nameserver.strip()])
    if username.strip():
        args.extend(["-u", username.strip()])
    if password.strip():
        args.extend(["-p", password.strip()])
    return args


def parse_bloodhound_directory_or_zip(source_path: str) -> Dict[str, Any]:
    """Parse collected BloodHound JSON datasets into summary metrics and defensive AD findings."""
    src = Path(source_path)
    counts = {"domains": 0, "users": 0, "groups": 0, "computers": 0, "kerberoastable": [], "asrep_roastable": [], "unconstrained_delegation": []}
    datasets: List[tuple[str, Any]] = []

    if src.is_file() and src.suffix.lower() == ".zip":
        with zipfile.ZipFile(src, "r") as zf:
            for member in zf.namelist():
                if member.lower().endswith(".json"):
                    try:
                        datasets.append((member.lower(), json.loads(zf.read(member).decode("utf-8", errors="ignore"))))
                    except Exception:
                        continue
    elif src.is_dir():
        for fp in src.rglob("*.json"):
            try:
                datasets.append((fp.name.lower(), json.loads(fp.read_text(encoding="utf-8", errors="ignore"))))
            except Exception:
                continue
    elif src.is_file() and src.suffix.lower() == ".json":
        datasets.append((src.name.lower(), json.loads(src.read_text(encoding="utf-8", errors="ignore"))))
    else:
        raise FileNotFoundError(f"BloodHound collection file or directory not found: {source_path}")

    for name, payload in datasets:
        items = payload.get("data") if isinstance(payload, dict) else (payload if isinstance(payload, list) else [])
        if not isinstance(items, list):
            continue
        meta_type = str((payload.get("meta") or {}).get("type", "")).lower() if isinstance(payload, dict) else ""
        if "domain" in name or meta_type == "domains":
            counts["domains"] += len(items)
        elif "user" in name or meta_type == "users":
            counts["users"] += len(items)
            for u in items:
                props = (u.get("Properties") or {}) if isinstance(u, dict) else {}
                uname = str(props.get("name") or props.get("samaccountname") or u.get("ObjectIdentifier") or "")
                if not props.get("enabled", True):
                    continue
                if props.get("hasspn") and uname:
                    counts["kerberoastable"].append(uname)
                if props.get("dontreqpreauth") and uname:
                    counts["asrep_roastable"].append(uname)
        elif "group" in name or meta_type == "groups":
            counts["groups"] += len(items)
        elif "computer" in name or meta_type == "computers":
            counts["computers"] += len(items)
            for c in items:
                props = (c.get("Properties") or {}) if isinstance(c, dict) else {}
                cname = str(props.get("name") or c.get("ObjectIdentifier") or "")
                if props.get("unconstraineddelegation") and cname:
                    counts["unconstrained_delegation"].append(cname)

    findings: List[Dict[str, Any]] = []
    if counts["kerberoastable"]:
        sample = ", ".join(counts["kerberoastable"][:10])
        findings.append({
            "title": f"Active Directory Kerberoastable User Accounts ({len(counts['kerberoastable'])})",
            "severity": "medium",
            "confidence": "high",
            "cwe": "CWE-522",
            "evidence": f"Enabled AD accounts with SPNs configured (HasSPN=true): {sample}",
            "description": "Enabled user accounts have Service Principal Names (SPNs) configured, making service tickets susceptible to offline cracking if weak passwords are used.",
            "recommended_fix": "Migrate service identities to Group Managed Service Accounts (gMSA) or enforce 25+ character AES-only service passwords.",
        })
    if counts["asrep_roastable"]:
        sample = ", ".join(counts["asrep_roastable"][:10])
        findings.append({
            "title": f"Kerberos Pre-Authentication Disabled on Accounts ({len(counts['asrep_roastable'])})",
            "severity": "high",
            "confidence": "high",
            "cwe": "CWE-287",
            "evidence": f"Enabled AD accounts with DONT_REQ_PREAUTH=true: {sample}",
            "description": "Accounts without Kerberos pre-authentication allow unauthenticated AS-REP retrieval.",
            "recommended_fix": "Enable Kerberos pre-authentication (`Do not require Kerberos preauthentication = False`) across all AD accounts.",
        })
    if counts["unconstrained_delegation"]:
        sample = ", ".join(counts["unconstrained_delegation"][:10])
        findings.append({
            "title": f"Active Directory Unconstrained Delegation Hosts ({len(counts['unconstrained_delegation'])})",
            "severity": "high",
            "confidence": "high",
            "cwe": "CWE-269",
            "evidence": f"Computers configured with TrustedForDelegation: {sample}",
            "description": "Non-DC hosts trusted for unconstrained Kerberos delegation cache TGTs of authenticating users.",
            "recommended_fix": "Replace unconstrained delegation with Constrained or Resource-Based Constrained Delegation (RBCD).",
        })

    return {"counts": counts, "findings": findings, "files_parsed": len(datasets)}


class BloodHoundAdapter:
    """Optional AD reconnaissance collector & dataset analyzer."""

    def __init__(self, gui_path: Optional[str] = None, python_path: Optional[str] = None) -> None:
        self.gui_bin = find_bloodhound_gui(gui_path)
        self.py_bin = find_bloodhound_python(python_path)

    async def status(self) -> Dict[str, Any]:
        return {
            "bloodhound_gui": {"installed": bool(self.gui_bin), "path": self.gui_bin},
            "bloodhound_python": {
                "installed": bool(self.py_bin),
                "path": self.py_bin,
                "version": (await probe_version(self.py_bin, ["-h"])) if self.py_bin else None,
            },
            "optional": True,
            "autostart_enabled": False,
        }

    async def collect(
        self,
        ctx: Optional[TaskContext],
        *,
        project_id: str,
        domain: str,
        nameserver: str = "",
        username: str = "",
        password: str = "",
        collection_methods: str = "DCOnly",
        explicit_approval: bool = False,
        timeout_sec: float = 240.0,
    ) -> Dict[str, Any]:
        if not explicit_approval:
            raise ValueError("BloodHound AD collection requires explicit scope confirmation and authorization.")
        if not self.py_bin:
            raise FileNotFoundError("bloodhound-python is not installed on this host (install with `pip install bloodhound` or `apt install bloodhound.py`).")

        out_dir = EVIDENCE_DIR / f"bloodhound_{project_id}"
        out_dir.mkdir(parents=True, exist_ok=True)
        args = build_safe_bloodhound_python_command(
            self.py_bin,
            domain=domain,
            nameserver=nameserver,
            username=username,
            password=password,
            collection_methods=collection_methods,
            output_dir=str(out_dir),
        )
        ver = (await probe_version(self.py_bin, ["-h"])) or "unknown"
        res = await run_managed_subprocess(ctx, args, cwd=str(out_dir), timeout_sec=timeout_sec, tool_version=ver)
        parsed = parse_bloodhound_directory_or_zip(str(out_dir)) if out_dir.is_dir() else {"counts": {}, "findings": [], "files_parsed": 0}
        return {
            "execution": res,
            "output_dir": str(out_dir),
            "parsed": parsed,
        }
