"""Conservative, scope-validated Nmap adapter with XML parser."""

from __future__ import annotations

import ctypes
import os
import platform
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.adapters.base import ExecutionResult, UnsafeArgumentError, probe_version, run_managed_subprocess
from app.config import DEFAULT_UDP_PORTS, find_executable
from app.core.task_engine import TaskContext

FORBIDDEN_NMAP_TOKENS = (
    "brute",
    "exploit",
    "dos",
    "intrusive",
    "fuzzer",
    "--min-rate",
    "--script=all",
    "vuln",
)


@dataclass
class NmapPortRecord:
    port: int
    protocol: str
    state: str  # open, closed, filtered, open|filtered
    reason: str = ""
    service_name: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    scripts: List[Dict[str, str]] = field(default_factory=list)


@dataclass
class NmapHostResult:
    ip: str
    status: str
    ports: List[NmapPortRecord] = field(default_factory=list)


def find_nmap(custom_path: Optional[str] = None) -> Optional[str]:
    extras = []
    if custom_path:
        extras.append(Path(custom_path))
    if platform.system() == "Windows":
        extras.extend([
            Path(r"C:\Program Files (x86)\Nmap\nmap.exe"),
            Path(r"C:\Program Files\Nmap\nmap.exe"),
        ])
    else:
        extras.extend([Path("/usr/bin/nmap"), Path("/usr/local/bin/nmap")])
    return find_executable(["nmap", "nmap.exe"], extras)


def has_raw_socket_privileges() -> bool:
    """Detect whether SYN raw packet scanning privileges are likely available."""
    if platform.system() == "Windows":
        try:
            is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
            npcap_installed = Path(r"C:\Windows\System32\Npcap\wpcap.dll").exists()
            return is_admin and npcap_installed
        except Exception:
            return False
    try:
        return os.geteuid() == 0  # type: ignore[attr-defined]
    except AttributeError:
        return False


def validate_nmap_args(args: List[str]) -> List[str]:
    joined = " ".join(args).lower()
    for bad in FORBIDDEN_NMAP_TOKENS:
        if bad in joined:
            raise UnsafeArgumentError(f"Disallowed Nmap token detected: {bad}")
    return args


def build_tcp_full_command(
    nmap_bin: str,
    targets: List[str],
    *,
    rate_pps: float = 10.0,
    max_retries: int = 2,
    use_syn: Optional[bool] = None,
    ports_spec: str = "-",
) -> List[str]:
    """Build conservative Nmap TCP port enumeration command."""
    syn_ok = has_raw_socket_privileges() if use_syn is None else use_syn
    scan_flag = "-sS" if syn_ok else "-sT"
    safe_rate = max(1, min(int(round(rate_pps)), 100))
    safe_retries = max(0, min(int(max_retries), 3))
    args = [
        nmap_bin,
        f"-p{ports_spec}",
        scan_flag,
        "-Pn",
        "-n",
        "-T2",
        "--max-rate",
        str(safe_rate),
        "--max-retries",
        str(safe_retries),
        "-oX",
        "-",
        *targets,
    ]
    return validate_nmap_args(args)


def build_udp_important_command(
    nmap_bin: str,
    targets: List[str],
    *,
    udp_ports: Optional[List[int]] = None,
    rate_pps: float = 10.0,
) -> List[str]:
    """Build conservative Nmap UDP assessment command across approved important ports."""
    ports = udp_ports or DEFAULT_UDP_PORTS
    clean_ports = ",".join(str(int(p)) for p in sorted(set(ports)) if 1 <= int(p) <= 65535)
    safe_rate = max(1, min(int(round(rate_pps)), 25))
    args = [
        nmap_bin,
        "-sU",
        "-p",
        clean_ports,
        "-Pn",
        "-n",
        "-T2",
        "--max-rate",
        str(safe_rate),
        "--max-retries",
        "1",
        "-oX",
        "-",
        *targets,
    ]
    return validate_nmap_args(args)


def build_service_enum_command(
    nmap_bin: str,
    target: str,
    ports: List[int],
    *,
    rate_pps: float = 10.0,
) -> List[str]:
    """Build safe Nmap -sV -sC service/version enumeration on specific discovered ports."""
    clean_ports = ",".join(str(int(p)) for p in sorted(set(ports)) if 1 <= int(p) <= 65535)
    if not clean_ports:
        raise ValueError("At least one valid port is required for service enumeration.")
    safe_rate = max(1, min(int(round(rate_pps)), 25))
    args = [
        nmap_bin,
        "-sV",
        "-sC",
        "--script",
        "default and not (brute or exploit or dos or intrusive)",
        "-p",
        clean_ports,
        "-Pn",
        "-n",
        "-T2",
        "--max-rate",
        str(safe_rate),
        "--max-retries",
        "2",
        "-oX",
        "-",
        target,
    ]
    # Validate safely: note our exclusion clause contains those words inside `not (...)`
    for tok in ("--min-rate", "--script=all"):
        if tok in args:
            raise UnsafeArgumentError(f"Disallowed Nmap token: {tok}")
    return args


def parse_nmap_xml(xml_text: str) -> List[NmapHostResult]:
    """Parse Nmap XML (-oX -) output into structured host & port records."""
    if not xml_text or "<nmaprun" not in xml_text:
        return []
    root = ET.fromstring(xml_text)
    results: List[NmapHostResult] = []
    for host_el in root.findall("host"):
        status_el = host_el.find("status")
        host_status = status_el.attrib.get("state", "unknown") if status_el is not None else "unknown"
        addr_el = host_el.find("address")
        ip_addr = addr_el.attrib.get("addr", "") if addr_el is not None else ""
        ports_list: List[NmapPortRecord] = []
        ports_el = host_el.find("ports")
        if ports_el is not None:
            for port_el in ports_el.findall("port"):
                port_num = int(port_el.attrib.get("portid", "0"))
                proto = port_el.attrib.get("protocol", "tcp")
                state_el = port_el.find("state")
                pstate = state_el.attrib.get("state", "unknown") if state_el is not None else "unknown"
                reason = state_el.attrib.get("reason", "") if state_el is not None else ""
                svc_el = port_el.find("service")
                svc_name = svc_el.attrib.get("name", "") if svc_el is not None else ""
                product = svc_el.attrib.get("product", "") if svc_el is not None else ""
                version = svc_el.attrib.get("version", "") if svc_el is not None else ""
                extrainfo = svc_el.attrib.get("extrainfo", "") if svc_el is not None else ""
                scripts = []
                for sc in port_el.findall("script"):
                    scripts.append({"id": sc.attrib.get("id", ""), "output": sc.attrib.get("output", "")})
                ports_list.append(
                    NmapPortRecord(
                        port=port_num,
                        protocol=proto,
                        state=pstate,
                        reason=reason,
                        service_name=svc_name,
                        product=product,
                        version=version,
                        extrainfo=extrainfo,
                        scripts=scripts,
                    )
                )
        if ip_addr:
            results.append(NmapHostResult(ip=ip_addr, status=host_status, ports=ports_list))
    return results


class NmapAdapter:
    """Executes conservative Nmap scans and returns structured findings/ports."""

    def __init__(self, custom_path: Optional[str] = None) -> None:
        self.binary = find_nmap(custom_path)

    def is_available(self) -> bool:
        return self.binary is not None

    async def get_version(self) -> str:
        if not self.binary:
            return "not_installed"
        return (await probe_version(self.binary, ["--version"])) or "unknown"

    async def run_scan(
        self,
        ctx: Optional[TaskContext],
        args: List[str],
        *,
        timeout_sec: float = 900.0,
    ) -> tuple[ExecutionResult, List[NmapHostResult]]:
        if not self.binary:
            raise FileNotFoundError("Nmap executable is not installed on this host.")
        ver = await self.get_version()
        with tempfile.TemporaryDirectory(prefix="aegis_nmap_") as tmpdir:
            res = await run_managed_subprocess(ctx, args, cwd=tmpdir, timeout_sec=timeout_sec, tool_version=ver)
        hosts = parse_nmap_xml(res.stdout)
        return res, hosts
