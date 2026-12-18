"""Input parsing, normalization, and scope pre-validation for Modes 1, 2, and 3."""

from __future__ import annotations

import csv
import io
import ipaddress
import re
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from app.core.scope_engine import ScopeEngine


_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$"
)


def validate_ip_list(
    raw_input: str,
    *,
    scope_engine: Optional[ScopeEngine] = None,
    project_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Validate multiline/comma-separated IPv4/IPv6 addresses:
    - Detects invalid entries
    - Normalizes valid IPs
    - Identifies duplicates
    - Distinguishes IPv4 vs IPv6
    - Checks project scope membership & exclusions when project_id is provided
    """
    valid_targets: List[Dict[str, Any]] = []
    invalid_entries: List[Dict[str, str]] = []
    duplicates: List[str] = []
    out_of_scope: List[Dict[str, str]] = []
    seen: set[str] = set()

    tokens = re.split(r"[\r\n,;]+", raw_input or "")
    for raw in tokens:
        entry = raw.strip()
        if not entry or entry.startswith("#"):
            continue
        try:
            ip_obj = ipaddress.ip_address(entry)
        except ValueError:
            invalid_entries.append({"input": entry, "reason": "Invalid IPv4/IPv6 address syntax."})
            continue

        normalized = str(ip_obj)
        version = f"IPv{ip_obj.version}"
        if normalized in seen:
            duplicates.append(normalized)
            continue
        seen.add(normalized)

        if scope_engine is not None:
            if not (project_id or "").strip():
                raise ValueError("Please select or create an authorized project before scanning.")
            chk = scope_engine.check_target(project_id, normalized, "port_scan")
            if not chk.allowed:
                out_of_scope.append({"ip": normalized, "version": version, "reason": chk.reason})
                continue

        valid_targets.append({"ip": normalized, "version": version, "original": entry})

    return {
        "total_lines_parsed": len(valid_targets) + len(invalid_entries) + len(duplicates) + len(out_of_scope),
        "valid_targets": valid_targets,
        "valid_ips": [t["ip"] for t in valid_targets],
        "ipv4_count": sum(1 for t in valid_targets if t["version"] == "IPv4"),
        "ipv6_count": sum(1 for t in valid_targets if t["version"] == "IPv6"),
        "duplicates": duplicates,
        "invalid_entries": invalid_entries,
        "out_of_scope": out_of_scope,
        "requires_confirmation": bool(invalid_entries or out_of_scope),
    }


def validate_port_records(
    raw_input: str,
    *,
    scope_engine: Optional[ScopeEngine] = None,
    project_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Validate Mode 2 records in TXT/CSV/pipe formats:
    - 192.0.2.10|80,443,445
    - 192.0.2.10,80,443 (CSV or semicolon)
    """
    valid_records: List[Dict[str, Any]] = []
    invalid_records: List[Dict[str, str]] = []
    duplicates: List[str] = []
    out_of_scope: List[Dict[str, str]] = []
    merged_ports: Dict[str, set[int]] = {}
    ip_versions: Dict[str, str] = {}

    for line_no, raw_line in enumerate((raw_input or "").splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.lower().startswith("ip,") or line.lower().startswith("ip|"):
            # Skip CSV header row
            continue

        if "|" in line:
            ip_part, ports_part = line.split("|", 1)
        elif ";" in line:
            ip_part, ports_part = line.split(";", 1)
        else:
            row = next(csv.reader(io.StringIO(line)))
            if len(row) < 2:
                invalid_records.append({"line": line_no, "input": line, "reason": "Missing port list separator ('|' or ',')."})
                continue
            ip_part = row[0]
            ports_part = ",".join(row[1:])

        ip_str = ip_part.strip()
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            norm_ip = str(ip_obj)
        except ValueError:
            invalid_records.append({"line": line_no, "input": line, "reason": f"Invalid IP address: '{ip_str}'"})
            continue

        raw_ports = [p.strip() for p in re.split(r"[\s,;]+", ports_part.strip()) if p.strip()]
        if not raw_ports:
            invalid_records.append({"line": line_no, "input": line, "reason": "Empty port list."})
            continue

        parsed_ports: List[int] = []
        bad_port = False
        for p_tok in raw_ports:
            if not p_tok.isdigit():
                invalid_records.append({"line": line_no, "input": line, "reason": f"Non-numeric port token: '{p_tok}'"})
                bad_port = True
                break
            p_num = int(p_tok)
            if not (1 <= p_num <= 65535):
                invalid_records.append({"line": line_no, "input": line, "reason": f"Port out of range (1-65535): {p_num}"})
                bad_port = True
                break
            parsed_ports.append(p_num)
        if bad_port:
            continue

        if scope_engine is not None:
            if not (project_id or "").strip():
                raise ValueError("Please select or create an authorized project before scanning.")
            chk = scope_engine.check_target(project_id, norm_ip, "service_enum")
            if not chk.allowed:
                out_of_scope.append({"ip": norm_ip, "ports": ",".join(map(str, parsed_ports)), "reason": chk.reason})
                continue

        if norm_ip in merged_ports:
            duplicates.append(norm_ip)
            merged_ports[norm_ip].update(parsed_ports)
        else:
            merged_ports[norm_ip] = set(parsed_ports)
            ip_versions[norm_ip] = f"IPv{ip_obj.version}"

    for ip_val, pset in merged_ports.items():
        valid_records.append({
            "ip": ip_val,
            "version": ip_versions[ip_val],
            "ports": sorted(pset),
        })

    return {
        "valid_records": valid_records,
        "invalid_records": invalid_records,
        "duplicates": sorted(set(duplicates)),
        "out_of_scope": out_of_scope,
        "requires_confirmation": bool(invalid_records or out_of_scope),
    }


def normalize_web_target(raw: str) -> Optional[str]:
    """Normalize domain, IP, or URL into a clean scheme://host[:port][path] target."""
    text = raw.strip()
    if not text:
        return None
    if "://" in text:
        parsed = urlparse(text)
    else:
        parsed = urlparse("https://" + text)

    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None

    host = parsed.hostname.lower().rstrip(".")
    # Validate IP or domain hostname
    is_valid_host = host == "localhost"
    if not is_valid_host:
        try:
            ipaddress.ip_address(host)
            is_valid_host = True
        except ValueError:
            is_valid_host = bool(_DOMAIN_RE.match(host))
    if not is_valid_host:
        return None

    try:
        port = parsed.port
    except ValueError:
        return None
    if port is not None and not (1 <= port <= 65535):
        return None

    netloc = host
    if ":" in host:  # IPv6
        netloc = f"[{host}]"
    if port and not ((parsed.scheme == "http" and port == 80) or (parsed.scheme == "https" and port == 443)):
        netloc = f"{netloc}:{port}"

    path = parsed.path.rstrip("/")
    return f"{parsed.scheme}://{netloc}{path}"


def validate_url_list(
    raw_input: str,
    *,
    scope_engine: Optional[ScopeEngine] = None,
    project_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Validate and normalize domains/URLs for Mode 3 Web Application Assessment."""
    valid_targets: List[Dict[str, str]] = []
    invalid_entries: List[Dict[str, str]] = []
    duplicates: List[str] = []
    out_of_scope: List[Dict[str, str]] = []
    seen: set[str] = set()

    for raw in re.split(r"[\r\n,]+", raw_input or ""):
        entry = raw.strip()
        if not entry or entry.startswith("#"):
            continue
        norm = normalize_web_target(entry)
        if not norm:
            invalid_entries.append({"input": entry, "reason": "Invalid domain or HTTP/HTTPS URL."})
            continue
        if norm in seen:
            duplicates.append(norm)
            continue
        seen.add(norm)

        parsed = urlparse(norm)
        if scope_engine is not None:
            if not (project_id or "").strip():
                raise ValueError("Please select or create an authorized project before scanning.")
            chk = scope_engine.check_target(project_id, norm, "web_assessment")
            if not chk.allowed:
                out_of_scope.append({"url": norm, "host": parsed.hostname or "", "reason": chk.reason})
                continue

        valid_targets.append({
            "url": norm,
            "host": parsed.hostname or "",
            "scheme": parsed.scheme,
            "original": entry,
        })

    return {
        "valid_targets": valid_targets,
        "valid_urls": [t["url"] for t in valid_targets],
        "invalid_entries": invalid_entries,
        "duplicates": duplicates,
        "out_of_scope": out_of_scope,
        "requires_confirmation": bool(invalid_entries or out_of_scope),
    }
