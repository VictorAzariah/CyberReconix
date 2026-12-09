"""Scope validation and non-negotiable safety guardrails engine."""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from app.core.database import Database, row_to_dict
from app.models.schemas import ScopePolicy


@dataclass
class ScopeCheckResult:
    allowed: bool
    reason: str
    normalized_target: str
    target_kind: str  # ip, domain, url, local_path


def _parse_hhmm(value: str) -> int:
    parts = value.strip().split(":")
    if len(parts) != 2:
        raise ValueError(f"Invalid HH:MM time: {value}")
    hour, minute = int(parts[0]), int(parts[1])
    if not (0 <= hour <= 23 and 0 <= minute <= 59):
        raise ValueError(f"Invalid time range: {value}")
    return hour * 60 + minute


def is_within_testing_window(start_hhmm: str, end_hhmm: str, now: Optional[datetime] = None) -> bool:
    """Evaluate whether current UTC time lies inside [start, end] (supports overnight wrap)."""
    current = now or datetime.now(timezone.utc)
    cur_mins = current.hour * 60 + current.minute
    start_m = _parse_hhmm(start_hhmm)
    end_m = _parse_hhmm(end_hhmm)
    if start_m <= end_m:
        return start_m <= cur_mins <= end_m
    return cur_mins >= start_m or cur_mins <= end_m


def _ip_matches_list(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address, entries: List[str]) -> bool:
    for entry in entries:
        e = entry.strip()
        if not e:
            continue
        try:
            if "/" in e:
                net = ipaddress.ip_network(e, strict=False)
                if ip_obj in net:
                    return True
            else:
                if ip_obj == ipaddress.ip_address(e):
                    return True
        except ValueError:
            continue
    return False


def _domain_matches_pattern(domain: str, pattern: str) -> bool:
    d = domain.strip().lower().rstrip(".")
    p = pattern.strip().lower().rstrip(".")
    if not d or not p:
        return False
    if p.startswith("*."):
        base = p[2:]
        return d == base or d.endswith("." + base)
    return d == p or d.endswith("." + p)


class ScopeEngine:
    """Enforces project allowlists, exclusions, testing windows, and scan-category restrictions."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def get_scope(self, project_id: str) -> ScopePolicy:
        with self.db.connection() as conn:
            row = row_to_dict(conn.execute("SELECT * FROM scopes WHERE project_id = ?", (project_id,)).fetchone())
        if not row:
            raise ValueError(f"Scope not found for project {project_id}")
        return ScopePolicy(
            authorized_ips=json.loads(row["authorized_ips"]),
            authorized_cidrs=json.loads(row["authorized_cidrs"]),
            authorized_domains=json.loads(row["authorized_domains"]),
            excluded_ips=json.loads(row["excluded_ips"]),
            excluded_domains=json.loads(row["excluded_domains"]),
            permitted_categories=json.loads(row["permitted_categories"]),
            testing_window_enabled=bool(row["testing_window_enabled"]),
            testing_window_start=row["testing_window_start"],
            testing_window_end=row["testing_window_end"],
            rate_limit_rps=float(row["rate_limit_rps"]),
            max_concurrent_targets=int(row["max_concurrent_targets"]),
            authorization_notes=row["authorization_notes"] or "",
            contact_info=row["contact_info"] or "",
        )

    def update_scope(self, project_id: str, policy: ScopePolicy) -> ScopePolicy:
        from app.core.database import utcnow_iso

        # Validate IP/CIDR entries cleanly before storing
        normalized_ips: List[str] = []
        for raw_ip in policy.authorized_ips:
            normalized_ips.append(str(ipaddress.ip_address(raw_ip.strip())))
        normalized_cidrs: List[str] = []
        for raw_cidr in policy.authorized_cidrs:
            normalized_cidrs.append(str(ipaddress.ip_network(raw_cidr.strip(), strict=False)))
        normalized_excl_ips: List[str] = []
        for raw_ex in policy.excluded_ips:
            s = raw_ex.strip()
            if "/" in s:
                normalized_excl_ips.append(str(ipaddress.ip_network(s, strict=False)))
            else:
                normalized_excl_ips.append(str(ipaddress.ip_address(s)))
        _parse_hhmm(policy.testing_window_start)
        _parse_hhmm(policy.testing_window_end)

        clean_domains = sorted({d.strip().lower().rstrip(".") for d in policy.authorized_domains if d.strip()})
        clean_excl_domains = sorted({d.strip().lower().rstrip(".") for d in policy.excluded_domains if d.strip()})

        with self.db.connection() as conn:
            conn.execute(
                """
                UPDATE scopes
                SET authorized_ips = ?,
                    authorized_cidrs = ?,
                    authorized_domains = ?,
                    excluded_ips = ?,
                    excluded_domains = ?,
                    permitted_categories = ?,
                    testing_window_enabled = ?,
                    testing_window_start = ?,
                    testing_window_end = ?,
                    rate_limit_rps = ?,
                    max_concurrent_targets = ?,
                    authorization_notes = ?,
                    contact_info = ?,
                    updated_at = ?
                WHERE project_id = ?
                """,
                (
                    json.dumps(sorted(set(normalized_ips))),
                    json.dumps(sorted(set(normalized_cidrs))),
                    json.dumps(clean_domains),
                    json.dumps(sorted(set(normalized_excl_ips))),
                    json.dumps(clean_excl_domains),
                    json.dumps(policy.permitted_categories),
                    1 if policy.testing_window_enabled else 0,
                    policy.testing_window_start,
                    policy.testing_window_end,
                    policy.rate_limit_rps,
                    policy.max_concurrent_targets,
                    policy.authorization_notes,
                    policy.contact_info,
                    utcnow_iso(),
                    project_id,
                ),
            )
        self.db.log_activity("scope_updated", "Updated project authorization scope", project_id=project_id)
        return self.get_scope(project_id)

    def check_target(
        self,
        project_id: str,
        target: str,
        category: str,
        *,
        now: Optional[datetime] = None,
        allow_passive_unscoped_domain: bool = False,
    ) -> ScopeCheckResult:
        """
        Deterministically validate whether an operation on `target` in `category`
        is allowed under the project's scope policy.
        """
        policy = self.get_scope(project_id)

        if category not in policy.permitted_categories:
            return ScopeCheckResult(
                allowed=False,
                reason=f"Assessment category '{category}' is not permitted in project scope.",
                normalized_target=target,
                target_kind="unknown",
            )

        if policy.testing_window_enabled and not is_within_testing_window(
            policy.testing_window_start, policy.testing_window_end, now=now
        ):
            return ScopeCheckResult(
                allowed=False,
                reason=(
                    f"Outside permitted active testing window "
                    f"({policy.testing_window_start}-{policy.testing_window_end} UTC)."
                ),
                normalized_target=target,
                target_kind="unknown",
            )

        raw = target.strip()
        if not raw:
            return ScopeCheckResult(False, "Empty target.", raw, "unknown")

        # Extract host if URL
        kind = "domain"
        host = raw
        if raw.startswith(("http://", "https://")):
            parsed = urlparse(raw)
            if not parsed.hostname:
                return ScopeCheckResult(False, f"Invalid URL host: {raw}", raw, "url")
            host = parsed.hostname
            kind = "url"

        # Check IP address
        try:
            ip_obj = ipaddress.ip_address(host)
            norm_ip = str(ip_obj)
            if kind != "url":
                kind = "ip"
            if _ip_matches_list(ip_obj, policy.excluded_ips):
                return ScopeCheckResult(False, f"IP {norm_ip} is explicitly excluded.", norm_ip, kind)
            if _ip_matches_list(ip_obj, policy.authorized_ips) or _ip_matches_list(ip_obj, policy.authorized_cidrs):
                return ScopeCheckResult(True, "Authorized IP/CIDR match.", raw if kind == "url" else norm_ip, kind)
            return ScopeCheckResult(
                False,
                f"IP {norm_ip} is not in project's authorized IPs or CIDR ranges.",
                norm_ip,
                kind,
            )
        except ValueError:
            pass

        # Domain check
        norm_domain = host.lower().rstrip(".")
        if any(_domain_matches_pattern(norm_domain, ex) for ex in policy.excluded_domains):
            return ScopeCheckResult(False, f"Domain {norm_domain} is explicitly excluded.", norm_domain, kind)

        if any(_domain_matches_pattern(norm_domain, auth) for auth in policy.authorized_domains):
            return ScopeCheckResult(True, "Authorized domain match.", raw if kind == "url" else norm_domain, kind)

        if allow_passive_unscoped_domain and category in ("subdomain_passive", "cloud_passive"):
            return ScopeCheckResult(
                True,
                "Permitted for passive OSINT collection only; active probing requires explicit scope approval.",
                norm_domain,
                kind,
            )

        return ScopeCheckResult(
            False,
            f"Domain {norm_domain} is not in project's authorized domain scope.",
            norm_domain,
            kind,
        )

    def add_verified_target_to_scope(self, project_id: str, value: str, asset_type: str) -> ScopePolicy:
        """Promote an approved asset into the project's authorized scope."""
        policy = self.get_scope(project_id)
        if asset_type == "ip":
            if value not in policy.authorized_ips:
                policy.authorized_ips.append(value)
        elif asset_type in ("domain", "subdomain"):
            if value not in policy.authorized_domains:
                policy.authorized_domains.append(value)
        elif asset_type == "web_app":
            parsed = urlparse(value)
            host = (parsed.hostname or value).lower()
            try:
                ipaddress.ip_address(host)
                if host not in policy.authorized_ips:
                    policy.authorized_ips.append(host)
            except ValueError:
                if host not in policy.authorized_domains:
                    policy.authorized_domains.append(host)
        return self.update_scope(project_id, policy)
