"""Passive DNS, Certificate Transparency, wildcard detection, and CNAME/dangling record analysis."""

from __future__ import annotations

import asyncio
import random
import string
from typing import Any, Dict, List, Optional, Set

import dns.exception
import dns.resolver
import httpx


def resolve_dns_records(domain: str, timeout: float = 4.0) -> Dict[str, Any]:
    """Query public DNS records (A, AAAA, CNAME, MX, NS, TXT) safely."""
    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    records: Dict[str, List[str]] = {"A": [], "AAAA": [], "CNAME": [], "MX": [], "NS": [], "TXT": []}
    for rtype in records.keys():
        try:
            ans = resolver.resolve(domain, rtype)
            for rdata in ans:
                records[rtype].append(str(rdata).rstrip("."))
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.DNSException):
            continue
    return records


def detect_wildcard_dns(domain: str, timeout: float = 3.0) -> Dict[str, Any]:
    """Detect whether a domain has wildcard DNS configured via randomized non-existent labels."""
    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    wildcard_ips: Set[str] = set()
    hits = 0
    for _ in range(2):
        label = "cyberreconix-wc-" + "".join(random.choices(string.ascii_lowercase + string.digits, k=12))
        test_host = f"{label}.{domain}"
        try:
            ans = resolver.resolve(test_host, "A")
            hits += 1
            for rdata in ans:
                wildcard_ips.add(str(rdata))
        except dns.exception.DNSException:
            continue
    return {
        "wildcard_detected": hits > 0,
        "wildcard_ips": sorted(wildcard_ips),
    }


def check_dangling_cname(subdomain: str, records: Dict[str, List[str]]) -> Optional[Dict[str, str]]:
    """
    Flag CNAME records pointing to third-party cloud/SaaS providers without final A/AAAA resolution
    for manual verification (potential dangling DNS / subdomain takeover review).
    """
    cnames = records.get("CNAME") or []
    if cnames and not records.get("A") and not records.get("AAAA"):
        return {
            "subdomain": subdomain,
            "cname_target": cnames[0],
            "reason": "CNAME exists without A/AAAA resolution; requires manual verification for dangling DNS.",
        }
    return None


async def fetch_crtsh_subdomains(domain: str, timeout: float = 12.0) -> List[str]:
    """Passively query Certificate Transparency logs via crt.sh."""
    clean_d = domain.strip().lower().rstrip(".")
    if clean_d == "localhost" or clean_d.endswith((".local", ".internal", ".localhost", ".example", ".test", ".invalid")):
        return []
    url = f"https://crt.sh/?q=%25.{clean_d}&output=json"
    subs: Set[str] = set()
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.get(url, headers={"User-Agent": "CyberReconix-Discovery/1.0"})
            if resp.status_code != 200:
                return []
            data = resp.json()
            if isinstance(data, list):
                for entry in data:
                    names = str(entry.get("name_value", "")).splitlines()
                    for n in names:
                        clean = n.strip().lower().lstrip("*.")
                        if clean == domain or clean.endswith("." + domain):
                            subs.add(clean)
    except Exception:
        return []
    return sorted(subs)


async def run_passive_subdomain_discovery(
    domain: str,
    *,
    use_ct: bool = True,
    use_dns: bool = True,
) -> Dict[str, Any]:
    """
    Run passive subdomain & DNS intelligence without active brute-forcing.
    Returns categorized subdomains: discovered, resolved, unresolved, CNAME/dangling flags.
    """
    clean_domain = domain.strip().lower().rstrip(".")
    discovered: Set[str] = {clean_domain}

    if use_ct:
        ct_subs = await fetch_crtsh_subdomains(clean_domain)
        discovered.update(ct_subs)

    wildcard_info = await asyncio.to_thread(detect_wildcard_dns, clean_domain) if use_dns else {"wildcard_detected": False, "wildcard_ips": []}
    wildcard_ips = set(wildcard_info.get("wildcard_ips") or [])

    resolved: List[Dict[str, Any]] = []
    unresolved: List[str] = []
    dangling_candidates: List[Dict[str, str]] = []

    if use_dns:
        for sub in sorted(discovered)[:150]:
            recs = await asyncio.to_thread(resolve_dns_records, sub)
            ips = recs.get("A", []) + recs.get("AAAA", [])
            # Filter false positives if wildcard IP matches and not apex
            if sub != clean_domain and wildcard_ips and set(ips).issubset(wildcard_ips) and not recs.get("CNAME"):
                unresolved.append(sub)
                continue
            dangling = check_dangling_cname(sub, recs)
            if dangling:
                dangling_candidates.append(dangling)
            if ips or recs.get("CNAME") or recs.get("MX") or recs.get("NS"):
                resolved.append({"subdomain": sub, "records": recs, "ips": ips})
            else:
                unresolved.append(sub)
    else:
        unresolved = sorted(discovered)

    return {
        "domain": clean_domain,
        "wildcard": wildcard_info,
        "discovered_subdomains": sorted(discovered),
        "resolved_subdomains": resolved,
        "unresolved_subdomains": unresolved,
        "dangling_dns_candidates": dangling_candidates,
    }
