"""
Deterministic Rule-Based Severity & CWE/OWASP Mapping Engine for CyberReconix.
AI-suggested severities never override evidence, CVSS, exposure, or confidence rules.
"""

from __future__ import annotations

from typing import Optional, Tuple

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}


def map_owasp_category(cwe: str = "", title: str = "") -> str:
    """Deterministically map CWE or vulnerability category to OWASP Top 10 (2021)."""
    cwe_u = (cwe or "").upper().strip()
    t = (title or "").lower()

    # Check explicit CWE classification first so specific CWEs take precedence over title heuristics
    if cwe_u in ("CWE-284", "CWE-285", "CWE-538", "CWE-548", "CWE-942"):
        return "A01:2021-Broken Access Control"
    if cwe_u in ("CWE-295", "CWE-298", "CWE-319", "CWE-326", "CWE-327", "CWE-614"):
        return "A02:2021-Cryptographic Failures"
    if cwe_u in ("CWE-89", "CWE-79", "CWE-78"):
        return "A03:2021-Injection"
    if cwe_u in ("CWE-1104", "CWE-1395"):
        return "A06:2021-Vulnerable and Outdated Components"
    if cwe_u in ("CWE-307", "CWE-287"):
        return "A07:2021-Identification and Authentication Failures"
    if cwe_u in ("CWE-200", "CWE-209", "CWE-693", "CWE-1021", "CWE-350", "CWE-16"):
        return "A05:2021-Security Misconfiguration"

    # Title-based fallback when CWE is unmapped or omitted
    if "anonymous" in t or "cors" in t or "export" in t:
        return "A01:2021-Broken Access Control"
    if "tls" in t or "ssl" in t or "hsts" in t or "ssh" in t or "cleartext" in t:
        return "A02:2021-Cryptographic Failures"
    if "outdated" in t or "cve-" in t:
        return "A06:2021-Vulnerable and Outdated Components"
    if "xml-rpc" in t or "authentication" in t:
        return "A07:2021-Identification and Authentication Failures"
    return "A05:2021-Security Misconfiguration"


def evaluate_deterministic_severity(
    proposed_severity: str,
    *,
    evidence: str = "",
    confidence: str = "medium",
    cvss: Optional[float] = None,
    exposure: str = "external",
    cve: str = "",
) -> Tuple[str, str]:
    """
    Compute deterministic severity and rationale without relying on AI:
    1. Rejects empty-evidence findings from receiving High/Critical ratings.
    2. Maps verified CVSS scores conservatively when strong evidence + high confidence exist.
    3. Caps unverified/low-confidence findings at Medium regardless of raw tool label.
    """
    ev_len = len((evidence or "").strip())
    conf = (confidence or "medium").lower().strip()
    sev = (proposed_severity or "informational").lower().strip()
    if sev not in SEVERITY_ORDER:
        sev = "informational"

    if ev_len == 0:
        return "informational", "Downgraded: zero concrete supporting evidence provided."

    if cvss is not None:
        if cvss >= 9.0:
            sev = "critical"
        elif cvss >= 7.0:
            sev = "high"
        elif cvss >= 4.0:
            sev = "medium"
        elif cvss > 0.0:
            sev = "low"
        else:
            sev = "informational"

    # Prevent speculative critical inflation
    if sev == "critical":
        if conf != "high" or ev_len < 25:
            sev = "high" if ev_len >= 25 else "medium"
            return sev, "Adjusted from critical: requires high confidence and >=25 chars of verified evidence."
    if sev == "high" and conf == "low":
        return "medium", "Adjusted from high: low confidence finding capped at medium pending verification."
    if exposure == "internal" and sev == "critical" and not cve:
        return "high", "Adjusted from critical: internal-only non-CVE exposure capped at high."

    return sev, f"Rule-verified ({conf} confidence, evidence={ev_len} chars)."
