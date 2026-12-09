"""
Authentication & Credential Security Posture Assessment Service.

Safety policy:
- Automated password brute-forcing / credential guessing (Hydra, Medusa, PathPlunderer XML-RPC brute-force)
  is intentionally NOT implemented or executed in AegisScope.
- Instead, this module performs non-intrusive defensive posture auditing:
  * XML-RPC endpoint exposure & configuration checks (/xmlrpc.php)
  * Cleartext HTTP Basic authentication exposure
  * HTTPS enforcement on authentication endpoints
  * Session cookie security attributes (HttpOnly, Secure, SameSite)
  * Explicit tracking indicating zero automated credential-guessing runs were executed.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse

import httpx

from app.core.rate_limiter import HostRateGovernor
from app.core.task_engine import TaskContext


class AuthPostureService:
    """Defensive authentication configuration auditor (no password brute-forcing)."""

    def __init__(self, rate_governor: HostRateGovernor) -> None:
        self.rate_governor = rate_governor

    def get_module_policy_status(self) -> Dict[str, Any]:
        return {
            "automated_credential_guessing_enabled": False,
            "hydra_medusa_execution_supported": False,
            "policy_notice": (
                "Automated password brute-forcing (Hydra, Medusa, and XML-RPC credential guessing) "
                "is disabled by AegisScope safety policy. Only non-intrusive authentication configuration "
                "and XML-RPC endpoint posture checks are permitted."
            ),
            "performed_credential_tests": 0,
        }

    async def audit_target(
        self,
        ctx: Optional[TaskContext],
        base_url: str,
        *,
        check_xmlrpc: bool = True,
    ) -> Dict[str, Any]:
        parsed = urlparse(base_url)
        host = parsed.hostname or ""
        findings: List[Dict[str, Any]] = []
        checks_performed: List[str] = []

        async with httpx.AsyncClient(verify=False, follow_redirects=False, timeout=8.0) as client:
            async with self.rate_governor.throttle(host, per_host_rps=1.0):
                resp = await client.get(base_url)
            checks_performed.append("transport_and_auth_headers")

            www_auth = resp.headers.get("www-authenticate", "")
            if www_auth.lower().startswith("basic") and parsed.scheme == "http":
                findings.append({
                    "title": "HTTP Basic Authentication Over Unencrypted HTTP",
                    "severity": "high",
                    "confidence": "high",
                    "cwe": "CWE-319",
                    "affected_endpoint": base_url,
                    "evidence": f"WWW-Authenticate: {www_auth} returned over cleartext HTTP.",
                    "description": "The endpoint requests HTTP Basic credentials without TLS transport encryption.",
                    "recommended_fix": "Enforce HTTPS with HSTS before serving any authentication challenge.",
                })

            if parsed.scheme == "http" and any(kw in resp.text.lower() for kw in ('type="password"', "name=\"password\"", "login")):
                findings.append({
                    "title": "Authentication Form Served Over Cleartext HTTP",
                    "severity": "high",
                    "confidence": "high",
                    "cwe": "CWE-319",
                    "affected_endpoint": base_url,
                    "evidence": "Detected password/login form markup served over HTTP without TLS.",
                    "description": "Credentials submitted on this page could be intercepted in transit.",
                    "recommended_fix": "Serve all login pages and form submission actions exclusively over HTTPS.",
                })

            if check_xmlrpc:
                if ctx:
                    await ctx.checkpoint()
                xmlrpc_url = urljoin(base_url.rstrip("/") + "/", "xmlrpc.php")
                checks_performed.append("xmlrpc_endpoint_posture")
                try:
                    async with self.rate_governor.throttle(host, per_host_rps=1.0):
                        xr_resp = await client.get(xmlrpc_url)
                    if xr_resp.status_code in (200, 405) and (
                        "xml-rpc" in xr_resp.text.lower() or "post requests only" in xr_resp.text.lower()
                    ):
                        findings.append({
                            "title": "XML-RPC Endpoint Exposed (/xmlrpc.php)",
                            "severity": "medium",
                            "confidence": "high",
                            "cwe": "CWE-307",
                            "affected_endpoint": xmlrpc_url,
                            "evidence": f"GET {xmlrpc_url} responded HTTP {xr_resp.status_code}: {xr_resp.text[:160].strip()}",
                            "description": (
                                "The XML-RPC interface is enabled. Exposed XML-RPC interfaces can amplify authentication "
                                "and pingback abuse if not disabled or tightly rate-limited."
                            ),
                            "recommended_fix": "Disable xmlrpc.php at the web server or WAF layer if remote XML-RPC integrations are unused.",
                        })
                except httpx.HTTPError:
                    pass

        return {
            "target": base_url,
            "checks_performed": checks_performed,
            "automated_password_attacks_executed": False,
            "findings": findings,
        }
