"""
Protocol-aware Web Service Detection, TLS Assessment, Security Header & Configuration Auditing.
Does not assume web services only run on 80/443 and avoids aggressively HTTP-probing non-HTTP services.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import re
import socket
import ssl
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import httpx

from app.core.rate_limiter import HostRateGovernor
from app.core.task_engine import TaskContext

NON_WEB_SERVICE_HINTS = {
    "ssh",
    "ftp",
    "smtp",
    "smtps",
    "submission",
    "imap",
    "imaps",
    "pop3",
    "pop3s",
    "mysql",
    "postgresql",
    "mssql",
    "ms-sql-s",
    "rdp",
    "ms-wbt-server",
    "smb",
    "microsoft-ds",
    "netbios-ssn",
    "ldap",
    "ldaps",
    "vnc",
    "redis",
    "mongodb",
    "dns",
    "domain",
    "ntp",
    "snmp",
}

SECURITY_HEADERS = {
    "strict-transport-security": ("HSTS header missing", "medium", "CWE-319", "Enable Strict-Transport-Security with max-age>=31536000; includeSubDomains."),
    "content-security-policy": ("Content-Security-Policy (CSP) header missing", "medium", "CWE-693", "Define a strict Content-Security-Policy restricting script/object/frame sources."),
    "x-frame-options": ("X-Frame-Options header missing", "low", "CWE-1021", "Set X-Frame-Options: DENY or SAMEORIGIN (and CSP frame-ancestors)."),
    "x-content-type-options": ("X-Content-Type-Options header missing", "low", "CWE-693", "Set X-Content-Type-Options: nosniff."),
    "referrer-policy": ("Referrer-Policy header missing", "informational", "CWE-200", "Set Referrer-Policy: strict-origin-when-cross-origin or no-referrer."),
    "permissions-policy": ("Permissions-Policy header missing", "informational", "CWE-693", "Define a restrictive Permissions-Policy header."),
}

TECH_SIGNATURES = [
    ("Nginx", re.compile(r"nginx", re.I), "header:server"),
    ("Apache HTTP Server", re.compile(r"apache", re.I), "header:server"),
    ("Microsoft IIS", re.compile(r"microsoft-iis", re.I), "header:server"),
    ("Cloudflare", re.compile(r"cloudflare", re.I), "header:server"),
    ("Express / Node.js", re.compile(r"express", re.I), "header:x-powered-by"),
    ("PHP", re.compile(r"php", re.I), "header:x-powered-by"),
    ("ASP.NET", re.compile(r"asp\.net", re.I), "header:x-powered-by"),
    ("WordPress", re.compile(r"wp-content|wp-includes|wordpress", re.I), "body"),
    ("React", re.compile(r"react|__next|data-reactroot", re.I), "body"),
    ("Swagger / OpenAPI", re.compile(r"swagger-ui|openapi", re.I), "body"),
    ("Django", re.compile(r"csrfmiddlewaretoken", re.I), "body"),
]


def inspect_tls_certificate(host: str, port: int, timeout_sec: float = 5.0) -> Dict[str, Any]:
    """Perform protocol-aware TLS handshake and extract certificate + cipher metadata."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout_sec) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert_der = ssock.getpeercert(binary_form=True)
                cipher = ssock.cipher()
                tls_version = ssock.version()
                # Also attempt verified parse via temporary context or getpeercert when possible
                info: Dict[str, Any] = {
                    "tls_supported": True,
                    "tls_version": tls_version or "",
                    "cipher": cipher[0] if cipher else "",
                    "cipher_bits": cipher[2] if cipher and len(cipher) > 2 else 0,
                    "cert_present": bool(cert_der),
                    "verified": False,
                    "subject": "",
                    "issuer": "",
                    "not_after": "",
                    "expired": False,
                    "days_remaining": None,
                }
        # Attempt strict verification for expiry / trust status
        strict_ctx = ssl.create_default_context()
        try:
            with socket.create_connection((host, port), timeout=timeout_sec) as sock2:
                with strict_ctx.wrap_socket(sock2, server_hostname=host) as ssock2:
                    cert = ssock2.getpeercert()
                    info["verified"] = True
                    info["subject"] = str(cert.get("subject", ""))
                    info["issuer"] = str(cert.get("issuer", ""))
                    not_after = cert.get("notAfter", "")
                    info["not_after"] = not_after
                    if not_after:
                        exp = dt.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)
                        delta = (exp - dt.datetime.now(dt.timezone.utc)).days
                        info["days_remaining"] = delta
                        info["expired"] = delta < 0
        except ssl.SSLCertVerificationError as verr:
            info["verification_error"] = str(verr)
        except Exception:
            pass
        return info
    except Exception as exc:
        return {"tls_supported": False, "error": str(exc)}


class WebAssessor:
    """
    Protocol-aware web service identifier and defensive configuration auditor.
    """

    def __init__(self, rate_governor: HostRateGovernor) -> None:
        self.rate_governor = rate_governor

    async def probe_port_for_web(
        self,
        host: str,
        port: int,
        *,
        known_service: str = "",
        timeout_sec: float = 6.0,
    ) -> Optional[Dict[str, Any]]:
        """
        Safely check whether an open TCP port speaks HTTP or HTTPS.
        Skips ports explicitly identified by service enum as unrelated binary protocols (SSH/MySQL/SMB/etc.).
        """
        svc_l = (known_service or "").lower().strip()
        if svc_l and svc_l in NON_WEB_SERVICE_HINTS and "http" not in svc_l:
            return None

        # Check TLS first on 443/8443/9443 or ssl-tagged services; otherwise test HTTP and TLS gently
        tls_first = port in (443, 8443, 9443, 4443) or "https" in svc_l or "ssl" in svc_l
        schemes = ["https", "http"] if tls_first else ["http", "https"]

        for scheme in schemes:
            if scheme == "https":
                tls_info = await asyncio.to_thread(inspect_tls_certificate, host, port, timeout_sec)
                if not tls_info.get("tls_supported"):
                    continue
            url_host = f"[{host}]" if ":" in host else host
            default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
            url = f"{scheme}://{url_host}" if default_port else f"{scheme}://{url_host}:{port}"

            try:
                async with self.rate_governor.throttle(host, per_host_rps=2.0):
                    async with httpx.AsyncClient(verify=False, follow_redirects=False, timeout=timeout_sec) as client:
                        resp = await client.get(url)
                if resp.status_code > 0:
                    return {
                        "url": url,
                        "scheme": scheme,
                        "host": host,
                        "port": port,
                        "status_code": resp.status_code,
                        "server": resp.headers.get("server", ""),
                        "location": resp.headers.get("location", ""),
                        "alternative_port": port not in (80, 443),
                    }
            except httpx.HTTPError:
                continue
        return None

    async def assess_web_target(
        self,
        ctx: Optional[TaskContext],
        url: str,
        *,
        rate_limit_rps: float = 2.0,
        timeout_sec: float = 10.0,
    ) -> Dict[str, Any]:
        """
        Perform comprehensive, non-intrusive web configuration & security posture assessment:
        - Redirect chain
        - TLS & certificate assessment (for HTTPS)
        - Technology & server banner fingerprinting
        - Security headers, CORS, cookie flags
        - robots.txt, sitemap.xml, /.well-known/security.txt
        - Index listing / debug / public documentation / config exposure checks
        """
        parsed = urlparse(url)
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)

        findings: List[Dict[str, Any]] = []
        technologies: List[str] = []
        tls_info: Dict[str, Any] = {}

        if parsed.scheme == "https":
            tls_info = await asyncio.to_thread(inspect_tls_certificate, host, port, timeout_sec)
            if tls_info.get("tls_supported"):
                ver = tls_info.get("tls_version", "")
                if ver in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
                    findings.append({
                        "title": f"Deprecated TLS Protocol Supported ({ver})",
                        "severity": "high",
                        "confidence": "high",
                        "cwe": "CWE-326",
                        "affected_endpoint": url,
                        "evidence": f"Negotiated {ver} using cipher {tls_info.get('cipher', '')}",
                        "description": f"The HTTPS endpoint negotiated deprecated protocol {ver}.",
                        "recommended_fix": "Disable TLS 1.0/1.1 and SSLv3; enforce TLS 1.2 and TLS 1.3 only.",
                    })
                if tls_info.get("expired"):
                    findings.append({
                        "title": "Expired TLS Certificate",
                        "severity": "high",
                        "confidence": "high",
                        "cwe": "CWE-298",
                        "affected_endpoint": url,
                        "evidence": f"Certificate expired on {tls_info.get('not_after')}",
                        "description": "The server presents an expired TLS certificate.",
                        "recommended_fix": "Renew and deploy a valid TLS certificate from a trusted CA.",
                    })
                elif not tls_info.get("verified") and tls_info.get("verification_error"):
                    findings.append({
                        "title": "Untrusted or Mismatched TLS Certificate",
                        "severity": "medium",
                        "confidence": "high",
                        "cwe": "CWE-295",
                        "affected_endpoint": url,
                        "evidence": str(tls_info.get("verification_error")),
                        "description": "TLS certificate validation failed against the standard trust store.",
                        "recommended_fix": "Deploy a valid CA-signed certificate matching the endpoint hostname.",
                    })

        async with httpx.AsyncClient(verify=False, follow_redirects=True, timeout=timeout_sec) as client:
            async with self.rate_governor.throttle(host, per_host_rps=rate_limit_rps):
                resp = await client.get(url)

            headers_lower = {k.lower(): v for k, v in resp.headers.items()}
            body_sample = resp.text[:50000] if resp.text else ""
            redirect_chain = [str(r.url) for r in resp.history] + [str(resp.url)]

            # Technology fingerprinting
            server_hdr = headers_lower.get("server", "")
            powered_hdr = headers_lower.get("x-powered-by", "")
            for tech_name, regex, source in TECH_SIGNATURES:
                hay = server_hdr if source == "header:server" else (powered_hdr if source == "header:x-powered-by" else body_sample)
                if hay and regex.search(hay) and tech_name not in technologies:
                    technologies.append(tech_name)

            # Reverse proxy / CDN indicators
            if any(h in headers_lower for h in ("via", "x-forwarded-for", "cf-ray", "x-cache")):
                technologies.append("Reverse Proxy / CDN")

            # Server banner disclosure
            if server_hdr and any(ch.isdigit() for ch in server_hdr):
                findings.append({
                    "title": "Detailed Server Version Banner Exposed",
                    "severity": "informational",
                    "confidence": "high",
                    "cwe": "CWE-200",
                    "affected_endpoint": str(resp.url),
                    "evidence": f"Server: {server_hdr}",
                    "description": "The HTTP response discloses specific server software and version details.",
                    "recommended_fix": "Configure the web server or reverse proxy to suppress detailed version banners.",
                })
            if powered_hdr:
                findings.append({
                    "title": "X-Powered-By Technology Header Exposed",
                    "severity": "informational",
                    "confidence": "high",
                    "cwe": "CWE-200",
                    "affected_endpoint": str(resp.url),
                    "evidence": f"X-Powered-By: {powered_hdr}",
                    "description": "The application exposes backend framework/runtime information via X-Powered-By.",
                    "recommended_fix": "Remove or suppress the X-Powered-By response header.",
                })

            # Missing security headers
            for hdr, (title, sev, cwe, fix) in SECURITY_HEADERS.items():
                if hdr == "strict-transport-security" and urlparse(str(resp.url)).scheme != "https":
                    continue
                if hdr not in headers_lower:
                    findings.append({
                        "title": title,
                        "severity": sev,
                        "confidence": "high",
                        "cwe": cwe,
                        "affected_endpoint": str(resp.url),
                        "evidence": f"Response from {resp.url} omitted header '{hdr}'.",
                        "description": f"The security header '{hdr}' was not present in the HTTP response.",
                        "recommended_fix": fix,
                    })

            # CORS misconfiguration check (send benign Origin header)
            try:
                async with self.rate_governor.throttle(host, per_host_rps=rate_limit_rps):
                    cors_resp = await client.get(str(resp.url), headers={"Origin": "https://untrusted-origin.example"})
                acao = cors_resp.headers.get("access-control-allow-origin", "")
                acac = cors_resp.headers.get("access-control-allow-credentials", "").lower()
                if acao == "https://untrusted-origin.example" and acac == "true":
                    findings.append({
                        "title": "Permissive CORS Policy Reflecting Arbitrary Origin with Credentials",
                        "severity": "high",
                        "confidence": "high",
                        "cwe": "CWE-942",
                        "affected_endpoint": str(resp.url),
                        "evidence": f"Access-Control-Allow-Origin: {acao}; Access-Control-Allow-Credentials: {acac}",
                        "description": "The endpoint reflects arbitrary Origin values alongside Access-Control-Allow-Credentials: true.",
                        "recommended_fix": "Validate Origin against a strict allowlist of trusted origins.",
                    })
                elif acao == "*" and acac == "true":
                    findings.append({
                        "title": "Wildcard CORS Policy with Credentials Flag",
                        "severity": "medium",
                        "confidence": "high",
                        "cwe": "CWE-942",
                        "affected_endpoint": str(resp.url),
                        "evidence": f"Access-Control-Allow-Origin: *; Access-Control-Allow-Credentials: {acac}",
                        "description": "The endpoint advertises wildcard CORS together with credentials support.",
                        "recommended_fix": "Avoid wildcard origins for credentialed endpoints; enforce explicit origin allowlists.",
                    })
            except httpx.HTTPError:
                pass

            # Cookie security flags
            for cookie_hdr in resp.headers.get_list("set-cookie"):
                low_c = cookie_hdr.lower()
                cname = cookie_hdr.split("=", 1)[0].strip()
                missing_flags = []
                if "httponly" not in low_c:
                    missing_flags.append("HttpOnly")
                if urlparse(str(resp.url)).scheme == "https" and "secure" not in low_c:
                    missing_flags.append("Secure")
                if "samesite" not in low_c:
                    missing_flags.append("SameSite")
                if missing_flags:
                    findings.append({
                        "title": f"Cookie '{cname}' Missing Security Attributes ({', '.join(missing_flags)})",
                        "severity": "low" if "Secure" not in missing_flags else "medium",
                        "confidence": "high",
                        "cwe": "CWE-614",
                        "affected_endpoint": str(resp.url),
                        "evidence": f"Set-Cookie: {cname}=... missing {', '.join(missing_flags)}",
                        "description": "Cookie lacks recommended transport or script-access hardening attributes.",
                        "recommended_fix": "Set Secure, HttpOnly, and SameSite=Lax/Strict attributes on sensitive cookies.",
                    })

            # Directory listing & verbose stack trace / debug check
            if re.search(r"<title>\s*Index of\s*/", body_sample, re.I):
                findings.append({
                    "title": "Directory Indexing Enabled",
                    "severity": "medium",
                    "confidence": "high",
                    "cwe": "CWE-548",
                    "affected_endpoint": str(resp.url),
                    "evidence": "Response body contains 'Index of /' directory listing.",
                    "description": "The web server exposes a browsable directory index listing.",
                    "recommended_fix": "Disable directory auto-indexing in web server configuration.",
                })

            if re.search(r"(Traceback \(most recent call last\)|Werkzeug Debugger|APP_DEBUG\s*=\s*true|SQLSTATE\[|Whoops! There was an error)", body_sample, re.I):
                findings.append({
                    "title": "Verbose Debug / Error Stack Trace Exposure",
                    "severity": "medium",
                    "confidence": "high",
                    "cwe": "CWE-209",
                    "affected_endpoint": str(resp.url),
                    "evidence": "Detected stack trace or framework debug signature in HTTP response.",
                    "description": "The application exposes internal error details or debug mode output.",
                    "recommended_fix": "Disable debug mode in production and serve generic error pages.",
                })

            # Metadata endpoints: robots.txt, sitemap.xml, security.txt, swagger/openapi, .env/.git check
            base_root = f"{urlparse(str(resp.url)).scheme}://{urlparse(str(resp.url)).netloc}/"
            meta_results: Dict[str, Any] = {}
            meta_checks = [
                ("robots.txt", False),
                ("sitemap.xml", False),
                (".well-known/security.txt", False),
                ("swagger.json", True),
                ("openapi.json", True),
                (".git/HEAD", True),
                (".env", True),
            ]
            for rel_path, is_sensitive in meta_checks:
                if ctx:
                    await ctx.checkpoint()
                target_m = urljoin(base_root, rel_path)
                try:
                    async with self.rate_governor.throttle(host, per_host_rps=rate_limit_rps):
                        mresp = await client.get(target_m, follow_redirects=False)
                    meta_results[rel_path] = mresp.status_code
                    if mresp.status_code == 200:
                        txt = mresp.text[:800]
                        if rel_path == ".git/HEAD" and "ref:" in txt:
                            findings.append({
                                "title": "Exposed Git Repository Metadata (.git/HEAD)",
                                "severity": "high",
                                "confidence": "high",
                                "cwe": "CWE-538",
                                "affected_endpoint": target_m,
                                "evidence": f"HTTP 200 containing Git ref pointer: {txt.splitlines()[0][:80]}",
                                "description": "The .git metadata directory is publicly accessible over HTTP.",
                                "recommended_fix": "Deny public HTTP access to .git directories and remove VCS metadata from web roots.",
                            })
                        elif rel_path == ".env" and "=" in txt and "<html" not in txt.lower():
                            findings.append({
                                "title": "Publicly Accessible Environment Configuration (.env)",
                                "severity": "critical",
                                "confidence": "high",
                                "cwe": "CWE-538",
                                "affected_endpoint": target_m,
                                "evidence": f"HTTP 200 key-value configuration detected at {target_m} ({len(mresp.content)} bytes).",
                                "description": "Environment configuration file (.env) appears directly served by the web server.",
                                "recommended_fix": "Block access to dotfiles in web server rules and rotate any exposed configuration values.",
                            })
                        elif rel_path in ("swagger.json", "openapi.json") and ("openapi" in txt or "swagger" in txt):
                            findings.append({
                                "title": f"Public API Specification Exposed ({rel_path})",
                                "severity": "informational",
                                "confidence": "high",
                                "cwe": "CWE-200",
                                "affected_endpoint": target_m,
                                "evidence": f"HTTP 200 API specification detected at {target_m}",
                                "description": "API documentation/schema is publicly accessible. Verify whether exposure is intentional.",
                                "recommended_fix": "Restrict internal API schemas to authenticated environments if not intended for public consumers.",
                            })
                except httpx.HTTPError:
                    meta_results[rel_path] = None

        return {
            "url": url,
            "final_url": str(resp.url),
            "status_code": resp.status_code,
            "redirect_chain": redirect_chain,
            "headers": dict(resp.headers),
            "technologies": technologies,
            "tls": tls_info,
            "metadata_endpoints": meta_results,
            "findings": findings,
        }
