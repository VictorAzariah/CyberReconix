"""
Protocol-aware Web Service Detection, TLS Assessment, Security Header, Dangerous HTTP Methods,
CMS Passive Hygiene (WordPress/Drupal), and Burp Proxy support.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import re
import socket
import ssl
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse

import httpx

from app.adapters.web_tools import run_cms_passive_hygiene
from app.core.rate_limiter import HostRateGovernor
from app.core.task_engine import TaskContext

NON_WEB_SERVICE_HINTS = {
    "ssh", "ftp", "smtp", "smtps", "submission", "imap", "imaps", "pop3", "pop3s",
    "mysql", "postgresql", "mssql", "ms-sql-s", "rdp", "ms-wbt-server", "smb",
    "microsoft-ds", "netbios-ssn", "ldap", "ldaps", "vnc", "redis", "mongodb",
    "dns", "domain", "ntp", "snmp", "nfs",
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
    ("Drupal", re.compile(r"drupal", re.I), "body"),
    ("React", re.compile(r"react|__next|data-reactroot", re.I), "body"),
    ("Swagger / OpenAPI", re.compile(r"swagger-ui|openapi", re.I), "body"),
    ("Django", re.compile(r"csrfmiddlewaretoken", re.I), "body"),
]


def inspect_tls_certificate(host: str, port: int, timeout_sec: float = 5.0) -> Dict[str, Any]:
    """Perform TLS handshake and check protocol version, cipher, expiry, and hostname match."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout_sec) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert_der = ssock.getpeercert(binary_form=True)
                cipher = ssock.cipher()
                tls_version = ssock.version()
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
    """Protocol-aware web service detector and configuration auditor."""

    def __init__(self, rate_governor: HostRateGovernor) -> None:
        self.rate_governor = rate_governor

    async def probe_port_for_web(
        self,
        host: str,
        port: int,
        *,
        known_service: str = "",
        timeout_sec: float = 6.0,
        proxy_url: str = "",
    ) -> Dict[str, Any]:
        """
        Inspect an open TCP port for HTTP/HTTPS web service presence on any standard or non-standard port.
        Returns a structured classification (`web_status`: 'yes' | 'no' | 'pending' | 'error') rather
        than immediately dropping inconclusive banners.
        """
        svc_l = (known_service or "").lower().strip()
        # Only skip probing when Nmap positively confirms a strictly binary non-HTTP service
        strictly_non_web = {
            "ssh", "ftp", "smtp", "smtps", "mysql", "postgresql", "mssql", "ms-sql-s",
            "rdp", "ms-wbt-server", "smb", "microsoft-ds", "netbios-ssn", "ldap",
            "vnc", "redis", "mongodb", "dns", "domain", "ntp", "snmp", "nfs",
        }
        if svc_l and svc_l in strictly_non_web and not any(tok in svc_l for tok in ("http", "web", "ssl", "tls", "proxy")):
            return {
                "is_web": False,
                "web_status": "no",
                "url": "",
                "scheme": "",
                "host": host,
                "port": port,
                "server": "",
                "title": "",
                "confidence": "high",
                "error": "",
            }

        tls_first = port in (443, 8443, 9443, 4443, 10443) or "https" in svc_l or "ssl" in svc_l or "tls" in svc_l
        schemes = ["https", "http"] if tls_first else ["http", "https"]
        last_err = ""
        title_rx = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)

        for scheme in schemes:
            if scheme == "https":
                tls_info = await asyncio.to_thread(inspect_tls_certificate, host, port, timeout_sec)
                if not tls_info.get("tls_supported"):
                    last_err = str(tls_info.get("error") or last_err)
                    continue
            url_host = f"[{host}]" if ":" in host else host
            default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
            url = f"{scheme}://{url_host}" if default_port else f"{scheme}://{url_host}:{port}"

            client_kw: Dict[str, Any] = {"verify": False, "follow_redirects": False, "timeout": timeout_sec}
            if proxy_url:
                client_kw["proxy"] = proxy_url

            try:
                async with self.rate_governor.throttle(host, per_host_rps=2.0):
                    async with httpx.AsyncClient(**client_kw) as client:
                        resp = await client.get(url)
                if resp.status_code > 0:
                    tm = title_rx.search(resp.text[:8192] if resp.text else "")
                    page_title = re.sub(r"\s+", " ", tm.group(1)).strip()[:100] if tm else ""
                    server_hdr = resp.headers.get("server", "") or resp.headers.get("x-powered-by", "")
                    ctype = resp.headers.get("content-type", "").lower()
                    conf = "high" if (server_hdr or "html" in ctype or "json" in ctype or resp.status_code < 500) else "medium"
                    return {
                        "is_web": True,
                        "web_status": "yes",
                        "url": url,
                        "scheme": scheme,
                        "host": host,
                        "port": port,
                        "status_code": resp.status_code,
                        "server": server_hdr or ("HTTPS Service" if scheme == "https" else "HTTP Service"),
                        "title": page_title,
                        "location": resp.headers.get("location", ""),
                        "alternative_port": port not in (80, 443),
                        "confidence": conf,
                        "error": "",
                    }
            except httpx.HTTPError as exc:
                last_err = str(exc)
                continue

        inconclusive = svc_l in ("", "unknown", "tcpwrapped")
        return {
            "is_web": False,
            "web_status": "pending" if inconclusive and not last_err else ("error" if last_err else "pending"),
            "url": "",
            "scheme": "",
            "host": host,
            "port": port,
            "server": svc_l,
            "title": "",
            "confidence": "low",
            "error": last_err[:240],
        }

    async def assess_web_target(
        self,
        ctx: Optional[TaskContext],
        url: str,
        *,
        rate_limit_rps: float = 2.0,
        timeout_sec: float = 10.0,
        proxy_url: str = "",
    ) -> Dict[str, Any]:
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
                if tls_info.get("cipher_bits") and int(tls_info["cipher_bits"]) < 128:
                    findings.append({
                        "title": f"Weak TLS Cipher Negotiated ({tls_info.get('cipher')})",
                        "severity": "medium",
                        "confidence": "high",
                        "cwe": "CWE-326",
                        "affected_endpoint": url,
                        "evidence": f"Cipher={tls_info.get('cipher')} ({tls_info.get('cipher_bits')} bits)",
                        "description": "TLS endpoint negotiated a weak cipher suite (<128 bits).",
                        "recommended_fix": "Configure modern AEAD ciphers (AES-GCM, ChaCha20-Poly1305).",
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
                        "title": "Untrusted or Hostname-Mismatched TLS Certificate",
                        "severity": "medium",
                        "confidence": "high",
                        "cwe": "CWE-295",
                        "affected_endpoint": url,
                        "evidence": str(tls_info.get("verification_error")),
                        "description": "TLS certificate failed validation or hostname verification.",
                        "recommended_fix": "Deploy a valid CA-signed certificate matching the endpoint SAN.",
                    })

        client_kwargs: Dict[str, Any] = {"verify": False, "follow_redirects": True, "timeout": timeout_sec}
        if proxy_url:
            client_kwargs["proxy"] = proxy_url

        async with httpx.AsyncClient(**client_kwargs) as client:
            async with self.rate_governor.throttle(host, per_host_rps=rate_limit_rps):
                resp = await client.get(url)

            headers_lower = {k.lower(): v for k, v in resp.headers.items()}
            body_sample = resp.text[:50000] if resp.text else ""
            redirect_chain = [str(r.url) for r in resp.history] + [str(resp.url)]

            # Check HTTP -> HTTPS redirect posture when tested over HTTP
            if parsed.scheme == "http" and urlparse(str(resp.url)).scheme != "https":
                findings.append({
                    "title": "Cleartext HTTP Endpoint Does Not Redirect to HTTPS",
                    "severity": "medium",
                    "confidence": "high",
                    "cwe": "CWE-319",
                    "affected_endpoint": url,
                    "evidence": f"GET {url} remained on HTTP ({resp.url}, status={resp.status_code}).",
                    "description": "The HTTP endpoint serves content without redirecting users to HTTPS.",
                    "recommended_fix": "Configure permanent 301/308 redirects from HTTP to HTTPS and enable HSTS.",
                })

            server_hdr = headers_lower.get("server", "")
            powered_hdr = headers_lower.get("x-powered-by", "")
            for tech_name, regex, source in TECH_SIGNATURES:
                hay = server_hdr if source == "header:server" else (powered_hdr if source == "header:x-powered-by" else body_sample)
                if hay and regex.search(hay) and tech_name not in technologies:
                    technologies.append(tech_name)

            if any(h in headers_lower for h in ("via", "x-forwarded-for", "cf-ray", "x-cache")):
                technologies.append("Reverse Proxy / CDN")

            if server_hdr and any(ch.isdigit() for ch in server_hdr):
                findings.append({
                    "title": "Detailed Server Version Banner Exposed",
                    "severity": "informational",
                    "confidence": "high",
                    "cwe": "CWE-200",
                    "affected_endpoint": str(resp.url),
                    "evidence": f"Server: {server_hdr}",
                    "description": "HTTP response discloses specific server software and version details.",
                    "recommended_fix": "Suppress detailed version tokens in server configuration.",
                })
            if powered_hdr:
                findings.append({
                    "title": "X-Powered-By Technology Header Exposed",
                    "severity": "informational",
                    "confidence": "high",
                    "cwe": "CWE-200",
                    "affected_endpoint": str(resp.url),
                    "evidence": f"X-Powered-By: {powered_hdr}",
                    "description": "Application exposes backend framework/runtime information via X-Powered-By.",
                    "recommended_fix": "Remove the X-Powered-By header from responses.",
                })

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
                        "description": f"The security header '{hdr}' was absent.",
                        "recommended_fix": fix,
                    })

            # Dangerous HTTP methods check (OPTIONS)
            try:
                async with self.rate_governor.throttle(host, per_host_rps=rate_limit_rps):
                    opt_resp = await client.options(str(resp.url))
                allow_hdr = opt_resp.headers.get("allow", "")
                dangerous = [m for m in ("TRACE", "PUT", "DELETE", "CONNECT") if m in allow_hdr.upper()]
                if dangerous:
                    findings.append({
                        "title": f"Potentially Dangerous HTTP Methods Advertised ({', '.join(dangerous)})",
                        "severity": "low",
                        "confidence": "medium",
                        "cwe": "CWE-749",
                        "affected_endpoint": str(resp.url),
                        "evidence": f"OPTIONS Allow: {allow_hdr}",
                        "description": f"Server advertised potentially risky HTTP methods: {', '.join(dangerous)}.",
                        "recommended_fix": "Restrict allowed HTTP methods to only those explicitly required (e.g. GET, POST, HEAD).",
                    })
            except httpx.HTTPError:
                pass

            # CORS misconfiguration check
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
                        "description": "Endpoint reflects arbitrary Origin values with Access-Control-Allow-Credentials: true.",
                        "recommended_fix": "Enforce a strict origin allowlist before setting CORS headers.",
                    })
                elif acao == "*" and acac == "true":
                    findings.append({
                        "title": "Wildcard CORS Policy with Credentials Flag",
                        "severity": "medium",
                        "confidence": "high",
                        "cwe": "CWE-942",
                        "affected_endpoint": str(resp.url),
                        "evidence": f"Access-Control-Allow-Origin: *; Access-Control-Allow-Credentials: {acac}",
                        "description": "Wildcard CORS combined with credentials flag.",
                        "recommended_fix": "Avoid wildcard origins for credentialed endpoints.",
                    })
            except httpx.HTTPError:
                pass

            # Cookie security attributes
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

            if re.search(r"<title>\s*Index of\s*/", body_sample, re.I):
                findings.append({
                    "title": "Directory Indexing Enabled",
                    "severity": "medium",
                    "confidence": "high",
                    "cwe": "CWE-548",
                    "affected_endpoint": str(resp.url),
                    "evidence": "Response body contains 'Index of /' directory listing.",
                    "description": "Web server exposes a browsable directory index listing.",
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
                    "description": "Application exposes internal error details or debug mode output.",
                    "recommended_fix": "Disable debug mode in production and serve generic error pages.",
                })

            # Passive CMS (WordPress / Drupal) configuration hygiene
            cms_findings = await run_cms_passive_hygiene(str(resp.url), client)
            findings.extend(cms_findings)

            # Login form & interesting GET/POST parameter extraction
            form_candidates: List[Dict[str, Any]] = []
            for fm in re.finditer(r"<form\b([^>]*)>(.*?)</form>", body_sample, re.I | re.S):
                attrs, inner = fm.group(1), fm.group(2)
                action_m = re.search(r'action=["\']([^"\']*)["\']', attrs, re.I)
                method_m = re.search(r'method=["\']([^"\']*)["\']', attrs, re.I)
                inputs = re.findall(r'<input\b[^>]*name=["\']([^"\']+)["\']', inner, re.I)
                has_pw = bool(re.search(r'type=["\']password["\']', inner, re.I))
                form_candidates.append({
                    "action": urljoin(str(resp.url), action_m.group(1)) if action_m else str(resp.url),
                    "method": (method_m.group(1) if method_m else "GET").upper(),
                    "inputs": inputs[:20],
                    "is_login_form": has_pw,
                })
            query_params = [kv.split("=", 1)[0] for kv in urlparse(str(resp.url)).query.split("&") if "=" in kv]
            all_param_names = sorted({*query_params, *(inp for f in form_candidates for inp in f["inputs"])})
            interesting_names = [
                p for p in all_param_names
                if p.lower() in {"id", "user", "account", "redirect", "url", "next", "file", "path", "search", "query", "callback", "token"}
            ]
            if form_candidates or interesting_names:
                findings.append({
                    "title": "Login Forms / Interesting Parameters Identified for Contextual Testing",
                    "severity": "informational",
                    "confidence": "high",
                    "cwe": "CWE-20",
                    "affected_endpoint": str(resp.url),
                    "evidence": f"Forms={len(form_candidates)} (login={sum(1 for f in form_candidates if f['is_login_form'])}) | Parameters={all_param_names} | Priority={interesting_names}",
                    "description": "Identified HTML forms and contextually sensitive parameters for targeted non-destructive validation (e.g., SQLi/XSS/SSRF/IDOR).",
                    "recommended_fix": "Apply parameterized queries, server-side authorization checks, CSRF tokens, and allowlisted redirect validation.",
                })

            # Metadata endpoints
            base_root = f"{urlparse(str(resp.url)).scheme}://{urlparse(str(resp.url)).netloc}/"
            meta_results: Dict[str, Any] = {}
            for rel_path in ("robots.txt", "sitemap.xml", ".well-known/security.txt", "swagger.json", "openapi.json", ".git/HEAD", ".env"):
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
                                "evidence": f"HTTP 200 Git ref pointer: {txt.splitlines()[0][:80]}",
                                "description": ".git metadata directory is publicly accessible over HTTP.",
                                "recommended_fix": "Deny public HTTP access to .git directories.",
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
                                "recommended_fix": "Block access to dotfiles and rotate exposed configuration values.",
                            })
                        elif rel_path in ("swagger.json", "openapi.json") and ("openapi" in txt or "swagger" in txt):
                            findings.append({
                                "title": f"Public API Specification Exposed ({rel_path})",
                                "severity": "informational",
                                "confidence": "high",
                                "cwe": "CWE-200",
                                "affected_endpoint": target_m,
                                "evidence": f"HTTP 200 API specification detected at {target_m}",
                                "description": "API documentation/schema is publicly accessible.",
                                "recommended_fix": "Restrict internal API schemas to authenticated environments if unintended.",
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
            "html_sample": body_sample,
            "forms": form_candidates,
            "interesting_parameters": interesting_names,
            "findings": findings,
        }
