"""
JavaScript & TypeScript Deep Security Analyzer (`js_analyzer.py`) for CyberReconix 2.0:
- Crawls referenced `.js`, `.mjs`, `.ts`, `.tsx`, minified JS bundles, and `.js.map` source maps
  strictly within authorized target scope
- Extracts & deduplicates API endpoints, HTTP methods, query/body parameters, debug routes,
  internal hostnames, exposed env/config objects, insecure crypto calls, client-side auth checks,
  and interesting dev comments
- Validates secret detections with Shannon entropy + provider patterns + placeholder suppression
  and classifies matches cleanly into:
    confirmed_secret | potential_sensitive | public_identifier | false_positive
"""

from __future__ import annotations

import math
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import httpx

from app.core.rate_limiter import HostRateGovernor
from app.core.task_engine import TaskContext

_SCRIPT_SRC_RE = re.compile(r'<script[^>]+src=["\']([^"\']+\.(?:js|mjs|ts|tsx)(?:\?[^"\']*)?)["\']', re.I)
_SOURCEMAP_RE = re.compile(r"//[#@]\s*sourceMappingURL=([^\s\"']+)", re.I)
_ENDPOINT_RE = re.compile(
    r"""(?:fetch|axios\.(?:get|post|put|patch|delete)|\.open|\$\.(?:get|post|ajax))\(\s*["'`]([/a-zA-Z0-9_{}:.?=&%-]{2,140})["'`]""",
    re.I,
)
_QUOTED_API_PATH_RE = re.compile(r"""["'`](/(?:api|v\d+|graphql|admin|debug|internal|oauth|auth|swagger)[/a-zA-Z0-9_{}:.?=&%-]{0,120})["'`]""")
_METHOD_ENDPOINT_RE = re.compile(
    r"""\b(GET|POST|PUT|PATCH|DELETE|OPTIONS)\b[^;\n]{0,60}?["'`]([/a-zA-Z0-9_{}:.?=&%-]{2,120})["'`]""",
    re.I,
)
_PARAM_RE = re.compile(r"""(?:[?&]|["'\s,{])(id|user|account|redirect|url|next|file|path|search|query|callback|token|role|isAdmin|admin)\s*(?:=|:)""", re.I)
_INTERNAL_URL_RE = re.compile(r"""https?://(?:10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|[a-z0-9-]+\.(?:internal|local|corp|lan|intranet))(?:[:/\w.-]*)""", re.I)
_DEBUG_ROUTE_RE = re.compile(r"""["'`](/(?:debug|_profiler|__debug__|actuator(?:/env|/heapdump)?|phpinfo|server-status|swagger-ui|graphiql)[/\w.-]*)["'`]""", re.I)
_ENV_CONFIG_RE = re.compile(r"""(?:process\.env\.[A-Z0-9_]{3,}|REACT_APP_[A-Z0-9_]+|NEXT_PUBLIC_[A-Z0-9_]+|VITE_[A-Z0-9_]+)\s*[:=]\s*["'`]([^"'`]{1,120})["'`]""")
_WEAK_CRYPTO_RE = re.compile(r"""\b(?:CryptoJS\.(?:MD5|SHA1|DES|TripleDES|mode\.ECB)|createHash\(\s*["'](?:md5|sha1)["']\)|AES-ECB)\b""", re.I)
_CLIENT_AUTH_RE = re.compile(r"""\b(?:if\s*\(\s*(?:user\.)?(?:isAdmin|role\s*===?\s*["']admin["'])|localStorage\.getItem\(\s*["'](?:role|isAdmin|auth)["']\))""", re.I)
_DEV_COMMENT_RE = re.compile(r"""(?://|/\*)\s*(TODO|FIXME|HACK|XXX|SECRET|PASSWORD|TEMP|DEBUG)\b[^\n*]{0,140}""", re.I)

_PLACEHOLDER_MARKERS = (
    "example", "placeholder", "changeme", "your_", "your-", "<api", "xxxx",
    "test_key", "dummy", "sample", "replace_with", "insert_", "null", "undefined", "123456",
)

_PUBLIC_ID_PREFIXES = ("pk_live_", "pk_test_", "G-", "UA-", "GTM-", "AIzaSy")

_SECRET_PATTERNS: List[Tuple[str, re.Pattern[str], str]] = [
    ("AWS Access Key ID", re.compile(r"\b(AKIA[0-9A-Z]{16})\b"), "confirmed_secret"),
    ("GitHub Token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{20,})\b"), "confirmed_secret"),
    ("Stripe Live Secret Key", re.compile(r"\b(sk_live_[0-9a-zA-Z]{16,})\b"), "confirmed_secret"),
    ("Private Key PEM Block", re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)"), "confirmed_secret"),
    ("OpenRouter Key", re.compile(r"\b(sk-or-v1-[A-Za-z0-9_-]{16,})\b"), "confirmed_secret"),
    ("Slack Token", re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{10,})\b"), "confirmed_secret"),
    ("Stripe Publishable Key", re.compile(r"\b(pk_(?:live|test)_[0-9a-zA-Z]{16,})\b"), "public_identifier"),
    ("Google Client/Maps Key", re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b"), "public_identifier"),
    (
        "Generic Credential / Secret Assignment",
        re.compile(r"""(?i)\b(?:api[_-]?key|api[_-]?secret|auth[_-]?token|jwt[_-]?secret|client[_-]?secret|encryption[_-]?key|db[_-]?pass(?:word)?|secret[_-]?key)\b\s*[:=]\s*["'`]([^"'`\n]{8,120})["'`]"""),
        "potential_sensitive",
    ),
]


def shannon_entropy(data: str) -> float:
    if not data:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in data:
        freq[ch] = freq.get(ch, 0) + 1
    length = float(len(data))
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def classify_secret_candidate(label: str, matched_value: str, base_category: str, line_context: str = "") -> str:
    val = matched_value.strip()
    low = val.lower()
    ctx_low = line_context.lower()
    if any(p in low or p in ctx_low for p in _PLACEHOLDER_MARKERS):
        return "false_positive"
    if base_category == "confirmed_secret":
        return "confirmed_secret"
    if base_category == "public_identifier" or any(val.startswith(p) for p in _PUBLIC_ID_PREFIXES):
        return "public_identifier"
    ent = shannon_entropy(val)
    if len(val) >= 24 and ent >= 3.8 and not val.isalpha() and not val.isdigit():
        return "confirmed_secret"
    if len(val) >= 10 and ent >= 3.0:
        return "potential_sensitive"
    return "false_positive"


def analyze_js_ts_source(
    source_text: str,
    *,
    source_url: str,
) -> Dict[str, Any]:
    """Static deep security analysis over a JS, TS, minified bundle, or extracted sourceMap body."""
    lines = (source_text or "").splitlines()
    endpoints: Dict[Tuple[str, str], Dict[str, Any]] = {}
    params_found: set[str] = set()
    internal_urls: set[str] = set()
    debug_routes: set[str] = set()
    exposed_env: List[Dict[str, Any]] = []
    weak_crypto: List[Dict[str, Any]] = []
    client_auth_notes: List[Dict[str, Any]] = []
    dev_comments: List[Dict[str, Any]] = []
    secrets_classified: List[Dict[str, Any]] = []
    suppressed_fp: List[Dict[str, Any]] = []
    seen_secrets: set[str] = set()
    sourcemap_ref = ""

    m_sm = _SOURCEMAP_RE.search(source_text or "")
    if m_sm:
        sourcemap_ref = m_sm.group(1).strip()

    for line_no, line in enumerate(lines, 1):
        # 1. Method-linked endpoints
        for m in _METHOD_ENDPOINT_RE.finditer(line):
            method, path = m.group(1).upper(), m.group(2)
            endpoints[(method, path)] = {"method": method, "path": path, "source": source_url, "line": line_no}
        for m in _ENDPOINT_RE.finditer(line):
            path = m.group(1)
            endpoints.setdefault(("GET", path), {"method": "GET", "path": path, "source": source_url, "line": line_no})
        for m in _QUOTED_API_PATH_RE.finditer(line):
            path = m.group(1)
            endpoints.setdefault(("ANY", path), {"method": "ANY", "path": path, "source": source_url, "line": line_no})

        for m in _PARAM_RE.finditer(line):
            params_found.add(m.group(1))
        for m in _INTERNAL_URL_RE.finditer(line):
            internal_urls.add(m.group(0))
        for m in _DEBUG_ROUTE_RE.finditer(line):
            debug_routes.add(m.group(1))
        for m in _ENV_CONFIG_RE.finditer(line):
            exposed_env.append({"line": line_no, "snippet": m.group(0)[:120], "source": source_url})
        for m in _WEAK_CRYPTO_RE.finditer(line):
            weak_crypto.append({"line": line_no, "snippet": m.group(0), "source": source_url})
        for m in _CLIENT_AUTH_RE.finditer(line):
            client_auth_notes.append({"line": line_no, "snippet": line.strip()[:140], "source": source_url})
        for m in _DEV_COMMENT_RE.finditer(line):
            dev_comments.append({"line": line_no, "comment": m.group(0)[:140], "source": source_url})

        for label, rx, base_cat in _SECRET_PATTERNS:
            for m in rx.finditer(line):
                val = m.group(1)
                cls = classify_secret_candidate(label, val, base_cat, line)
                if cls == "false_positive":
                    suppressed_fp.append({"label": label, "line": line_no, "reason": "placeholder_or_low_entropy"})
                    continue
                masked = f"{val[:4]}...{val[-4:]}" if len(val) > 10 else "[MASKED]"
                sig = f"{label}:{masked}"
                if sig in seen_secrets:
                    continue
                seen_secrets.add(sig)
                secrets_classified.append({
                    "label": label,
                    "classification": cls,
                    "masked_value": masked,
                    "entropy": round(shannon_entropy(val), 2),
                    "source": source_url,
                    "line": line_no,
                })

    findings: List[Dict[str, Any]] = []
    confirmed = [s for s in secrets_classified if s["classification"] == "confirmed_secret"]
    potential = [s for s in secrets_classified if s["classification"] == "potential_sensitive"]

    if confirmed:
        findings.append({
            "title": f"Confirmed Hardcoded Secret(s) Exposed in Frontend Asset ({len(confirmed)})",
            "severity": "high",
            "confidence": "high",
            "cwe": "CWE-798",
            "affected_endpoint": source_url,
            "evidence": "\n".join(f"L{s['line']}: {s['label']} ({s['masked_value']}, entropy={s['entropy']})" for s in confirmed[:8]),
            "description": "High-confidence hardcoded secrets or private keys were detected inside publicly served JavaScript/TypeScript code.",
            "recommended_fix": "Revoke and rotate exposed secrets immediately; move credentials exclusively to server-side environment storage.",
        })
    if potential:
        findings.append({
            "title": f"Potentially Sensitive Configuration / Token in JS/TS Asset ({len(potential)})",
            "severity": "medium",
            "confidence": "medium",
            "cwe": "CWE-200",
            "affected_endpoint": source_url,
            "evidence": "\n".join(f"L{s['line']}: {s['label']} ({s['masked_value']}, entropy={s['entropy']})" for s in potential[:8]),
            "description": "Potentially sensitive tokens or secret assignments appear inside client-side scripts and require manual review.",
            "recommended_fix": "Confirm whether exposed values grant privileged access and strip non-public configuration keys from frontend bundles.",
        })
    if internal_urls:
        findings.append({
            "title": "Internal Hostnames / RFC1918 URLs Referenced in Client Scripts",
            "severity": "low",
            "confidence": "high",
            "cwe": "CWE-200",
            "affected_endpoint": source_url,
            "evidence": ", ".join(sorted(internal_urls)[:10]),
            "description": "Frontend assets reference internal network hosts or staging service URLs.",
            "recommended_fix": "Remove internal infrastructure hostnames from production client bundles.",
        })
    if weak_crypto:
        findings.append({
            "title": "Weak Cryptographic Primitive Usage in Client Code",
            "severity": "low",
            "confidence": "medium",
            "cwe": "CWE-327",
            "affected_endpoint": source_url,
            "evidence": "; ".join(f"L{w['line']}: {w['snippet']}" for w in weak_crypto[:6]),
            "description": "Legacy cryptographic algorithms (MD5/SHA1/DES/ECB) detected in client-side JS/TS.",
            "recommended_fix": "Replace legacy hashes/ciphers with WebCrypto AES-GCM / SHA-256 and never rely on client crypto for access control.",
        })
    if client_auth_notes:
        findings.append({
            "title": "Client-Side Authorization Logic Detected (Verify Server Enforcement)",
            "severity": "informational",
            "confidence": "medium",
            "cwe": "CWE-602",
            "affected_endpoint": source_url,
            "evidence": "; ".join(f"L{c['line']}: {c['snippet']}" for c in client_auth_notes[:5]),
            "description": "Client script evaluates admin/role state locally; ensure backend APIs enforce equivalent server-side authorization.",
            "recommended_fix": "Perform all authorization checks strictly on the server for every privileged API route.",
        })

    return {
        "source_url": source_url,
        "sourcemap_ref": sourcemap_ref,
        "endpoints": list(endpoints.values()),
        "parameters": sorted(params_found),
        "internal_urls": sorted(internal_urls),
        "debug_routes": sorted(debug_routes),
        "exposed_env": exposed_env[:20],
        "weak_crypto": weak_crypto[:20],
        "client_auth_notes": client_auth_notes[:20],
        "dev_comments": dev_comments[:20],
        "secrets_classified": secrets_classified,
        "false_positives_suppressed": suppressed_fp,
        "findings": findings,
    }


async def analyze_target_js_assets(
    ctx: Optional[TaskContext],
    rate_governor: HostRateGovernor,
    base_url: str,
    html_body: str = "",
    *,
    extra_script_urls: Optional[List[str]] = None,
    rate_limit_rps: float = 2.0,
    max_scripts: int = 12,
    proxy_url: str = "",
) -> Dict[str, Any]:
    """Fetch in-scope JS/TS/sourcemap assets from a web target and aggregate deduplicated intelligence."""
    parsed_root = urlparse(base_url)
    root_host = (parsed_root.hostname or "").lower()
    candidates: List[str] = []

    for m in _SCRIPT_SRC_RE.finditer(html_body or ""):
        candidates.append(urljoin(base_url, m.group(1)))
    for extra in extra_script_urls or []:
        if extra.lower().endswith((".js", ".mjs", ".ts", ".tsx", ".map")):
            candidates.append(extra)

    in_scope_urls: List[str] = []
    seen_u: set[str] = set()
    for u in candidates:
        pu = urlparse(u)
        if pu.scheme in ("http", "https") and (pu.hostname or "").lower() == root_host and u not in seen_u:
            seen_u.add(u)
            in_scope_urls.append(u)
            if len(in_scope_urls) >= max_scripts:
                break

    kw: Dict[str, Any] = {"verify": False, "follow_redirects": False, "timeout": 8.0}
    if proxy_url:
        kw["proxy"] = proxy_url

    all_endpoints: Dict[Tuple[str, str], Dict[str, Any]] = {}
    all_params: set[str] = set()
    all_secrets: List[Dict[str, Any]] = []
    all_findings: List[Dict[str, Any]] = []
    sourcemaps_exposed: List[str] = []
    scanned_files: List[str] = []

    async with httpx.AsyncClient(**kw) as client:
        for script_url in in_scope_urls:
            if ctx:
                await ctx.checkpoint()
            try:
                async with rate_governor.throttle(root_host, per_host_rps=rate_limit_rps):
                    resp = await client.get(script_url)
                if resp.status_code != 200:
                    continue
                scanned_files.append(script_url)
                res = analyze_js_ts_source(resp.text[:400_000], source_url=script_url)
                for ep in res["endpoints"]:
                    all_endpoints[(ep["method"], ep["path"])] = ep
                all_params.update(res["parameters"])
                all_secrets.extend(res["secrets_classified"])
                all_findings.extend(res["findings"])

                # Check accessible SourceMap if declared (only inside target host scope)
                sm_ref = res.get("sourcemap_ref") or ""
                if sm_ref and not sm_ref.startswith("data:"):
                    sm_url = urljoin(script_url, sm_ref)
                    if (urlparse(sm_url).hostname or "").lower() == root_host:
                        try:
                            async with rate_governor.throttle(root_host, per_host_rps=rate_limit_rps):
                                sm_resp = await client.get(sm_url)
                            if sm_resp.status_code == 200 and '"sources"' in sm_resp.text[:2000]:
                                sourcemaps_exposed.append(sm_url)
                                all_findings.append({
                                    "title": f"Accessible JavaScript Source Map Exposed ({PathLikeName(sm_url)})",
                                    "severity": "medium",
                                    "confidence": "high",
                                    "cwe": "CWE-540",
                                    "affected_endpoint": sm_url,
                                    "evidence": f"HTTP 200 source map at {sm_url} ({len(sm_resp.content)} bytes)",
                                    "description": "Publicly accessible .js.map exposes unminified original TypeScript/JavaScript source files and internal structure.",
                                    "recommended_fix": "Remove .map files from public web roots or restrict access strictly to private symbol servers.",
                                })
                                sm_res = analyze_js_ts_source(sm_resp.text[:300_000], source_url=sm_url)
                                for ep in sm_res["endpoints"]:
                                    all_endpoints[(ep["method"], ep["path"])] = ep
                                all_params.update(sm_res["parameters"])
                                all_secrets.extend(sm_res["secrets_classified"])
                                all_findings.extend(sm_res["findings"])
                        except httpx.HTTPError:
                            pass
            except httpx.HTTPError:
                continue

    return {
        "scripts_scanned": scanned_files,
        "sourcemaps_exposed": sourcemaps_exposed,
        "endpoints": list(all_endpoints.values()),
        "parameters": sorted(all_params),
        "secrets": all_secrets,
        "findings": all_findings,
    }


def PathLikeName(url: str) -> str:
    return urlparse(url).path.rsplit("/", 1)[-1] or url
