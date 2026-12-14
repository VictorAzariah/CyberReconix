"""
Optional Burp Suite Integration Service:
- Independently switchable (Enable / Disable toggle; never modifies global Windows OS proxy)
- Dedicated CyberReconix HTTP proxy profile (default 127.0.0.1:8080, custom Burp CA cert support)
- Automatic local Burp installation & version detection (Community vs Professional capability detection)
- Encrypted REST API key storage via SecretVault
- Connection test, proxy request forwarding for manual inspection, and REST API issue correlation
"""

from __future__ import annotations

import json
import os
import platform
import re
import socket
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import httpx

from app.core.database import Database, rows_to_dicts, utcnow_iso
from app.core.scope_engine import ScopeEngine
from app.core.security import SecretVault, redact_secrets
from app.services.findings_service import FindingsService


def detect_local_burp_install(custom_path: str = "") -> Dict[str, Any]:
    """Detect locally installed Burp Suite desktop binary & metadata without launching GUI."""
    candidates: List[Path] = []
    if custom_path.strip():
        candidates.append(Path(custom_path.strip()))
    if platform.system() == "Windows":
        local = Path(os.environ.get("LOCALAPPDATA", ""))
        candidates.extend([
            local / "Programs" / "BurpSuite" / "BurpSuite.exe",
            local / "Programs" / "BurpSuiteCommunity" / "BurpSuiteCommunity.exe",
            Path(r"C:\Program Files\BurpSuitePro\BurpSuitePro.exe"),
            Path(r"C:\Program Files\BurpSuiteCommunity\BurpSuiteCommunity.exe"),
        ])
    else:
        candidates.extend([Path("/usr/bin/burpsuite"), Path("/usr/local/bin/burpsuite")])

    for cand in candidates:
        if cand.is_file():
            version = "installed"
            edition = "Community / Desktop"
            conf = cand.resolve().parent / ".install4j" / "i4jparams.conf"
            if conf.is_file():
                txt = conf.read_text(encoding="utf-8", errors="ignore")
                mv = re.search(r'applicationVersion="([^"]+)"', txt)
                if mv:
                    version = mv.group(1)
                if "pro" in txt.lower() or "professional" in cand.name.lower():
                    edition = "Professional"
            return {
                "installed": True,
                "install_path": str(cand.resolve()),
                "version": version,
                "edition": edition,
            }
    return {"installed": False, "install_path": custom_path, "version": "", "edition": ""}


class BurpService:
    """Manages switchable Burp Suite proxy forwarding, CA verification, REST probing, and logs."""

    SECRET_KEY_NAME = "burp_rest_api_key"
    SETTING_KEY = "burp_config"

    def __init__(self, db: Database, vault: SecretVault, scope_engine: ScopeEngine, findings_service: FindingsService) -> None:
        self.db = db
        self.vault = vault
        self.scope_engine = scope_engine
        self.findings = findings_service

    def _log_event(self, detail: str) -> None:
        self.db.log_activity("burp_integration", redact_secrets(detail), actor="burp_bridge")

    def get_capabilities(self, cfg: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        c = cfg or self.get_config()
        detected = c.get("detected_install") or {}
        edition = str(detected.get("edition") or "")
        is_pro = "professional" in edition.lower() or c.get("has_api_key", False)
        return {
            "installed": bool(detected.get("installed")),
            "edition": edition or ("Professional (REST configured)" if is_pro else "Not detected / Community Proxy"),
            "community_mode": not is_pro,
            "proxy_supported": True,
            "active_scan_supported": bool(is_pro),
            "rest_api_supported": bool(is_pro),
            "supports_proxy_forwarding": True,
            "supports_http_history_capture": True,
            "supports_passive_pro_rest_scan": bool(is_pro),
            "supports_active_pro_rest_scan": bool(is_pro),
            "supports_rest_issue_sync": bool(is_pro),
            "supports_rest_crawling": bool(is_pro),
            "limitations_notice": (
                "Full Burp Suite Professional REST API v0.1 active/passive scanning, site crawling, stop control, and issue import available."
                if is_pro
                else "Burp Suite Community Edition supports CyberReconix Proxy forwarding, CA verification, and HTTP history capture, "
                "but does NOT expose Burp Professional's headless REST v0.1 active scanner or automated issue export API."
            ),
            "notes": [
                (
                    "Full Burp Suite Professional REST API v0.1 active/passive scanning, site crawling, stop control, and issue import available."
                    if is_pro
                    else "Burp Suite Community Edition supports CyberReconix Proxy forwarding, CA verification, and HTTP history capture, "
                    "but does NOT expose Burp Professional's headless REST v0.1 active scanner or automated issue export API."
                )
            ],
        }

    def get_config(self) -> Dict[str, Any]:
        defaults: Dict[str, Any] = {
            "enabled": False,
            "proxy_host": "127.0.0.1",
            "proxy_port": 8080,
            "rest_api_url": "http://127.0.0.1:1337",
            "install_path": "",
            "ca_cert_path": "",
            "route_web_scans": True,
            "route_crawlers": True,
            "verify_proxy_tls": True,
        }
        saved = self.db.get_setting(self.SETTING_KEY, {}) or {}
        defaults.update(saved)

        detected = detect_local_burp_install(str(defaults.get("install_path") or ""))
        if detected["installed"] and not defaults.get("install_path"):
            defaults["install_path"] = detected["install_path"]

        key = self.vault.get_secret(self.SECRET_KEY_NAME) or ""
        out = {
            **defaults,
            "proxy_url": f"http://{defaults['proxy_host']}:{int(defaults['proxy_port'])}" if defaults["enabled"] else "",
            "has_api_key": bool(key),
            "api_key_preview": f"{key[:4]}...{key[-2:]}" if len(key) >= 8 else ("configured" if key else ""),
            "detected_install": detected,
        }
        out["capabilities"] = self.get_capabilities(out)
        return out

    def update_config(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        cur = self.db.get_setting(self.SETTING_KEY, {}) or {}
        rest_url = str(payload.get("rest_api_url", cur.get("rest_api_url", "http://127.0.0.1:1337")) or "").strip()
        if rest_url:
            p_rest = urlparse(rest_url)
            if (p_rest.hostname or "").lower() not in ("127.0.0.1", "localhost", "::1", "host.docker.internal"):
                raise ValueError("Burp REST API endpoint must remain bound to loopback (127.0.0.1 / localhost) for security.")

        new_cfg = {
            "enabled": bool(payload.get("enabled", cur.get("enabled", False))),
            "proxy_host": str(payload.get("proxy_host", cur.get("proxy_host", "127.0.0.1")) or "127.0.0.1").strip(),
            "proxy_port": max(1, min(int(payload.get("proxy_port", cur.get("proxy_port", 8080))), 65535)),
            "rest_api_url": rest_url,
            "install_path": str(payload.get("install_path", cur.get("install_path", "")) or "").strip(),
            "ca_cert_path": str(payload.get("ca_cert_path", cur.get("ca_cert_path", "")) or "").strip(),
            "route_web_scans": bool(payload.get("route_web_scans", cur.get("route_web_scans", True))),
            "route_crawlers": bool(payload.get("route_crawlers", cur.get("route_crawlers", True))),
            "verify_proxy_tls": bool(payload.get("verify_proxy_tls", cur.get("verify_proxy_tls", True))),
        }
        self.db.set_setting(self.SETTING_KEY, new_cfg)

        if payload.get("clear_api_key"):
            self.vault.delete_secret(self.SECRET_KEY_NAME)
        elif payload.get("api_key"):
            self.vault.set_secret(self.SECRET_KEY_NAME, str(payload["api_key"]).strip())

        # Keep global_settings.burp_proxy_url synchronized cleanly (empty when disabled)
        gs = self.db.get_setting("global_settings", {}) or {}
        gs["burp_proxy_url"] = f"http://{new_cfg['proxy_host']}:{new_cfg['proxy_port']}" if new_cfg["enabled"] else ""
        self.db.set_setting("global_settings", gs)

        self._log_event(
            f"Updated Burp Suite integration: enabled={new_cfg['enabled']}, proxy={new_cfg['proxy_host']}:{new_cfg['proxy_port']}"
        )
        return self.get_config()

    def get_active_proxy_url(self) -> str:
        cfg = self.get_config()
        return cfg["proxy_url"] if cfg["enabled"] else ""

    def _get_httpx_verify(self, cfg: Dict[str, Any]) -> Any:
        ca_path = str(cfg.get("ca_cert_path") or "").strip()
        if ca_path and Path(ca_path).is_file():
            return ca_path
        return bool(cfg.get("verify_proxy_tls", True))

    async def test_connection(self) -> Dict[str, Any]:
        cfg = self.get_config()
        host = cfg["proxy_host"]
        port = int(cfg["proxy_port"])
        proxy_url = f"http://{host}:{port}"

        proxy_reachable = False
        burp_ca_detectable = False
        proxy_error = None
        try:
            with socket.create_connection((host, port), timeout=2.5):
                proxy_reachable = True
            try:
                async with httpx.AsyncClient(proxy=proxy_url, timeout=3.5, verify=self._get_httpx_verify(cfg)) as client:
                    r = await client.get("http://burpsuite/")
                    if r.status_code == 200 and ("burp" in r.text.lower() or "portswigger" in r.text.lower()):
                        burp_ca_detectable = True
            except Exception:
                pass
        except Exception as exc:
            proxy_error = str(exc)

        rest_reachable = False
        rest_mode = "unavailable"
        rest_error = None
        rest_base = (cfg.get("rest_api_url") or "").rstrip("/")
        if rest_base:
            api_key = self.vault.get_secret(self.SECRET_KEY_NAME) or ""
            probe_url = f"{rest_base}/{api_key}/v0.1/" if api_key else f"{rest_base}/v0.1/"
            try:
                async with httpx.AsyncClient(timeout=3.0) as client:
                    rr = await client.get(probe_url)
                    if rr.status_code == 200:
                        rest_reachable = True
                        rest_mode = "rest_api_v0.1_ready"
                    elif rr.status_code in (401, 403):
                        rest_reachable = True
                        rest_mode = "rest_api_auth_required"
                        rest_error = f"REST API returned HTTP {rr.status_code}; verify Burp API key."
                    else:
                        rest_error = f"REST API returned HTTP {rr.status_code}"
            except Exception as exc:
                rest_error = (
                    "REST API listener offline (note: Burp Suite Community Edition exposes Proxy mode without native Pro REST API)."
                    if "Community" in (cfg.get("detected_install", {}).get("edition") or "")
                    else str(exc)
                )

        status = "connected" if (proxy_reachable or rest_reachable) else "disconnected"
        self._log_event(
            f"Connection check: status={status}, proxy_reachable={proxy_reachable} ({proxy_url}), rest_reachable={rest_reachable} ({rest_mode})"
        )
        return {
            "enabled": cfg["enabled"],
            "status": status,
            "proxy_url": proxy_url,
            "proxy_reachable": proxy_reachable,
            "burp_ca_detectable": burp_ca_detectable,
            "proxy_error": proxy_error,
            "rest_api_url": rest_base,
            "rest_reachable": rest_reachable,
            "rest_mode": rest_mode,
            "rest_error": rest_error,
            "detected_install": cfg.get("detected_install"),
            "checked_at": utcnow_iso(),
        }

    async def forward_request(
        self,
        *,
        project_id: str,
        url: str,
        method: str = "GET",
        headers: Optional[Dict[str, str]] = None,
        body: str = "",
    ) -> Dict[str, Any]:
        cfg = self.get_config()
        if not cfg["enabled"]:
            raise ValueError("Burp Suite Integration is disabled. Enable it on the Burp Suite page before forwarding traffic.")
        chk = self.scope_engine.check_target(project_id, url, "web_assessment")
        if not chk.allowed:
            raise ValueError(f"Scope check rejected forwarding {url}: {chk.reason}")

        proxy_url = f"http://{cfg['proxy_host']}:{int(cfg['proxy_port'])}"
        verify_opt = self._get_httpx_verify(cfg)
        clean_method = method.upper().strip()
        if clean_method not in ("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"):
            raise ValueError(f"Unsupported HTTP method: {method}")

        async with httpx.AsyncClient(proxy=proxy_url, verify=verify_opt, timeout=10.0, follow_redirects=False) as client:
            resp = await client.request(
                clean_method,
                url,
                headers=headers or {},
                content=body.encode("utf-8") if body else None,
            )

        req_excerpt = redact_secrets(f"{clean_method} {url}\nHeaders: {headers or {}}\nBody: {body[:400]}")
        resp_excerpt = redact_secrets(f"HTTP {resp.status_code}\nHeaders: {dict(list(resp.headers.items())[:10])}\nBody: {resp.text[:500]}")
        with self.db.connection() as conn:
            conn.execute(
                """
                INSERT INTO burp_http_history (id, project_id, method, url, status_code, request_raw, response_raw, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (f"bh-{uuid.uuid4().hex[:12]}", project_id, clean_method, url, int(resp.status_code), req_excerpt, resp_excerpt, utcnow_iso()),
            )

        self._log_event(f"Forwarded {clean_method} {url} via dedicated Burp proxy {proxy_url} -> HTTP {resp.status_code}")
        return {
            "forwarded": True,
            "proxy_url": proxy_url,
            "method": clean_method,
            "url": url,
            "status_code": resp.status_code,
            "response_headers": dict(list(resp.headers.items())[:15]),
            "response_preview": resp.text[:400],
        }

    def get_http_history(self, project_id: str = "", limit: int = 50) -> List[Dict[str, Any]]:
        with self.db.connection() as conn:
            if project_id:
                rows = conn.execute(
                    "SELECT * FROM burp_http_history WHERE project_id = ? ORDER BY created_at DESC LIMIT ?",
                    (project_id, int(limit)),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM burp_http_history ORDER BY created_at DESC LIMIT ?",
                    (int(limit),),
                ).fetchall()
        return rows_to_dicts(rows)

    async def start_rest_scan(
        self,
        *,
        project_id: str,
        urls: List[str],
        scan_mode: str = "Crawl and Audit - Lightweight",
    ) -> Dict[str, Any]:
        cfg = self.get_config()
        if not cfg["enabled"]:
            raise ValueError("Burp Suite Integration is disabled.")
        if not cfg["capabilities"]["supports_active_pro_rest_scan"]:
            raise ValueError("Burp Pro REST scanning unavailable: Burp Suite Community Edition does not expose headless REST scanning.")
        for u in urls:
            chk = self.scope_engine.check_target(project_id, u, "web_assessment")
            if not chk.allowed:
                raise ValueError(f"Scope validation blocked Burp REST scan target {u}: {chk.reason}")

        rest_base = (cfg.get("rest_api_url") or "").rstrip("/")
        api_key = self.vault.get_secret(self.SECRET_KEY_NAME) or ""
        endpoint = f"{rest_base}/{api_key}/v0.1/scan" if api_key else f"{rest_base}/v0.1/scan"
        payload = {"urls": urls, "scan_configurations": [{"name": scan_mode, "type": "NamedConfiguration"}]}
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(endpoint, json=payload)
            if resp.status_code not in (200, 201, 202):
                raise RuntimeError(f"Burp REST API scan start returned HTTP {resp.status_code}: {redact_secrets(resp.text[:200], [api_key])}")
            loc = resp.headers.get("location", "")
            task_id = loc.rstrip("/").split("/")[-1] if loc else ""
        self._log_event(f"Started Burp Pro REST scan ({scan_mode}) on {len(urls)} URL(s) -> task_id={task_id or 'created'}")
        return {"started": True, "scan_task_id": task_id, "urls": urls, "scan_mode": scan_mode}

    async def get_rest_scan_status(self, scan_task_id: str) -> Dict[str, Any]:
        cfg = self.get_config()
        rest_base = (cfg.get("rest_api_url") or "").rstrip("/")
        api_key = self.vault.get_secret(self.SECRET_KEY_NAME) or ""
        endpoint = f"{rest_base}/{api_key}/v0.1/scan/{scan_task_id}" if api_key else f"{rest_base}/v0.1/scan/{scan_task_id}"
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.get(endpoint)
            if resp.status_code != 200:
                raise RuntimeError(f"Burp REST API status check returned HTTP {resp.status_code}")
            data = resp.json()
        return {
            "scan_task_id": scan_task_id,
            "scan_status": data.get("scan_status", "unknown"),
            "scan_metrics": data.get("scan_metrics") or {},
            "issues_count": len(data.get("issue_events") or []),
        }

    async def stop_rest_scan(self, scan_task_id: str) -> Dict[str, Any]:
        cfg = self.get_config()
        rest_base = (cfg.get("rest_api_url") or "").rstrip("/")
        api_key = self.vault.get_secret(self.SECRET_KEY_NAME) or ""
        endpoint = f"{rest_base}/{api_key}/v0.1/scan/{scan_task_id}" if api_key else f"{rest_base}/v0.1/scan/{scan_task_id}"
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.delete(endpoint)
            stopped = resp.status_code in (200, 202, 204)
        self._log_event(f"Requested stop on Burp Pro REST scan task {scan_task_id}: stopped={stopped}")
        return {"scan_task_id": scan_task_id, "stopped": stopped, "status_code": resp.status_code}

    async def sync_rest_issues(self, *, project_id: str, scan_task_id: str = "1") -> Dict[str, Any]:
        cfg = self.get_config()
        if not cfg["enabled"]:
            raise ValueError("Burp Suite Integration is disabled.")
        rest_base = (cfg.get("rest_api_url") or "").rstrip("/")
        if not rest_base:
            raise ValueError("Burp REST API URL is not configured.")
        api_key = self.vault.get_secret(self.SECRET_KEY_NAME) or ""
        endpoint = f"{rest_base}/{api_key}/v0.1/scan/{scan_task_id}" if api_key else f"{rest_base}/v0.1/scan/{scan_task_id}"

        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.get(endpoint)
            if resp.status_code != 200:
                raise RuntimeError(f"Burp REST API returned HTTP {resp.status_code}")
            data = resp.json()

        events = data.get("issue_events") or []
        imported = 0
        for ev in events:
            issue = ev.get("issue") if isinstance(ev, dict) else None
            if not isinstance(issue, dict):
                continue
            name = str(issue.get("name") or "Burp Suite Issue")
            origin = str(issue.get("origin") or "")
            path = str(issue.get("path") or "/")
            target_url = f"{origin.rstrip('/')}/{path.lstrip('/')}" if origin else path
            sev_raw = str(issue.get("severity") or "medium").lower()
            sev = sev_raw if sev_raw in ("critical", "high", "medium", "low") else "informational"
            conf = str(issue.get("confidence") or "medium").lower()
            if conf not in ("high", "medium", "low"):
                conf = "medium"
            chk = self.scope_engine.check_target(project_id, target_url or origin, "web_assessment")
            if not chk.allowed:
                continue
            self.findings.upsert_finding(
                project_id=project_id,
                asset=origin or target_url,
                title=name,
                description=str(issue.get("description") or f"Imported from Burp REST API scan task {scan_task_id}."),
                severity=sev,
                confidence=conf,
                evidence=f"Burp REST issue at {target_url} | Severity: {sev} | Confidence: {conf}",
                affected_endpoint=target_url,
                detection_tool="burpsuite_rest",
                assessment_method=f"Burp Suite REST API v0.1 ({rest_base})",
                recommended_fix=str(issue.get("remediation") or "Review issue inside Burp Suite and remediate affected endpoint."),
            )
            imported += 1

        self._log_event(f"Synced {imported} Burp REST API issues from scan task {scan_task_id} into project {project_id}")
        return {"synced": imported, "scan_status": data.get("scan_status", "unknown")}

    def get_logs(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self.db.connection() as conn:
            return rows_to_dicts(
                conn.execute(
                    "SELECT * FROM activity_logs WHERE event_type = 'burp_integration' ORDER BY id DESC LIMIT ?",
                    (int(limit),),
                ).fetchall()
            )
