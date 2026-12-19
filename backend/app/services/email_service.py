"""
Optional SMTP Email Report Delivery Service for FlawHawk.

Security & privacy design:
- Strictly opt-in (`enabled=False` by default); zero outbound emails ever leave FlawHawk unless explicitly enabled.
- SMTP password is stored exclusively in `SecretVault`, masked in public API responses, and never logged.
- Strict RFC-safe recipient email validation rejects CRLF/header-injection attempts and limits batch size.
- STARTTLS (port 587) or SSL/TLS (port 465) is enforced by default; cleartext `none` is permitted only
  when explicitly configured (e.g., isolated loopback SMTP testing sink).
- Redacted report files (HTML, DOCX, PDF, JSON) are capped at 20 MB per email.
"""

from __future__ import annotations

import mimetypes
import re
import smtplib
import ssl
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.config import APP_NAME, APP_TAGLINE, APP_VERSION
from app.core.database import Database, utcnow_iso
from app.core.security import SecretVault

_EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")
MAX_ATTACHMENT_BYTES = 20 * 1024 * 1024
MAX_RECIPIENTS = 10


def validate_email_address(address: str) -> str:
    raw = str(address or "").strip()
    if not raw or any(ch in raw for ch in ("\r", "\n", "\x00", ",", ";")):
        raise ValueError(f"Invalid email address: {raw!r}")
    if len(raw) > 254 or not _EMAIL_RE.match(raw):
        raise ValueError(f"Invalid email address format: {raw}")
    return raw


def parse_recipient_list(raw_recipients: str | List[str]) -> List[str]:
    if isinstance(raw_recipients, list):
        candidates = raw_recipients
    else:
        candidates = [part.strip() for part in re.split(r"[,;\s]+", str(raw_recipients or "")) if part.strip()]
    dedup: List[str] = []
    seen = set()
    for c in candidates:
        clean = validate_email_address(c)
        low = clean.lower()
        if low not in seen:
            seen.add(low)
            dedup.append(clean)
    if len(dedup) > MAX_RECIPIENTS:
        raise ValueError(f"Too many recipients (max {MAX_RECIPIENTS} per send).")
    return dedup


def _sanitize_header_text(val: str, max_len: int = 180) -> str:
    return re.sub(r"[\r\n\x00]+", " ", str(val or "")).strip()[:max_len]


class EmailReportService:
    """Optional SMTP report dispatcher backed by SecretVault credential storage."""

    SECRET_KEY = "smtp_password"

    def __init__(self, db: Database, vault: SecretVault, reports: Optional[Any] = None) -> None:
        self.db = db
        self.vault = vault
        self.reports = reports

    def get_config_public(self) -> Dict[str, Any]:
        cfg = self.db.get_setting("email_config", {}) or {}
        has_pw = self.vault.has_secret(self.SECRET_KEY)
        return {
            "enabled": bool(cfg.get("enabled", False)),
            "smtp_host": str(cfg.get("smtp_host", "")),
            "smtp_port": int(cfg.get("smtp_port", 587) or 587),
            "security_mode": str(cfg.get("security_mode", "starttls")),
            "smtp_username": str(cfg.get("smtp_username", "")),
            "password_configured": has_pw,
            "masked_password": self.vault.mask_secret(self.SECRET_KEY) if has_pw else None,
            "from_address": str(cfg.get("from_address", "")),
            "default_recipient": str(cfg.get("default_recipient", "")),
            "auto_send_on_scan_complete": bool(cfg.get("auto_send_on_scan_complete", False)),
            "default_format": str(cfg.get("default_format", "html")),
            "last_sent_at": str(cfg.get("last_sent_at", "")),
            "last_status": str(cfg.get("last_status", "")),
        }

    def update_config(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        cur = self.db.get_setting("email_config", {}) or {}
        host = _sanitize_header_text(str(payload.get("smtp_host") or ""), 253)
        port = int(payload.get("smtp_port", 587) or 587)
        if port < 1 or port > 65535:
            raise ValueError("SMTP port must be between 1 and 65535.")
        sec_mode = str(payload.get("security_mode") or "starttls").strip().lower()
        if sec_mode not in ("starttls", "ssl", "none"):
            raise ValueError("security_mode must be 'starttls', 'ssl', or 'none'.")
        fmt = str(payload.get("default_format") or "html").strip().lower()
        if fmt not in ("html", "docx", "pdf", "json"):
            raise ValueError("default_format must be html, docx, pdf, or json.")

        from_addr = str(payload.get("from_address") or "").strip()
        if from_addr:
            from_addr = validate_email_address(from_addr)
        default_rec = str(payload.get("default_recipient") or "").strip()
        if default_rec:
            default_rec = ", ".join(parse_recipient_list(default_rec))

        new_pw = payload.get("smtp_password")
        if isinstance(new_pw, str) and new_pw.strip():
            self.vault.set_secret(self.SECRET_KEY, new_pw.strip())

        cfg = {
            "enabled": bool(payload.get("enabled", False)),
            "smtp_host": host,
            "smtp_port": port,
            "security_mode": sec_mode,
            "smtp_username": _sanitize_header_text(str(payload.get("smtp_username") or ""), 254),
            "from_address": from_addr,
            "default_recipient": default_rec,
            "auto_send_on_scan_complete": bool(payload.get("auto_send_on_scan_complete", False)),
            "default_format": fmt,
            "last_sent_at": str(cur.get("last_sent_at", "")),
            "last_status": str(cur.get("last_status", "")),
        }
        self.db.set_setting("email_config", cfg)
        self.db.log_activity(
            "email_config_updated",
            f"Updated optional SMTP config (enabled={cfg['enabled']}, host={host or 'unset'}, mode={sec_mode}).",
            actor="user",
        )
        return self.get_config_public()

    def clear_password(self) -> Dict[str, Any]:
        self.vault.delete_secret(self.SECRET_KEY)
        self.db.log_activity("email_password_cleared", "Cleared SMTP password from SecretVault.", actor="user")
        return self.get_config_public()

    def _open_smtp_client(self, cfg: Dict[str, Any], timeout_sec: float = 15.0) -> smtplib.SMTP:
        host = cfg["smtp_host"]
        port = int(cfg["smtp_port"])
        mode = cfg["security_mode"]
        if not host:
            raise ValueError("SMTP host is not configured.")
        tls_ctx = ssl.create_default_context()
        if mode == "ssl":
            client: smtplib.SMTP = smtplib.SMTP_SSL(host, port, timeout=timeout_sec, context=tls_ctx)
        else:
            client = smtplib.SMTP(host, port, timeout=timeout_sec)
        client.ehlo()
        if mode == "starttls":
            client.starttls(context=tls_ctx)
            client.ehlo()
        username = str(cfg.get("smtp_username") or "").strip()
        password = self.vault.get_secret(self.SECRET_KEY) or ""
        if username and password:
            client.login(username, password)
        return client

    def test_connection(self) -> Dict[str, Any]:
        cfg = self.get_config_public()
        if not cfg["smtp_host"]:
            return {"ok": False, "error": "SMTP host is empty. Configure host/port and save first."}
        try:
            with self._open_smtp_client(cfg, timeout_sec=10.0) as smtp:
                code, msg = smtp.noop()
            return {
                "ok": 200 <= int(code) < 300,
                "smtp_host": cfg["smtp_host"],
                "smtp_port": cfg["smtp_port"],
                "security_mode": cfg["security_mode"],
                "response": f"{code} {msg.decode('utf-8', errors='replace') if isinstance(msg, bytes) else msg}",
            }
        except Exception as exc:
            return {"ok": False, "error": str(exc)[:300]}

    def send_report_file(
        self,
        *,
        project_id: str,
        report_path: Path,
        recipients: str | List[str],
        subject: str = "",
        note: str = "",
        module: str = "combined",
        require_enabled: bool = True,
    ) -> Dict[str, Any]:
        cfg = self.get_config_public()
        if require_enabled and not cfg["enabled"]:
            raise ValueError("Optional email delivery is disabled. Enable it in Settings or Reports before sending.")
        if not cfg["smtp_host"]:
            raise ValueError("SMTP host is not configured. Configure SMTP settings before sending.")
        rec_list = parse_recipient_list(recipients or cfg["default_recipient"])
        if not rec_list:
            raise ValueError("Provide at least one valid recipient email address.")
        if not report_path.is_file():
            raise FileNotFoundError(f"Report artifact missing: {report_path}")
        size_bytes = report_path.stat().st_size
        if size_bytes > MAX_ATTACHMENT_BYTES:
            raise ValueError(f"Report exceeds {MAX_ATTACHMENT_BYTES // (1024 * 1024)} MB email attachment limit.")

        from_addr = cfg["from_address"] or (validate_email_address(cfg["smtp_username"]) if "@" in cfg["smtp_username"] else "flawhawk@localhost.local")
        proj_name = project_id
        try:
            with self.db.connection() as conn:
                row = conn.execute("SELECT name FROM projects WHERE id = ?", (project_id,)).fetchone()
                if row:
                    proj_name = str(row["name"])
        except Exception:
            pass

        msg = EmailMessage()
        clean_subj = _sanitize_header_text(subject) or f"[{APP_NAME}] Security Assessment Report — {proj_name} ({module})"
        msg["Subject"] = clean_subj
        msg["From"] = from_addr
        msg["To"] = ", ".join(rec_list)
        msg["X-Mailer"] = f"{APP_NAME} v{APP_VERSION}"

        body_lines = [
            f"{APP_NAME} v{APP_VERSION} — {APP_TAGLINE}",
            "",
            f"Project: {proj_name} ({project_id})",
            f"Report Module: {module}",
            f"Attachment: {report_path.name} ({size_bytes} bytes)",
            f"Generated At (UTC): {utcnow_iso()}",
        ]
        if note.strip():
            body_lines.extend(["", "Note:", note.strip()[:2000]])
        body_lines.extend([
            "",
            "Security Notice: API keys, SMTP passwords, and vaulted secrets are automatically scrubbed from attached reports.",
            "This message was sent strictly on demand / via explicit opt-in configuration.",
        ])
        msg.set_content("\n".join(body_lines))

        ctype, _ = mimetypes.guess_type(str(report_path))
        maintype, subtype = (ctype or "application/octet-stream").split("/", 1)
        msg.add_attachment(
            report_path.read_bytes(),
            maintype=maintype,
            subtype=subtype,
            filename=report_path.name,
        )

        with self._open_smtp_client(cfg, timeout_sec=20.0) as smtp:
            smtp.send_message(msg, from_addr=from_addr, to_addrs=rec_list)

        raw_cfg = self.db.get_setting("email_config", {}) or {}
        raw_cfg["last_sent_at"] = utcnow_iso()
        raw_cfg["last_status"] = f"Sent {report_path.name} to {', '.join(rec_list)}"
        self.db.set_setting("email_config", raw_cfg)
        self.db.log_activity(
            "email_report_sent",
            f"Sent redacted report {report_path.name} to {len(rec_list)} recipient(s).",
            project_id=project_id,
        )
        return {
            "sent": True,
            "recipients": rec_list,
            "filename": report_path.name,
            "bytes": size_bytes,
            "subject": clean_subj,
            "sent_at": raw_cfg["last_sent_at"],
        }

    def send_scan_completion_if_enabled(self, project_id: str, run_id: str, mode: str, status: str) -> Optional[Dict[str, Any]]:
        """Safely send an optional post-scan email report when explicitly enabled by the user."""
        if not self.reports:
            return None
        cfg = self.get_config_public()
        if not cfg["enabled"] or not cfg["auto_send_on_scan_complete"] or not cfg["default_recipient"]:
            return None
        try:
            fmt = cfg.get("default_format", "html")
            if fmt == "docx":
                fp = self.reports.generate_docx(project_id, run_id=run_id)
            elif fmt == "pdf":
                fp = self.reports.generate_pdf(project_id, run_id=run_id)
            elif fmt == "json":
                import json as _json
                from app.config import REPORTS_DIR, ensure_data_directories
                ensure_data_directories()
                bundle = self.reports.build_project_bundle(project_id, run_id=run_id)
                fp = REPORTS_DIR / f"flawhawk_{project_id}_{run_id}.json"
                fp.write_text(_json.dumps(bundle, indent=2), encoding="utf-8")
            else:
                fp = self.reports.generate_html(project_id, run_id=run_id)
            return self.send_report_file(
                project_id=project_id,
                report_path=fp,
                recipients=cfg["default_recipient"],
                subject=f"[{APP_NAME}] Scan {status.title()} — {mode} ({run_id})",
                note=f"Automated opt-in report delivery after {mode} scan finished with status '{status}'.",
                module=mode,
                require_enabled=True,
            )
        except Exception as exc:
            self.db.log_activity(
                "email_report_failed",
                f"Optional auto-email after run {run_id} failed (scan unaffected): {str(exc)[:240]}",
                project_id=project_id,
            )
            return {"sent": False, "error": str(exc)[:240]}
