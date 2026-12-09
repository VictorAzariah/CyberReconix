"""OS-protected credential storage and secret redaction utilities."""

from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes
import json
import os
import platform
import re
from pathlib import Path
from typing import Any, Dict, Optional

from app.config import SECRETS_PATH, ensure_data_directories

_SECRET_PATTERNS = [
    re.compile(r"(sk-or-v1-[A-Za-z0-9_-]{12,})"),
    re.compile(r"(Bearer\s+[A-Za-z0-9._-]{12,})", re.IGNORECASE),
    re.compile(r"(gh[pousr]_[A-Za-z0-9]{16,})"),
    re.compile(r"(AKIA[0-9A-Z]{16})"),
    re.compile(r"(?i)(api[_-]?key|access[_-]?token|secret|password|cookie)\s*[:=]\s*['\"]?([^\s'\",;]{6,})"),
]


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", ctypes.wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_char)),
    ]


def _dpapi_protect(raw: bytes) -> bytes:
    """Encrypt bytes using Windows DPAPI (CurrentUser scope)."""
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    in_blob = _DATA_BLOB(len(raw), ctypes.create_string_buffer(raw, len(raw)))
    out_blob = _DATA_BLOB()
    if not crypt32.CryptProtectData(ctypes.byref(in_blob), "AegisScopeSecret", None, None, None, 0, ctypes.byref(out_blob)):
        raise OSError("Windows DPAPI CryptProtectData failed")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def _dpapi_unprotect(enc: bytes) -> bytes:
    """Decrypt bytes protected with Windows DPAPI (CurrentUser scope)."""
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    in_blob = _DATA_BLOB(len(enc), ctypes.create_string_buffer(enc, len(enc)))
    out_blob = _DATA_BLOB()
    if not crypt32.CryptUnprotectData(ctypes.byref(in_blob), None, None, None, None, 0, ctypes.byref(out_blob)):
        raise OSError("Windows DPAPI CryptUnprotectData failed")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


class SecretVault:
    """
    Stores optional integration credentials (e.g., OpenRouter API key) securely.
    Uses Windows DPAPI on Windows and strict 0o600 file permissions on POSIX.
    Credentials are never returned in plaintext to frontend state or stored in logs/reports.
    """

    def __init__(self, vault_path: Optional[Path] = None) -> None:
        self.vault_path = vault_path or SECRETS_PATH

    def _load_all(self) -> Dict[str, str]:
        if not self.vault_path.exists():
            return {}
        try:
            payload = json.loads(self.vault_path.read_text(encoding="utf-8"))
        except Exception:
            return {}

        mode = payload.get("mode")
        blob_b64 = payload.get("data", "")
        if not blob_b64:
            return {}
        raw = base64.b64decode(blob_b64.encode("ascii"))

        if mode == "win_dpapi" and platform.system() == "Windows":
            decrypted = _dpapi_unprotect(raw)
            return json.loads(decrypted.decode("utf-8"))
        if mode == "posix_restricted":
            return json.loads(raw.decode("utf-8"))
        return {}

    def _save_all(self, secrets: Dict[str, str]) -> None:
        ensure_data_directories()
        self.vault_path.parent.mkdir(parents=True, exist_ok=True)
        raw = json.dumps(secrets).encode("utf-8")

        if platform.system() == "Windows":
            protected = _dpapi_protect(raw)
            mode = "win_dpapi"
        else:
            protected = raw
            mode = "posix_restricted"

        wrapper = {"mode": mode, "data": base64.b64encode(protected).decode("ascii")}
        self.vault_path.write_text(json.dumps(wrapper, indent=2), encoding="utf-8")
        if platform.system() != "Windows":
            os.chmod(self.vault_path, 0o600)

    def set_secret(self, name: str, value: str) -> None:
        secrets = self._load_all()
        secrets[name] = value
        self._save_all(secrets)

    def get_secret(self, name: str) -> Optional[str]:
        return self._load_all().get(name)

    def delete_secret(self, name: str) -> bool:
        secrets = self._load_all()
        if name in secrets:
            del secrets[name]
            self._save_all(secrets)
            return True
        return False

    def has_secret(self, name: str) -> bool:
        val = self.get_secret(name)
        return bool(val and val.strip())

    def mask_secret(self, name: str) -> Optional[str]:
        val = self.get_secret(name)
        if not val:
            return None
        if len(val) <= 8:
            return "*" * len(val)
        return f"{val[:4]}...{val[-4:]}"


def redact_secrets(text: str, extra_secrets: Optional[list[str]] = None) -> str:
    """Scrub API keys, tokens, cookies, and known vault secrets from logs and reports."""
    if not text:
        return text
    out = text
    if extra_secrets:
        for secret in extra_secrets:
            if secret and len(secret) >= 4:
                out = out.replace(secret, "[REDACTED]")
    for idx, pattern in enumerate(_SECRET_PATTERNS):
        if idx == 4:
            out = pattern.sub(lambda m: f"{m.group(1)}=[REDACTED]", out)
        else:
            out = pattern.sub("[REDACTED]", out)
    return out


def sanitize_dict(obj: Any, extra_secrets: Optional[list[str]] = None) -> Any:
    """Recursively redact sensitive keys/values inside structured data."""
    if isinstance(obj, str):
        return redact_secrets(obj, extra_secrets)
    if isinstance(obj, list):
        return [sanitize_dict(item, extra_secrets) for item in obj]
    if isinstance(obj, dict):
        sensitive_keys = {"api_key", "apikey", "token", "secret", "password", "cookie", "authorization"}
        cleaned: Dict[str, Any] = {}
        for k, v in obj.items():
            if str(k).lower() in sensitive_keys and v:
                cleaned[k] = "[REDACTED]"
            else:
                cleaned[k] = sanitize_dict(v, extra_secrets)
        return cleaned
    return obj
