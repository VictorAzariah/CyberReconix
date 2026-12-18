"""
Google Cloud (`gcloud` CLI / Google Cloud Storage) Optional Integration for FlawHawk:
- Strictly opt-in (`enabled=False` by default); zero telemetry leaves localhost automatically.
- Allows exporting/retrieving project scan reports & JSON bundles to/from a user-authorized `gs://` bucket.
- Allows optional read-only GCP asset posture listing when authenticated via user's local `gcloud`.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.config import REPORTS_DIR, ensure_data_directories
from app.core.database import Database, utcnow_iso

_GS_URI_RE = re.compile(r"^gs://[a-z0-9][a-z0-9._-]{1,61}[a-z0-9](?:/[A-Za-z0-9._/@-]+)*$")


def find_gcloud() -> Optional[str]:
    for cand in ("gcloud", "gcloud.cmd"):
        found = shutil.which(cand)
        if found:
            return found
    for path in (
        Path.home() / "AppData" / "Local" / "Google" / "Cloud SDK" / "google-cloud-sdk" / "bin" / "gcloud.cmd",
        Path(r"C:\Program Files (x86)\Google\Cloud SDK\google-cloud-sdk\bin\gcloud.cmd"),
        Path("/usr/bin/gcloud"),
        Path("/usr/local/bin/gcloud"),
    ):
        if path.is_file():
            return str(path)
    return None


def validate_gs_uri(uri: str) -> str:
    clean = (uri or "").strip().rstrip("/")
    if not _GS_URI_RE.match(clean):
        raise ValueError("Invalid GCS URI. Expected format: gs://bucket-name/optional-prefix")
    if ".." in clean or any(c in clean for c in (";", "&", "|", "`", "$", "\n", "\r")):
        raise ValueError("Unsafe characters rejected in GCS URI.")
    return clean


class GCloudSyncService:
    """Optional Google Cloud Storage result exporter/retriever powered by local `gcloud` CLI."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def get_config(self) -> Dict[str, Any]:
        cfg = self.db.get_setting("gcloud_config", {}) or {}
        return {
            "enabled": bool(cfg.get("enabled", False)),
            "bucket_uri": str(cfg.get("bucket_uri", "")),
            "prefix": str(cfg.get("prefix", "flawhawk-results")),
            "gcp_project": str(cfg.get("gcp_project", "")),
            "last_sync_at": str(cfg.get("last_sync_at", "")),
            "last_sync_uri": str(cfg.get("last_sync_uri", "")),
        }

    def update_config(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        bucket = str(payload.get("bucket_uri") or "").strip()
        if bucket:
            bucket = validate_gs_uri(bucket)
        prefix = re.sub(r"[^A-Za-z0-9._/-]", "", str(payload.get("prefix") or "flawhawk-results")).strip("/")
        cfg = {
            "enabled": bool(payload.get("enabled", False)),
            "bucket_uri": bucket,
            "prefix": prefix or "flawhawk-results",
            "gcp_project": re.sub(r"[^A-Za-z0-9._-]", "", str(payload.get("gcp_project") or "")),
            "last_sync_at": str(self.get_config().get("last_sync_at", "")),
            "last_sync_uri": str(self.get_config().get("last_sync_uri", "")),
        }
        self.db.set_setting("gcloud_config", cfg)
        return cfg

    def get_status(self) -> Dict[str, Any]:
        gcloud_bin = find_gcloud()
        cfg = self.get_config()
        if not gcloud_bin:
            return {
                "installed": False,
                "authenticated": False,
                "active_account": None,
                "active_project": None,
                "config": cfg,
                "install_hint": "Install Google Cloud CLI (`winget install Google.CloudSDK` or `sudo apt install google-cloud-cli`) and run `gcloud auth login`.",
            }

        active_account = None
        active_project = None
        try:
            p_acc = subprocess.run([gcloud_bin, "auth", "list", "--filter=status:ACTIVE", "--format=json"], capture_output=True, text=True, timeout=6.0)
            if p_acc.returncode == 0 and p_acc.stdout.strip():
                accs = json.loads(p_acc.stdout)
                if accs:
                    active_account = accs[0].get("account")
        except Exception:
            pass
        try:
            p_prj = subprocess.run([gcloud_bin, "config", "get-value", "project"], capture_output=True, text=True, timeout=5.0)
            if p_prj.returncode == 0:
                val = p_prj.stdout.strip()
                if val and val != "(unset)":
                    active_project = val
        except Exception:
            pass

        return {
            "installed": True,
            "executable_path": gcloud_bin,
            "authenticated": bool(active_account),
            "active_account": active_account,
            "active_project": active_project,
            "config": cfg,
            "install_hint": None if active_account else "Run `gcloud auth login` locally to enable GCS report sync.",
        }

    def upload_file(self, local_file: Path, *, project_id: str, bucket_uri: Optional[str] = None) -> Dict[str, Any]:
        cfg = self.get_config()
        if not cfg["enabled"]:
            raise ValueError("Google Cloud sync is disabled. Enable it in Cloud Assessment / Settings before uploading.")
        target_bucket = validate_gs_uri(bucket_uri or cfg["bucket_uri"])
        gcloud_bin = find_gcloud()
        if not gcloud_bin:
            raise FileNotFoundError("Google Cloud CLI (`gcloud`) is not installed on this host.")
        if not local_file.is_file():
            raise FileNotFoundError(f"Export file missing: {local_file}")

        prefix = cfg["prefix"] or "flawhawk-results"
        dest_uri = f"{target_bucket}/{prefix}/{project_id}/{local_file.name}"
        cmd = [gcloud_bin, "storage", "cp", str(local_file), dest_uri]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60.0)
        if proc.returncode != 0:
            raise RuntimeError(f"gcloud upload failed (exit={proc.returncode}): {(proc.stderr or proc.stdout)[:400]}")

        cfg["last_sync_at"] = utcnow_iso()
        cfg["last_sync_uri"] = dest_uri
        self.db.set_setting("gcloud_config", cfg)
        self.db.log_activity("gcloud_export", f"Uploaded {local_file.name} to {dest_uri}", project_id=project_id)
        return {"uploaded": True, "destination_uri": dest_uri, "command": " ".join(cmd)}

    def list_remote_objects(self, bucket_uri: Optional[str] = None) -> Dict[str, Any]:
        cfg = self.get_config()
        target_bucket = validate_gs_uri(bucket_uri or cfg["bucket_uri"])
        gcloud_bin = find_gcloud()
        if not gcloud_bin:
            return {"installed": False, "objects": [], "error": "gcloud CLI not installed."}
        prefix = cfg["prefix"] or "flawhawk-results"
        uri = f"{target_bucket}/{prefix}/**"
        cmd = [gcloud_bin, "storage", "ls", uri]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20.0)
        if proc.returncode != 0:
            return {"installed": True, "objects": [], "error": (proc.stderr or proc.stdout)[:300]}
        objs = [line.strip() for line in proc.stdout.splitlines() if line.strip().startswith("gs://")]
        return {"installed": True, "uri": uri, "objects": objs}

    def download_remote_object(self, gs_uri: str) -> Dict[str, Any]:
        clean_uri = validate_gs_uri(gs_uri)
        gcloud_bin = find_gcloud()
        if not gcloud_bin:
            raise FileNotFoundError("gcloud CLI not installed.")
        ensure_data_directories()
        fname = re.sub(r"[^A-Za-z0-9._-]", "_", Path(clean_uri).name) or "gcloud_result.json"
        dest = (REPORTS_DIR / f"gcloud_{fname}").resolve()
        if REPORTS_DIR.resolve() not in dest.parents:
            raise ValueError("Invalid local destination path.")
        cmd = [gcloud_bin, "storage", "cp", clean_uri, str(dest)]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=45.0)
        if proc.returncode != 0:
            raise RuntimeError(f"gcloud download failed: {(proc.stderr or proc.stdout)[:300]}")
        return {"downloaded": True, "source_uri": clean_uri, "local_path": str(dest), "filename": dest.name}
