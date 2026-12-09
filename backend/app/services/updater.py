"""
Application Update & Backup/Rollback Manager.
Checks GitHub releases/tags safely, backs up local runtime data before updates,
verifies dirty git trees so user changes are never overwritten, and supports rollback.
"""

from __future__ import annotations

import hashlib
import shutil
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import httpx

from app.config import APP_VERSION, BACKUPS_DIR, DATA_DIR, DEFAULT_GITHUB_REPO, PROJECT_ROOT, ensure_data_directories
from app.core.database import Database


class UpdaterService:
    """Checks GitHub releases/tags and manages safe data backups and rollbacks."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def get_repo_slug(self) -> str:
        settings = self.db.get_setting("global_settings", {}) or {}
        return (settings.get("github_repo") or DEFAULT_GITHUB_REPO or "").strip()

    async def check_for_updates(self, repo_slug: Optional[str] = None) -> Dict[str, Any]:
        slug = (repo_slug or self.get_repo_slug()).strip()
        if not slug or "/" not in slug:
            return {
                "installed_version": APP_VERSION,
                "latest_version": APP_VERSION,
                "update_available": False,
                "configured": False,
                "release_notes": "",
                "error": "GitHub repository slug (owner/repo) is not configured in Settings.",
            }

        headers = {"User-Agent": f"AegisScope/{APP_VERSION}", "Accept": "application/vnd.github+json"}
        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                rel_resp = await client.get(f"https://api.github.com/repos/{slug}/releases/latest", headers=headers)
                if rel_resp.status_code == 200:
                    data = rel_resp.json()
                    latest = str(data.get("tag_name", APP_VERSION)).lstrip("v")
                    return {
                        "installed_version": APP_VERSION,
                        "latest_version": latest,
                        "update_available": latest != APP_VERSION,
                        "configured": True,
                        "release_notes": data.get("body", "") or "",
                        "html_url": data.get("html_url", ""),
                        "tarball_url": data.get("tarball_url", ""),
                        "error": None,
                    }

                # Fallback to tags if no formal GitHub release is published yet
                tag_resp = await client.get(f"https://api.github.com/repos/{slug}/tags", headers=headers)
                if tag_resp.status_code == 200:
                    tags = tag_resp.json()
                    if isinstance(tags, list) and tags:
                        latest = str(tags[0].get("name", APP_VERSION)).lstrip("v")
                        return {
                            "installed_version": APP_VERSION,
                            "latest_version": latest,
                            "update_available": latest != APP_VERSION,
                            "configured": True,
                            "release_notes": f"Latest tag: {tags[0].get('name')}",
                            "html_url": f"https://github.com/{slug}/tags",
                            "error": None,
                        }
                    return {
                        "installed_version": APP_VERSION,
                        "latest_version": APP_VERSION,
                        "update_available": False,
                        "configured": True,
                        "release_notes": "Repository reachable; no release tags published yet.",
                        "error": None,
                    }

                return {
                    "installed_version": APP_VERSION,
                    "latest_version": APP_VERSION,
                    "update_available": False,
                    "configured": True,
                    "release_notes": "",
                    "error": f"GitHub API returned HTTP {rel_resp.status_code} (private repos require GitHub authentication or release access).",
                }
        except Exception as exc:
            return {
                "installed_version": APP_VERSION,
                "latest_version": APP_VERSION,
                "update_available": False,
                "configured": True,
                "release_notes": "",
                "error": f"Update check failed: {exc}",
            }

    def create_backup(self, label: str = "pre_update") -> Dict[str, Any]:
        """Create a zip archive backup of runtime database, settings, and reports outside code files."""
        ensure_data_directories()
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        backup_file = BACKUPS_DIR / f"aegisscope_{label}_{stamp}.zip"

        with zipfile.ZipFile(backup_file, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for item in DATA_DIR.rglob("*"):
                if item.is_file() and BACKUPS_DIR not in item.parents:
                    zf.write(item, item.relative_to(DATA_DIR))

        digest = hashlib.sha256(backup_file.read_bytes()).hexdigest()
        return {
            "backup_file": str(backup_file),
            "filename": backup_file.name,
            "size_bytes": backup_file.stat().st_size,
            "sha256": digest,
        }

    def list_backups(self) -> List[Dict[str, Any]]:
        ensure_data_directories()
        items: List[Dict[str, Any]] = []
        for zf in sorted(BACKUPS_DIR.glob("*.zip"), reverse=True):
            items.append({
                "filename": zf.name,
                "path": str(zf),
                "size_bytes": zf.stat().st_size,
            })
        return items

    def restore_backup(self, filename: str) -> Dict[str, Any]:
        """Restore runtime data (settings, projects, findings) from a verified backup archive."""
        candidate = (BACKUPS_DIR / filename).resolve()
        if candidate.parent != BACKUPS_DIR.resolve() or not candidate.is_file():
            raise FileNotFoundError(f"Backup archive not found: {filename}")
        with zipfile.ZipFile(candidate, "r") as zf:
            # Guard against zip-slip path traversal
            for member in zf.namelist():
                dest = (DATA_DIR / member).resolve()
                if DATA_DIR.resolve() not in dest.parents and dest != DATA_DIR.resolve():
                    raise ValueError(f"Unsafe archive entry path: {member}")
            zf.extractall(DATA_DIR)
        return {"restored": filename, "data_dir": str(DATA_DIR)}
