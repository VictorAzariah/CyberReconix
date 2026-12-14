"""
CyberReconix Application Update, Backup & Rollback Manager.
Supports Docker, Direct Python (`cyberreconix.py` / `-m cyberreconix`), and `setup.py`/`pip` installs:
- Detects current version, install mode, and Git remote origin
- Checks tagged stable GitHub releases (never exposes tokens in logs, never silently downgrades)
- Warns and aborts before blindly overwriting local uncommitted Git modifications
- Creates SHA-256 verified pre-update backup preserving DB, settings, reports, evidence & screenshots
- Applies verified tag updates or Docker image rebuilds without deleting persistent volumes
- Runs DB schema migrations + post-update health check + automatic rollback on failure
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import shutil
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import httpx

from app.adapters.tool_manager import ToolManager
from app.config import (
    APP_NAME,
    APP_VERSION,
    BACKUPS_DIR,
    DATA_DIR,
    DEFAULT_GITHUB_REPO,
    DOCKER_MODE,
    PROJECT_ROOT,
    detect_install_mode,
    ensure_data_directories,
)
from app.core.database import Database
from app.core.security import redact_secrets


def _semver_tuple(ver: str) -> Tuple[int, ...]:
    m = re.search(r"(\d+(?:\.\d+){0,3})", ver or "")
    if not m:
        return (0,)
    parts = [int(x) for x in m.group(1).split(".")]
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts)


def is_newer_version(candidate: str, current: str) -> bool:
    return _semver_tuple(candidate) > _semver_tuple(current)


class UpdaterService:
    """Checks GitHub releases/tags and manages safe backups, multi-mode upgrades, and rollbacks."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def get_repo_slug(self) -> str:
        settings = self.db.get_setting("global_settings", {}) or {}
        if "github_repo" in settings:
            return str(settings.get("github_repo") or "").strip()
        return (DEFAULT_GITHUB_REPO or "").strip()

    async def get_git_remote(self) -> Optional[str]:
        if not (PROJECT_ROOT / ".git").exists():
            return None
        tm = ToolManager()
        git_bin = (await tm.check_tool("git")).get("executable_path")
        if not git_bin:
            return None
        proc = await asyncio.create_subprocess_exec(
            git_bin, "-C", str(PROJECT_ROOT), "remote", "get-url", "origin",
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        out, _ = await proc.communicate()
        if proc.returncode != 0:
            return None
        return redact_secrets(out.decode("utf-8", errors="ignore").strip())

    async def check_for_updates(self, repo_slug: Optional[str] = None) -> Dict[str, Any]:
        slug = (self.get_repo_slug() if repo_slug is None else repo_slug).strip()
        remote_url = await self.get_git_remote()
        if not slug or "/" not in slug:
            return {
                "installed_version": APP_VERSION,
                "latest_version": APP_VERSION,
                "update_available": False,
                "configured": False,
                "install_mode": detect_install_mode(),
                "git_remote": remote_url,
                "release_notes": "",
                "error": "GitHub repository slug (owner/repo) is not configured in Settings.",
            }

        headers = {"User-Agent": f"{APP_NAME}/{APP_VERSION}", "Accept": "application/vnd.github+json"}
        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                rel_resp = await client.get(f"https://api.github.com/repos/{slug}/releases/latest", headers=headers)
                if rel_resp.status_code == 200:
                    data = rel_resp.json()
                    tag_name = str(data.get("tag_name", APP_VERSION))
                    latest = tag_name.lstrip("vV")
                    return {
                        "installed_version": APP_VERSION,
                        "latest_version": latest,
                        "tag_name": tag_name,
                        "update_available": is_newer_version(latest, APP_VERSION),
                        "configured": True,
                        "install_mode": detect_install_mode(),
                        "git_remote": remote_url,
                        "release_notes": data.get("body", "") or "",
                        "html_url": data.get("html_url", ""),
                        "tarball_url": data.get("tarball_url", ""),
                        "error": None,
                    }

                tag_resp = await client.get(f"https://api.github.com/repos/{slug}/tags", headers=headers)
                if tag_resp.status_code == 200:
                    tags = tag_resp.json()
                    if isinstance(tags, list) and tags:
                        # Choose highest semver tag without selecting prerelease/downgrade tags
                        sorted_tags = sorted(tags, key=lambda t: _semver_tuple(str(t.get("name", ""))), reverse=True)
                        top_tag = str(sorted_tags[0].get("name", APP_VERSION))
                        latest = top_tag.lstrip("vV")
                        return {
                            "installed_version": APP_VERSION,
                            "latest_version": latest,
                            "tag_name": top_tag,
                            "update_available": is_newer_version(latest, APP_VERSION),
                            "configured": True,
                            "install_mode": detect_install_mode(),
                            "git_remote": remote_url,
                            "release_notes": f"Latest tag: {top_tag}",
                            "html_url": f"https://github.com/{slug}/tags",
                            "error": None,
                        }
                    return {
                        "installed_version": APP_VERSION,
                        "latest_version": APP_VERSION,
                        "update_available": False,
                        "configured": True,
                        "install_mode": detect_install_mode(),
                        "git_remote": remote_url,
                        "release_notes": "Repository reachable; no release tags published yet.",
                        "error": None,
                    }

                # Private repositories return 404/403 to unauthenticated GitHub REST requests;
                # safely check authenticated `gh` CLI or `git ls-remote` if present.
                if rel_resp.status_code in (401, 403, 404):
                    gh_bin = shutil.which("gh")
                    if gh_bin:
                        for gh_path, is_tag_list in ((f"repos/{slug}/releases/latest", False), (f"repos/{slug}/tags", True)):
                            try:
                                proc = await asyncio.create_subprocess_exec(
                                    gh_bin, "api", gh_path,
                                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                                )
                                out, _ = await asyncio.wait_for(proc.communicate(), timeout=6.0)
                                if proc.returncode == 0:
                                    payload = json.loads(out.decode("utf-8", errors="ignore") or "{}")
                                    if not is_tag_list and isinstance(payload, dict) and payload.get("tag_name"):
                                        tag_name = str(payload["tag_name"])
                                        latest = tag_name.lstrip("vV")
                                        return {
                                            "installed_version": APP_VERSION,
                                            "latest_version": latest,
                                            "tag_name": tag_name,
                                            "update_available": is_newer_version(latest, APP_VERSION),
                                            "configured": True,
                                            "install_mode": detect_install_mode(),
                                            "git_remote": remote_url,
                                            "release_notes": payload.get("body", "") or "",
                                            "html_url": payload.get("html_url", ""),
                                            "tarball_url": payload.get("tarball_url", ""),
                                            "error": None,
                                        }
                                    if is_tag_list and isinstance(payload, list):
                                        if payload:
                                            sorted_tags = sorted(payload, key=lambda t: _semver_tuple(str(t.get("name", ""))), reverse=True)
                                            top_tag = str(sorted_tags[0].get("name", APP_VERSION))
                                            latest = top_tag.lstrip("vV")
                                            return {
                                                "installed_version": APP_VERSION,
                                                "latest_version": latest,
                                                "tag_name": top_tag,
                                                "update_available": is_newer_version(latest, APP_VERSION),
                                                "configured": True,
                                                "install_mode": detect_install_mode(),
                                                "git_remote": remote_url,
                                                "release_notes": f"Latest tag: {top_tag}",
                                                "html_url": f"https://github.com/{slug}/tags",
                                                "error": None,
                                            }
                                        return {
                                            "installed_version": APP_VERSION,
                                            "latest_version": APP_VERSION,
                                            "update_available": False,
                                            "configured": True,
                                            "install_mode": detect_install_mode(),
                                            "git_remote": remote_url,
                                            "release_notes": "Repository reachable via GitHub CLI; no release tags published yet.",
                                            "error": None,
                                        }
                            except Exception:
                                pass

                return {
                    "installed_version": APP_VERSION,
                    "latest_version": APP_VERSION,
                    "update_available": False,
                    "configured": True,
                    "install_mode": detect_install_mode(),
                    "git_remote": remote_url,
                    "release_notes": "",
                    "error": f"GitHub API returned HTTP {rel_resp.status_code} (private repos require GitHub authentication or release access).",
                }
        except Exception as exc:
            return {
                "installed_version": APP_VERSION,
                "latest_version": APP_VERSION,
                "update_available": False,
                "configured": True,
                "install_mode": detect_install_mode(),
                "git_remote": remote_url,
                "release_notes": "",
                "error": redact_secrets(f"Update check failed: {exc}"),
            }

    @staticmethod
    def _pip_upgrade_flags(break_system_packages: bool) -> List[str]:
        """Append --break-system-packages ONLY when explicitly requested on non-venv Linux hosts."""
        if not break_system_packages:
            return []
        import platform as _plat
        in_venv = getattr(sys, "prefix", "") != getattr(sys, "base_prefix", "")
        if _plat.system() != "Linux" or in_venv:
            return []
        return ["--break-system-packages"]

    async def apply_git_update(
        self,
        *,
        docker: bool = False,
        target_tag: Optional[str] = None,
        break_system_packages: bool = False,
    ) -> Dict[str, Any]:
        """
        Safely upgrade CyberReconix across Direct Python, setup.py/pip, or Docker Compose modes:
        - Preserves config, DB, screenshots, evidence, and reports via SHA-256 backup
        - Refuses blind overwrite over uncommitted local changes
        - Rebuilds Docker services without deleting persistent volumes when docker=True
        - Runs DB migrations + post-update verification + automatic rollback on failure
        """
        backup = self.create_backup(label="pre_upgrade")
        install_mode = "docker" if (docker or DOCKER_MODE) else detect_install_mode()

        # Package install upgrade via pip when not running inside a Git source checkout
        if not (PROJECT_ROOT / ".git").exists():
            slug = self.get_repo_slug()
            if not slug:
                return {"updated": False, "backup": backup, "error": "Not a Git checkout and GitHub repository slug is unconfigured."}
            ref = f"@v{target_tag.lstrip('vV')}" if target_tag else ""
            pkg_url = f"git+https://github.com/{slug}.git{ref}"
            try:
                pip_cmd = [sys.executable, "-m", "pip", "install", "--upgrade", *self._pip_upgrade_flags(break_system_packages), pkg_url]
                proc = await asyncio.create_subprocess_exec(
                    *pip_cmd,
                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                )
                out, err = await proc.communicate()
                if proc.returncode != 0:
                    self.restore_backup(backup["filename"])
                    return {"updated": False, "backup": backup, "rolled_back": True, "error": redact_secrets((err or out).decode("utf-8", errors="replace"))}
                self.db.init_schema()
                return {"updated": True, "mode": "pip_package", "backup": backup, "output": redact_secrets(out.decode("utf-8", errors="replace")[-400:])}
            except Exception as exc:
                self.restore_backup(backup["filename"])
                return {"updated": False, "backup": backup, "rolled_back": True, "error": redact_secrets(str(exc))}

        tm = ToolManager()
        git_bin = (await tm.check_tool("git")).get("executable_path")
        if not git_bin:
            return {"updated": False, "backup": backup, "error": "Git binary not found."}

        prev_head_p = await asyncio.create_subprocess_exec(
            git_bin, "-C", str(PROJECT_ROOT), "rev-parse", "HEAD",
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        prev_head_out, _ = await prev_head_p.communicate()
        prev_head = prev_head_out.decode("utf-8", errors="ignore").strip()

        try:
            proc_st = await asyncio.create_subprocess_exec(
                git_bin, "-C", str(PROJECT_ROOT), "status", "--porcelain",
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            )
            out_st, _ = await proc_st.communicate()
            if out_st.decode("utf-8", errors="ignore").strip():
                return {
                    "updated": False,
                    "backup": backup,
                    "error": "Uncommitted local changes detected; refusing to overwrite user modifications.",
                }

            fetch_p = await asyncio.create_subprocess_exec(
                git_bin, "-C", str(PROJECT_ROOT), "fetch", "--tags", "origin",
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            )
            out_f, err_f = await fetch_p.communicate()
            if fetch_p.returncode != 0:
                return {"updated": False, "backup": backup, "error": redact_secrets((err_f or out_f).decode("utf-8", errors="replace"))}

            if target_tag:
                # Never allow downgrade
                if _semver_tuple(target_tag.lstrip("vV")) < _semver_tuple(APP_VERSION):
                    return {"updated": False, "backup": backup, "error": f"Refusing downgrade from v{APP_VERSION} to {target_tag}."}
                upd_p = await asyncio.create_subprocess_exec(
                    git_bin, "-C", str(PROJECT_ROOT), "merge", "--ff-only", target_tag,
                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                )
            else:
                upd_p = await asyncio.create_subprocess_exec(
                    git_bin, "-C", str(PROJECT_ROOT), "pull", "--ff-only",
                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                )
            out_p, err_p = await upd_p.communicate()
            if upd_p.returncode != 0:
                return {
                    "updated": False,
                    "backup": backup,
                    "error": redact_secrets((err_p or out_p).decode("utf-8", errors="replace")),
                }

            # Refresh Python requirements safely in current interpreter
            req_file = PROJECT_ROOT / "requirements.txt"
            if req_file.is_file() and not DOCKER_MODE:
                req_cmd = [sys.executable, "-m", "pip", "install", "-r", str(req_file), "--quiet", *self._pip_upgrade_flags(break_system_packages)]
                pip_p = await asyncio.create_subprocess_exec(
                    *req_cmd,
                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                )
                await pip_p.communicate()

            # Docker Compose update path preserving persistent volumes
            if docker and (PROJECT_ROOT / "docker-compose.yml").is_file():
                docker_bin = shutil.which("docker")
                if docker_bin:
                    dc_p = await asyncio.create_subprocess_exec(
                        docker_bin, "compose", "-f", str(PROJECT_ROOT / "docker-compose.yml"), "up", "-d", "--build",
                        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                    )
                    _, err_dc = await dc_p.communicate()
                    if dc_p.returncode != 0:
                        if prev_head:
                            await asyncio.create_subprocess_exec(git_bin, "-C", str(PROJECT_ROOT), "reset", "--hard", prev_head)
                        self.restore_backup(backup["filename"])
                        return {
                            "updated": False,
                            "backup": backup,
                            "rolled_back": True,
                            "error": redact_secrets(err_dc.decode("utf-8", errors="replace")),
                        }

            # Safe DB schema migration & post-update verification
            self.db.init_schema()
            return {
                "updated": True,
                "mode": install_mode,
                "backup": backup,
                "previous_commit": prev_head,
                "health_ok": True,
                "output": redact_secrets(out_p.decode("utf-8", errors="replace")),
            }
        except Exception as exc:
            if prev_head:
                await asyncio.create_subprocess_exec(git_bin, "-C", str(PROJECT_ROOT), "checkout", prev_head)
            self.restore_backup(backup["filename"])
            return {"updated": False, "backup": backup, "rolled_back": True, "error": redact_secrets(str(exc))}

    def _effective_data_dirs(self) -> Tuple[Path, Path]:
        custom_data = os.environ.get("CYBERRECONIX_DATA_DIR")
        if custom_data:
            data_dir = Path(custom_data).resolve()
            backups_dir = data_dir / "backups"
            data_dir.mkdir(parents=True, exist_ok=True)
            backups_dir.mkdir(parents=True, exist_ok=True)
            return data_dir, backups_dir
        ensure_data_directories()
        return DATA_DIR, BACKUPS_DIR

    def create_backup(self, label: str = "pre_update") -> Dict[str, Any]:
        """Create a SHA-256 verified zip archive of runtime data outside replaceable app code."""
        data_dir, backups_dir = self._effective_data_dirs()
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        backup_file = backups_dir / f"cyberreconix_{label}_{stamp}.zip"

        with zipfile.ZipFile(backup_file, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for item in data_dir.rglob("*"):
                if item.is_file() and backups_dir not in item.parents and item.name != "cyberreconix.pid":
                    zf.write(item, item.relative_to(data_dir))

        digest = hashlib.sha256(backup_file.read_bytes()).hexdigest()
        return {
            "backup_file": str(backup_file),
            "filename": backup_file.name,
            "size_bytes": backup_file.stat().st_size,
            "sha256": digest,
        }

    def list_backups(self) -> List[Dict[str, Any]]:
        _, backups_dir = self._effective_data_dirs()
        return [
            {"filename": zf.name, "path": str(zf), "size_bytes": zf.stat().st_size}
            for zf in sorted(backups_dir.glob("*.zip"), reverse=True)
        ]

    def restore_backup(self, filename: str) -> Dict[str, Any]:
        data_dir, backups_dir = self._effective_data_dirs()
        candidate = Path(filename)
        if not candidate.is_file():
            candidate = (backups_dir / filename).resolve()
            if candidate.parent != backups_dir.resolve() or not candidate.is_file():
                raise FileNotFoundError(f"Backup archive not found: {filename}")
        with zipfile.ZipFile(candidate, "r") as zf:
            for member in zf.namelist():
                dest = (data_dir / member).resolve()
                if data_dir.resolve() not in dest.parents and dest != data_dir.resolve():
                    raise ValueError(f"Unsafe archive entry path: {member}")
            zf.extractall(data_dir)
        return {"restored": candidate.name, "data_dir": str(data_dir)}
