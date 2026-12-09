"""Application configuration and cross-platform path detection."""

from __future__ import annotations

import os
import platform
import shutil
from pathlib import Path
from typing import Dict, List, Optional

APP_NAME = "AegisScope"
APP_VERSION = "1.0.0"
APP_TAGLINE = "See Your Attack Surface. Understand Your Risk."

PROJECT_ROOT = Path(__file__).resolve().parents[2]
BACKEND_ROOT = PROJECT_ROOT / "backend"
FRONTEND_DIST_DIR = PROJECT_ROOT / "frontend" / "dist"
WORDLISTS_DIR = PROJECT_ROOT / "wordlists"
DEFAULT_SAFE_WORDLIST = WORDLISTS_DIR / "common_paths_safe.txt"

# Store mutable runtime data outside replaceable app source when AEGISSCOPE_DATA_DIR is set,
# otherwise inside PROJECT_ROOT/data (gitignored).
DATA_DIR = Path(os.environ.get("AEGISSCOPE_DATA_DIR", str(PROJECT_ROOT / "data"))).resolve()
DB_PATH = Path(os.environ.get("AEGISSCOPE_DB_PATH", str(DATA_DIR / "aegisscope.db"))).resolve()
LOGS_DIR = DATA_DIR / "task_logs"
REPORTS_DIR = DATA_DIR / "reports"
BACKUPS_DIR = DATA_DIR / "backups"
SECRETS_PATH = DATA_DIR / "secrets.vault"

DEFAULT_HOST = os.environ.get("AEGISSCOPE_HOST", "127.0.0.1")
DEFAULT_PORT = int(os.environ.get("AEGISSCOPE_PORT", "8742"))

DEFAULT_GITHUB_REPO = os.environ.get("AEGISSCOPE_GITHUB_REPO", "")

DEFAULT_UDP_PORTS = [53, 67, 68, 69, 123, 137, 138, 161, 162, 500, 1900, 5353]

SAFE_NUCLEI_TAGS = ["misconfig", "exposure", "ssl", "tls", "tech"]
EXCLUDED_NUCLEI_TAGS = ["dos", "fuzz", "intrusive", "exploit", "bruteforce", "brute-force"]


def ensure_data_directories() -> None:
    """Create runtime data directories safely."""
    for folder in (DATA_DIR, LOGS_DIR, REPORTS_DIR, BACKUPS_DIR, WORDLISTS_DIR):
        folder.mkdir(parents=True, exist_ok=True)


def get_os_info() -> Dict[str, str]:
    """Return normalized platform metadata."""
    system = platform.system()
    is_wsl = False
    if system == "Linux":
        try:
            release = platform.release().lower()
            is_wsl = "microsoft" in release or "wsl" in release
        except Exception:
            is_wsl = False
    return {
        "system": system,
        "release": platform.release(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "is_wsl": str(is_wsl).lower(),
    }


def detect_common_wordlist(custom_path: Optional[str] = None) -> Dict[str, Optional[str]]:
    """
    Resolve the directory discovery wordlist cross-platform.
    Prefers user custom path if valid, then Linux/Kali dirb common.txt paths,
    then Windows local/WSL locations, and finally built-in safe common_paths_safe.txt.
    """
    candidates: List[tuple[str, Path]] = []
    if custom_path:
        candidates.append(("custom", Path(custom_path)))

    # Standard Kali / Debian / Linux paths
    candidates.extend([
        ("kali_dirb", Path("/usr/share/dirb/wordlists/common.txt")),
        ("linux_wordlists_dirb", Path("/usr/share/wordlists/dirb/common.txt")),
        ("seclists_common", Path("/usr/share/seclists/Discovery/Web-Content/common.txt")),
        ("project_dirb", WORDLISTS_DIR / "common.txt"),
        ("user_wordlists", Path.home() / "wordlists" / "common.txt"),
        ("builtin_safe", DEFAULT_SAFE_WORDLIST),
    ])

    for source, candidate in candidates:
        try:
            if candidate.is_file() and candidate.stat().st_size > 0:
                return {
                    "path": str(candidate.resolve()),
                    "source": source,
                    "exists": "true",
                }
        except OSError:
            continue

    return {"path": None, "source": None, "exists": "false"}


def find_executable(names: List[str], extra_paths: Optional[List[Path]] = None) -> Optional[str]:
    """Cross-platform lookup for a binary in PATH or standard OS install folders."""
    for name in names:
        found = shutil.which(name)
        if found:
            return found

    if extra_paths:
        for path in extra_paths:
            if path.is_file():
                return str(path)
    return None
