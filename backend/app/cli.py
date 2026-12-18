"""
FlawHawk Unified CLI supporting Direct Python (`flawhawk.py` / `python -m flawhawk`),
installed console entry point (`flawhawk`), and Docker Compose operations.

Exit codes:
  0  - Success / All checked tools healthy
  1  - Runtime or core validation error
  2  - Invalid CLI arguments / usage error
  10 - --check-tool-status --strict detected missing optional external security tools
"""

from __future__ import annotations

import argparse
import asyncio
import importlib.util
import json
import os
import platform
import shutil
import signal
import subprocess
import sys
import time
import webbrowser
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT_DIR = Path(__file__).resolve().parents[2]
BACKEND_DIR = ROOT_DIR / "backend"
if (BACKEND_DIR / "app").is_dir() and str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.config import (  # noqa: E402
    APP_NAME,
    APP_TAGLINE,
    APP_VERSION,
    DATA_DIR,
    DEFAULT_HOST,
    DEFAULT_PORT,
    FRONTEND_DIST_DIR,
    PID_FILE_PATH,
    PROJECT_ROOT,
    WORDLISTS_DIR,
    detect_install_mode,
    ensure_data_directories,
    get_os_info,
)


def _print_banner() -> None:
    try:
        from colorama import Fore, Style, init as colorama_init
        colorama_init(autoreset=True)
        c1, c2, c3, rst = Fore.CYAN + Style.BRIGHT, Fore.LIGHTWHITE_EX + Style.BRIGHT, Fore.GREEN + Style.BRIGHT, Style.RESET_ALL
    except Exception:
        c1 = c2 = c3 = rst = ""
    art = (
        f"{c1}   _____ _                 _   _                _    \n"
        f"  |  ___| | __ ___      __| | | | __ ___      _| | __\n"
        f"  | |_  | |/ _` \\ \\ /\\ / /| |_| |/ _` \\ \\ /\\ / / |/ /\n"
        f"  |  _| | | (_| |\\ V  V / |  _  | (_| |\\ V  V /|   < \n"
        f"  |_|   |_|\\__,_| \\_/\\_/  |_| |_|\\__,_| \\_/\\_/ |_|\\_\\{rst}\n"
        f"  {c2}{APP_NAME} v{APP_VERSION}{rst} — {c3}{APP_TAGLINE}{rst}\n"
    )
    print(art)


def _get_container():
    from app.container import AppContainer
    return AppContainer()


async def _run_check_tool_status(*, as_json: bool = False, strict: bool = False) -> int:
    from app.adapters.tool_manager import ToolManager
    report = await ToolManager().check_all(include_env_probes=True)
    if as_json:
        print(json.dumps(report, indent=2))
    else:
        _print_banner()
        print(f"=== {APP_NAME} v{APP_VERSION} Tool Status (Read-Only) ===")
        print(f"OS: {report['platform']} | Install Mode: {detect_install_mode()} | Wordlists: {report['wordlists_count']}")
        print(f"{'Tool':<20} {'Installed':<10} {'Version':<12} {'Latest':<10} {'Method':<18} {'Health':<22} {'Docker':<9} {'KaliWSL':<8} {'Upd'}")
        print("-" * 120)
        for t in report["tools"]:
            inst = "yes" if t["installed"] else "no"
            raw_v = t["version"] or "-"
            import re as _re
            m = _re.search(r"\d+\.\d+(?:\.\d+)?", raw_v)
            ver = (m.group(0) if m else raw_v)[:11]
            lat = (t["latest_known_version"] or "-")[:9]
            mth = (t["install_method"] or "-")[:17]
            hth = (t["health_status"] or "-")[:21]
            dk = "up" if t.get("docker_available") else (t.get("docker_image_service") or "-")[:8]
            kw = "yes" if t.get("kali_wsl_available") is True else ("no" if t.get("kali_wsl_available") is False else "-")
            upd = "yes" if t.get("update_available") else "no"
            print(f"{t['name']:<20} {inst:<10} {ver:<12} {lat:<10} {mth:<18} {hth:<22} {dk:<9} {kw:<8} {upd}")

    mandatory_missing = any(t["mandatory"] and not t["installed"] for t in report["tools"])
    if mandatory_missing:
        return 1
    optional_missing = any((not t["mandatory"]) and not t["installed"] for t in report["tools"])
    if strict and optional_missing:
        return 10
    return 0


async def _run_doctor(*, as_json: bool = False) -> int:
    container = _get_container()
    required_pkgs = ["fastapi", "uvicorn", "pydantic", "httpx", "dns", "docx", "reportlab", "psutil", "psycopg", "redis", "celery", "docker"]
    pkg_status = {pkg: bool(importlib.util.find_spec(pkg)) for pkg in required_pkgs}
    tools = await container.tool_manager.check_all(include_env_probes=True)
    docker_status = container.docker.get_status()
    in_venv = sys.prefix != getattr(sys, "base_prefix", sys.prefix)

    kali_sudo_ok: Optional[bool] = None
    if platform.system() == "Linux":
        if shutil.which("sudo"):
            p = await asyncio.create_subprocess_exec("sudo", "-n", "true", stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
            kali_sudo_ok = (await p.wait()) == 0
    elif platform.system() == "Windows" and shutil.which("wsl"):
        try:
            p = subprocess.run(["wsl", "-d", "kali-linux", "-e", "sudo", "-n", "true"], capture_output=True, timeout=4.0)
            kali_sudo_ok = p.returncode == 0
        except Exception:
            kali_sudo_ok = False

    diag: Dict[str, Any] = {
        "app": APP_NAME,
        "version": APP_VERSION,
        "install_mode": detect_install_mode(),
        "os": get_os_info(),
        "in_virtualenv": in_venv,
        "python_executable": sys.executable,
        "cwd": str(Path.cwd()),
        "data_dir": str(DATA_DIR),
        "wordlists_dir": str(WORDLISTS_DIR),
        "wordlists_count": tools["wordlists_count"],
        "frontend_built": FRONTEND_DIST_DIR.is_dir(),
        "python_dependencies": pkg_status,
        "docker_daemon_available": docker_status["docker_available"],
        "kali_wsl_passwordless_sudo": kali_sudo_ok,
        "tools_summary": {
            "installed": sum(1 for t in tools["tools"] if t["installed"]),
            "missing": [t["name"] for t in tools["tools"] if not t["installed"]],
        },
        "recommendations": [],
    }
    if not in_venv and detect_install_mode() == "direct_python":
        diag["recommendations"].append("Recommend running inside a Python virtual environment (.venv or .venv_wsl).")
    if not all(pkg_status.values()):
        missing_p = [k for k, v in pkg_status.items() if not v]
        diag["recommendations"].append(f"Install missing Python packages via: pip install -r requirements.txt ({', '.join(missing_p)})")

    if as_json:
        print(json.dumps(diag, indent=2))
    else:
        _print_banner()
        print(f"=== {APP_NAME} v{APP_VERSION} Preflight & Doctor ===")
        print(f"Mode: {diag['install_mode']} | OS: {diag['os']['system']} ({diag['os']['python']}) | In Venv: {in_venv}")
        print(f"Data Dir: {DATA_DIR} | Wordlists: {tools['wordlists_count']} | Frontend Built: {diag['frontend_built']}")
        print(f"Docker Daemon: {'running' if diag['docker_daemon_available'] else 'unavailable'} | Kali Passwordless Sudo: {kali_sudo_ok}")
        print(f"Python Deps OK: {all(pkg_status.values())} ({sum(pkg_status.values())}/{len(pkg_status)})")
        print(f"Tools Installed: {diag['tools_summary']['installed']}/{len(tools['tools'])}")
        if diag["tools_summary"]["missing"]:
            print("Missing Optional External Tools (with built-in FlawHawk safe fallbacks remaining active):")
            for t in tools["tools"]:
                if not t["installed"]:
                    os_key = "windows" if platform.system() == "Windows" else "linux"
                    print(f"  - {t['display_name']}: {t['install_instructions'].get(os_key, 'See TOOL_INVENTORY.md')}")
        for rec in diag["recommendations"]:
            print(f"[RECOMMENDATION] {rec}")
    return 0 if all(pkg_status.values()) else 1


async def _run_update_cli(*, yes: bool = False, docker: bool = False, repo: Optional[str] = None, break_system_packages: bool = False) -> int:
    container = _get_container()
    target_slug = repo or container.updater.get_repo_slug()
    print(f"Checking updates for {APP_NAME} v{APP_VERSION} ({target_slug})...")
    status = await container.updater.check_for_updates(target_slug)
    if status.get("error"):
        print(f"[WARN] {status['error']}")
    print(f"Install Mode: {status.get('install_mode')} | Remote: {status.get('git_remote') or target_slug}")
    print(f"Installed: v{status['installed_version']} | Latest: v{status['latest_version']}")
    if not status.get("update_available"):
        print("FlawHawk is already up to date (or no newer release tag published).")
        return 0
    if status.get("release_notes"):
        print("\nRelease notes:\n" + status["release_notes"][:1000])
    if break_system_packages:
        print("[WARN] --break-system-packages selected: overrides PEP 668 system-package protection only if running outside a virtual environment on Linux.")
    if not yes:
        ans = input("\nCreate backup and apply verified update? [y/N]: ").strip().lower()
        if ans not in ("y", "yes"):
            print("Update aborted cleanly.")
            return 0
    result = await container.updater.apply_git_update(
        docker=docker,
        target_tag=status.get("tag_name"),
        break_system_packages=break_system_packages,
    )
    print(json.dumps(result, indent=2))
    return 0 if result.get("updated") else 1


async def _run_update_tools_cli(*, tools_arg: Optional[str], docker: bool = False, yes: bool = False) -> int:
    container = _get_container()
    tool_list = [t.strip() for t in tools_arg.split(",")] if tools_arg else None
    if not yes:
        label = "Docker worker images" if docker else ("all eligible external tools" if not tool_list else ", ".join(tool_list))
        ans = input(f"Update {label} (local PathPlunderer/EndpointGalaxy and wordlists preserved)? [y/N]: ").strip().lower()
        if ans not in ("y", "yes"):
            print("Tool update cancelled.")
            return 0
    res = await container.tool_manager.update_tools(tools=tool_list, docker=docker)
    print(json.dumps(res, indent=2))
    failures = [r for r in res.get("results", []) if r.get("status") == "failed"]
    return 1 if failures and len(failures) == len(res.get("results", [])) else 0


def _run_backup(label: str) -> int:
    container = _get_container()
    info = container.updater.create_backup(label=label)
    print(json.dumps(info, indent=2))
    return 0


def _run_restore(target: str) -> int:
    container = _get_container()
    # Safety snapshot before restoring over active data directory
    safety = container.updater.create_backup(label="pre_restore_safety")
    try:
        res = container.updater.restore_backup(target)
        res["pre_restore_safety_backup"] = safety["filename"]
        print(json.dumps(res, indent=2))
        return 0
    except (FileNotFoundError, ValueError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


def _pid_file_path() -> Path:
    custom_data = os.environ.get("FLAWHAWK_DATA_DIR")
    base = Path(custom_data).resolve() if custom_data else PID_FILE_PATH.parent
    return base / "flawhawk.pid"


def _stop_flawhawk(*, docker: bool = False) -> int:
    compose_file = PROJECT_ROOT / "docker-compose.yml"
    docker_bin = shutil.which("docker")
    if docker:
        if docker_bin and compose_file.is_file():
            proc = subprocess.run([docker_bin, "compose", "-f", str(compose_file), "down"], check=False)
            return proc.returncode
        print("Docker CLI or docker-compose.yml not found; cannot stop Docker Compose stack.")
        return 1

    pid_path = _pid_file_path()
    if pid_path.is_file():
        try:
            pid = int(pid_path.read_text(encoding="utf-8").strip())
            if platform.system() == "Windows":
                subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True, check=False)
            else:
                os.kill(pid, signal.SIGTERM)
            pid_path.unlink(missing_ok=True)
            print(f"Stopped FlawHawk background server (PID {pid}).")
            return 0
        except Exception as exc:
            print(f"[WARN] Could not stop PID from {pid_path}: {exc}")
            pid_path.unlink(missing_ok=True)
            return 1

    print("No running FlawHawk local daemon detected (pass --docker to stop Docker Compose).")
    return 0


def _start_flawhawk(*, host: str, port: int, open_browser: bool, daemon: bool, docker: bool) -> int:
    if not daemon:
        _print_banner()
    ensure_data_directories()
    if docker:
        compose_file = PROJECT_ROOT / "docker-compose.yml"
        if not compose_file.is_file() or not shutil.which("docker"):
            print("[ERROR] Docker or docker-compose.yml not available.", file=sys.stderr)
            return 1
        proc = subprocess.run(["docker", "compose", "-f", str(compose_file), "up", "-d", "--build"], check=False)
        if proc.returncode == 0:
            print("FlawHawk Docker stack started at http://127.0.0.1:3000")
            if open_browser:
                webbrowser.open("http://127.0.0.1:3000")
        return proc.returncode

    pid_path = _pid_file_path()
    pid_path.parent.mkdir(parents=True, exist_ok=True)
    url = f"http://{host}:{port}"
    if daemon:
        cmd = [sys.executable, "-m", "uvicorn", "app.main:app", "--host", host, "--port", str(port)]
        env = os.environ.copy()
        env["PYTHONPATH"] = os.pathsep.join(p for p in sys.path if p)
        log_path = pid_path.parent / "daemon.log"
        popen_kwargs: Dict[str, Any] = {}
        if platform.system() == "Windows":
            popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
        else:
            popen_kwargs["start_new_session"] = True
        with open(log_path, "wb") as log_handle:
            proc = subprocess.Popen(
                cmd,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=log_handle,
                stderr=subprocess.STDOUT,
                **popen_kwargs,
            )
        pid_path.write_text(str(proc.pid), encoding="utf-8")
        time.sleep(1.0)
        if proc.poll() is not None:
            pid_path.unlink(missing_ok=True)
            tail = log_path.read_text(encoding="utf-8", errors="ignore")[-400:]
            print(f"[ERROR] Daemon exited immediately ({proc.returncode}): {tail}", file=sys.stderr)
            return 1
        print(f"Started {APP_NAME} v{APP_VERSION} daemon (PID {proc.pid}) at {url}")
        if open_browser:
            webbrowser.open(url)
        return 0

    pid_path.write_text(str(os.getpid()), encoding="utf-8")
    try:
        import uvicorn
        print(f"Starting {APP_NAME} v{APP_VERSION} ({detect_install_mode()}) at {url}")
        if open_browser:
            webbrowser.open(url)
        uvicorn.run("app.main:app", host=host, port=port, reload=False, log_level="info")
    finally:
        pid_path.unlink(missing_ok=True)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="flawhawk",
        description=f"{APP_NAME} v{APP_VERSION} — {APP_TAGLINE}",
    )
    parser.add_argument("--version", action="store_true", help="Print FlawHawk version and exit")
    parser.add_argument("--start", action="store_true", help="Start FlawHawk web server (or Docker stack with --docker)")
    parser.add_argument("--stop", action="store_true", help="Stop running FlawHawk background daemon or Docker stack")
    parser.add_argument("--daemon", action="store_true", help="Run server detached in background when used with --start")
    parser.add_argument("--docker", action="store_true", help="Target Docker Compose deployment for --start, --stop, --update, or --update-tools")
    parser.add_argument("--host", default=DEFAULT_HOST, help=f"Bind address (default: {DEFAULT_HOST})")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"Port (default: {DEFAULT_PORT})")
    parser.add_argument("--open-browser", action="store_true", help="Open local dashboard in default browser")
    parser.add_argument("--doctor", action="store_true", help="Preflight check for Python packages, paths, Docker, WSL, and tools")
    parser.add_argument("--check-tool-status", action="store_true", help="Read-only tool, Docker, and Kali WSL health status check")
    parser.add_argument("--strict", action="store_true", help="Return exit code 10 from --check-tool-status if any optional tool is missing")
    parser.add_argument("--json", action="store_true", help="Emit structured JSON output for --doctor or --check-tool-status")
    parser.add_argument("--update", action="store_true", help="Check GitHub releases, backup data, and safely update FlawHawk")
    parser.add_argument(
        "--break-system-packages",
        action="store_true",
        help="Explicit opt-in for Linux non-venv PEP 668 pip upgrades during --update (prefer virtualenvs)",
    )
    parser.add_argument("--repo", default=None, help="Override GitHub owner/repo slug for --update")
    parser.add_argument("--update-tools", action="store_true", help="Safely update integrated external security tools independently")
    parser.add_argument("--tools", default=None, help="Comma-separated tool names for --update-tools (e.g. nmap,nuclei)")
    parser.add_argument("--backup", action="store_true", help="Create a SHA-256 verified backup of runtime data and DB")
    parser.add_argument("--label", default="manual", help="Label suffix for --backup archives")
    parser.add_argument("--restore", metavar="ARCHIVE", default=None, help="Restore runtime data and DB from a backup archive")
    parser.add_argument("--yes", action="store_true", help="Confirm --update or --update-tools non-interactively after backup")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.version:
        print(f"{APP_NAME} v{APP_VERSION}")
        return 0
    if args.check_tool_status:
        return asyncio.run(_run_check_tool_status(as_json=args.json, strict=args.strict))
    if args.doctor:
        return asyncio.run(_run_doctor(as_json=args.json))
    if args.update:
        return asyncio.run(
            _run_update_cli(
                yes=args.yes,
                docker=args.docker,
                repo=args.repo,
                break_system_packages=args.break_system_packages,
            )
        )
    if args.update_tools:
        return asyncio.run(_run_update_tools_cli(tools_arg=args.tools, docker=args.docker, yes=args.yes))
    if args.backup:
        return _run_backup(args.label)
    if args.restore:
        return _run_restore(args.restore)
    if args.stop:
        return _stop_flawhawk(docker=args.docker)

    return _start_flawhawk(
        host=args.host,
        port=args.port,
        open_browser=args.open_browser,
        daemon=args.daemon,
        docker=args.docker,
    )


if __name__ == "__main__":
    raise SystemExit(main())
