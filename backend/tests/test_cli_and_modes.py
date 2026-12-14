"""
CLI, Packaging (Direct Python / python -m cyberreconix / setup.py), Updater & Evidence API Tests.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.cli import main as cli_main
from app.main import create_app
from app.models.schemas import ScopePolicy

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_cli_flags_read_only_tool_status_backup_restore_and_help(tmp_path, monkeypatch, capsys):
    # Redirect data dir to isolated temp folder so backups/pids don't pollute repo data
    monkeypatch.setenv("CYBERRECONIX_DATA_DIR", str(tmp_path / "cli_data"))

    assert cli_main(["--version"]) == 0
    assert "CyberReconix v" in capsys.readouterr().out

    with pytest.raises(SystemExit) as exc_help:
        cli_main(["--help"])
    assert exc_help.value.code == 0
    help_out = capsys.readouterr().out
    assert "--update-tools" in help_out
    assert "--check-tool-status" in help_out

    with pytest.raises(SystemExit) as exc_bad:
        cli_main(["--invalid-unknown-flag"])
    assert exc_bad.value.code == 2

    # --check-tool-status is strictly read-only and returns valid JSON
    assert cli_main(["--check-tool-status", "--json"]) == 0
    status_json = json.loads(capsys.readouterr().out)
    tool_names = {t["name"] for t in status_json["tools"]}
    assert {"pathplunderer", "endpoint_galaxy", "nmap", "nuclei", "trivy", "netexec", "sqlmap"} <= tool_names
    for t in status_json["tools"]:
        assert "install_method" in t
        assert "dependency_status" in t
        assert "health_status" in t
        assert "docker_available" in t

    # --doctor exits 0 when required Python runtime dependencies are present
    assert cli_main(["--doctor", "--json"]) == 0
    doc_json = json.loads(capsys.readouterr().out)
    assert all(doc_json["python_dependencies"].values())
    assert doc_json["wordlists_count"] >= 69

    # --backup and --restore preserve archives with SHA-256 verification
    assert cli_main(["--backup", "--label", "clitest"]) == 0
    bkp = json.loads(capsys.readouterr().out)
    assert Path(bkp["backup_file"]).is_file()
    assert len(bkp["sha256"]) == 64

    assert cli_main(["--restore", bkp["filename"]]) == 0
    rst = json.loads(capsys.readouterr().out)
    assert rst["restored"] == bkp["filename"]

    assert cli_main(["--restore", "nonexistent_archive.zip"]) == 1


@pytest.mark.asyncio
async def test_updater_safe_guards_and_tool_update_preserves_local_bundles(isolated_container):
    # Preserve PathPlunderer and EndpointGalaxy against blind overwrite
    res = await isolated_container.tool_manager.update_tools(tools=["pathplunderer", "endpoint_galaxy"])
    statuses = {r["tool"]: r["status"] for r in res["results"]}
    assert statuses["pathplunderer"] == "preserved_local"
    assert statuses["endpoint_galaxy"] == "preserved_local"
    assert Path(res["log_file"]).is_file()


def test_direct_python_and_evidence_overview_tools_api(isolated_container, tmp_path):
    # Launch `python cyberreconix.py --version` and `python -m cyberreconix --version` from outside CWD
    py_exe = sys.executable
    env = os.environ.copy()
    env["PYTHONPATH"] = str(REPO_ROOT)

    p1 = subprocess.run([py_exe, str(REPO_ROOT / "cyberreconix.py"), "--version"], cwd=str(tmp_path), capture_output=True, text=True, timeout=15)
    assert p1.returncode == 0 and "CyberReconix v" in p1.stdout

    p2 = subprocess.run([py_exe, "-m", "cyberreconix", "--version"], cwd=str(tmp_path), env=env, capture_output=True, text=True, timeout=15)
    assert p2.returncode == 0 and "CyberReconix v" in p2.stdout

    # Verify new Evidence, Enriched Overview, and Tool Update APIs
    app = create_app(container=isolated_container)
    with TestClient(app) as client:
        pid = client.post(
            "/api/projects",
            json={"name": "EvidenceTest", "description": "", "notes": "", "scope": ScopePolicy(authorized_ips=["127.0.0.1"]).model_dump()},
        ).json()["id"]

        ov = client.get("/api/overview").json()
        assert "recent_activity" in ov
        assert "tool_health" in ov and ov["tool_health"]["wordlists_count"] >= 69
        assert "docker_health" in ov
        assert "latest_updates" in ov

        ev = client.get(f"/api/evidence?project_id={pid}").json()
        assert "artifacts" in ev and "command_executions" in ev and "screenshots" in ev

        upd_t = client.post("/api/tools/update", json={"tools": ["pathplunderer"], "docker": False}).json()
        assert upd_t["results"][0]["status"] == "preserved_local"


@pytest.mark.asyncio
async def test_updater_check_and_git_tag_upgrade_guards(isolated_container, tmp_path, monkeypatch):
    import httpx
    import shutil
    from app.services.updater import UpdaterService, is_newer_version

    assert is_newer_version("1.2.0", "1.0.0") is True
    assert is_newer_version("0.9.0", "1.0.0") is False

    # 1. Mock GitHub REST release check (without modifying real repo)
    class _FakeResp:
        def __init__(self, status_code: int, payload):
            self.status_code = status_code
            self._payload = payload

        def json(self):
            return self._payload

    async def _fake_get(self, url, **kwargs):
        if url.endswith("/releases/latest"):
            return _FakeResp(200, {
                "tag_name": "v9.9.9",
                "body": "Test release notes",
                "html_url": "https://example.invalid/releases/v9.9.9",
                "tarball_url": "https://example.invalid/v9.9.9.tar.gz",
            })
        return _FakeResp(404, {})

    monkeypatch.setattr(httpx.AsyncClient, "get", _fake_get)
    check = await isolated_container.updater.check_for_updates(repo_slug="VictorAzariah/CyberReconix")
    assert check["update_available"] is True
    assert check["latest_version"] == "9.9.9"
    assert check["release_notes"] == "Test release notes"

    # 2. Test real temporary git remote tag upgrade + dirty tree guard + downgrade refusal
    git_bin = shutil.which("git")
    if git_bin:
        bare = tmp_path / "origin.git"
        work = tmp_path / "work"
        clone = tmp_path / "clone"
        subprocess.run([git_bin, "init", "--bare", str(bare)], check=True, capture_output=True)
        subprocess.run([git_bin, "init", str(work)], check=True, capture_output=True)
        subprocess.run([git_bin, "-C", str(work), "config", "user.email", "test@local.invalid"], check=True)
        subprocess.run([git_bin, "-C", str(work), "config", "user.name", "Test"], check=True)
        (work / "README.md").write_text("v1.0.0\n", encoding="utf-8")
        subprocess.run([git_bin, "-C", str(work), "add", "README.md"], check=True)
        subprocess.run([git_bin, "-C", str(work), "commit", "-m", "init"], check=True, capture_output=True)
        subprocess.run([git_bin, "-C", str(work), "tag", "v1.0.0"], check=True)
        (work / "README.md").write_text("v9.9.0\n", encoding="utf-8")
        subprocess.run([git_bin, "-C", str(work), "commit", "-am", "release 9.9.0"], check=True, capture_output=True)
        subprocess.run([git_bin, "-C", str(work), "tag", "v9.9.0"], check=True)
        subprocess.run([git_bin, "-C", str(work), "remote", "add", "origin", str(bare)], check=True)
        subprocess.run([git_bin, "-C", str(work), "push", "origin", "--all"], check=True, capture_output=True)
        subprocess.run([git_bin, "-C", str(work), "push", "origin", "--tags"], check=True, capture_output=True)
        subprocess.run([git_bin, "clone", str(bare), str(clone)], check=True, capture_output=True)
        subprocess.run([git_bin, "-C", str(clone), "checkout", "v1.0.0"], check=True, capture_output=True)

        monkeypatch.setattr("app.services.updater.PROJECT_ROOT", clone)
        svc = UpdaterService(isolated_container.db)

        # Downgrade refusal on clean tree
        dg = await svc.apply_git_update(target_tag="v0.5.0")
        assert dg["updated"] is False
        assert "Refusing downgrade" in dg["error"]

        # Uncommitted local edit guard
        (clone / "README.md").write_text("local uncommitted change\n", encoding="utf-8")
        dirty = await svc.apply_git_update(target_tag="v9.9.0")
        assert dirty["updated"] is False
        assert "Uncommitted local changes" in dirty["error"]
        assert Path(dirty["backup"]["backup_file"]).is_file()

        # Restore clean v1.0.0 checkout and apply v9.9.0 tag fast-forward
        subprocess.run([git_bin, "-C", str(clone), "checkout", "--", "README.md"], check=True)
        subprocess.run([git_bin, "-C", str(clone), "checkout", "-B", "main", "v1.0.0"], check=True, capture_output=True)
        ok = await svc.apply_git_update(target_tag="v9.9.0")
        assert ok["updated"] is True
        assert "v9.9.0" in (clone / "README.md").read_text(encoding="utf-8")


def test_cli_start_daemon_and_stop_lifecycle(tmp_path):
    import socket
    import time
    import urllib.request

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]

    env = os.environ.copy()
    env["CYBERRECONIX_DATA_DIR"] = str(tmp_path / "daemon_data")
    env["PYTHONPATH"] = str(REPO_ROOT)

    start_res = subprocess.run(
        [sys.executable, str(REPO_ROOT / "cyberreconix.py"), "--start", "--daemon", "--host", "127.0.0.1", "--port", str(port)],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert start_res.returncode == 0
    try:
        health = None
        for _ in range(100):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health", timeout=2) as resp:
                    if resp.status == 200:
                        health = json.loads(resp.read().decode("utf-8"))
                        break
            except Exception:
                time.sleep(0.4)
        assert health is not None and health["app"] == "CyberReconix"
    finally:
        stop_res = subprocess.run(
            [sys.executable, str(REPO_ROOT / "cyberreconix.py"), "--stop"],
            cwd=str(tmp_path),
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        assert stop_res.returncode == 0


@pytest.mark.cli
def test_cli_strict_status_update_flags_and_stop_safety(tmp_path, monkeypatch, capsys):
    from app.adapters.tool_manager import ToolManager
    from app.services.updater import UpdaterService

    isolated_data = tmp_path / "strict_cli_data"
    monkeypatch.setenv("CYBERRECONIX_DATA_DIR", str(isolated_data))

    # 1. --stop without --docker must NOT invoke docker compose down when no local daemon PID exists
    invoked_cmds = []
    real_run = subprocess.run

    def _spy_run(cmd, *args, **kwargs):
        invoked_cmds.append(list(cmd) if isinstance(cmd, (list, tuple)) else str(cmd))
        return real_run(cmd, *args, **kwargs)

    monkeypatch.setattr(subprocess, "run", _spy_run)
    assert cli_main(["--stop"]) == 0
    assert not any("docker" in str(c[0]).lower() and "down" in " ".join(map(str, c)).lower() for c in invoked_cmds)
    assert "No running CyberReconix local daemon" in capsys.readouterr().out

    # 2. --check-tool-status --strict exits 10 if any optional tool is missing, 0 when all installed
    async def _fake_check_all_missing(self, include_env_probes: bool = False):
        return {
            "os": "Windows",
            "wordlists_count": 72,
            "tools": [{"name": "nmap", "installed": False, "mandatory": False, "version": "", "latest_known_version": "7.95"}],
        }

    monkeypatch.setattr(ToolManager, "check_all", _fake_check_all_missing)
    assert cli_main(["--check-tool-status", "--strict", "--json"]) == 10
    _ = capsys.readouterr()

    async def _fake_check_all_ok(self, include_env_probes: bool = False):
        return {
            "os": "Linux",
            "wordlists_count": 72,
            "tools": [{"name": "nmap", "installed": True, "mandatory": False, "version": "7.95", "latest_known_version": "7.95"}],
        }

    monkeypatch.setattr(ToolManager, "check_all", _fake_check_all_ok)
    assert cli_main(["--check-tool-status", "--strict", "--json"]) == 0
    _ = capsys.readouterr()

    # 3. --update --yes (up-to-date path and mocked update path) and --update-tools --yes
    async def _fake_up_to_date(self, repo_slug=None):
        return {
            "install_mode": "direct_python",
            "git_remote": repo_slug or "VictorAzariah/CyberReconix",
            "installed_version": "1.2.0",
            "latest_version": "1.2.0",
            "update_available": False,
        }

    monkeypatch.setattr(UpdaterService, "check_for_updates", _fake_up_to_date)
    assert cli_main(["--update", "--yes"]) == 0
    assert "already up to date" in capsys.readouterr().out.lower()

    assert cli_main(["--update-tools", "--tools", "pathplunderer", "--yes"]) == 0
    ut_out = json.loads(capsys.readouterr().out)
    assert ut_out["results"][0]["status"] == "preserved_local"


@pytest.mark.cli
def test_individual_task_restart_endpoint_and_concurrency(isolated_container):
    import threading
    import time
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class _LabHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"<html><title>Restart Lab</title><body><h1>CyberReconix Lab</h1></body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _LabHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        app = create_app(container=isolated_container)
        with TestClient(app) as client:
            pid = client.post(
                "/api/projects",
                json={"name": "RestartConcurrencyProj", "description": "", "notes": "", "scope": ScopePolicy(authorized_ips=["127.0.0.1"], authorized_domains=["127.0.0.1"]).model_dump()},
            ).json()["id"]

            # Launch a lightweight Mode 3 scan and wait for completion
            launch = client.post(
                "/api/scans/mode3",
                json={
                    "project_id": pid,
                    "raw_urls": f"http://127.0.0.1:{port}",
                    "run_dir_discovery": False,
                    "run_nuclei": False,
                    "run_katana": False,
                    "run_wapiti": False,
                    "run_offat_spec": False,
                    "run_dns_tls_audit": False,
                    "run_js_analysis": False,
                },
            )
            assert launch.status_code == 200
            tid1 = launch.json()["task_ids"][0]

            for _ in range(250):
                t = client.get(f"/api/tasks/{tid1}").json()
                if t["status"] in ("completed", "failed", "cancelled"):
                    break
                time.sleep(0.1)
            assert client.get(f"/api/tasks/{tid1}").json()["status"] == "completed"

            # Nonexistent task restart returns 404
            assert client.post("/api/tasks/nonexistent-task/restart").status_code == 404

            # Restart completed task cleanly
            rst = client.post(f"/api/tasks/{tid1}/restart")
            assert rst.status_code == 200
            tid2 = rst.json()["new_task_id"]
            assert tid2 and tid2 != tid1

            for _ in range(250):
                t2 = client.get(f"/api/tasks/{tid2}").json()
                if t2["status"] in ("completed", "failed", "cancelled"):
                    break
                time.sleep(0.1)
            assert client.get(f"/api/tasks/{tid2}").json()["status"] == "completed"

            # Moderate concurrent workload (5 simultaneous scans bounded by max_concurrent_tasks=2)
            isolated_container.task_engine.set_max_concurrency(2)
            concurrent_ids = []
            for idx in range(5):
                resp = client.post(
                    "/api/scans/mode3",
                    json={
                        "project_id": pid,
                        "raw_urls": f"http://127.0.0.1:{port}/app{idx}",
                        "run_dir_discovery": False,
                        "run_nuclei": False,
                        "run_katana": False,
                        "run_wapiti": False,
                        "run_offat_spec": False,
                        "run_dns_tls_audit": False,
                    },
                )
                assert resp.status_code == 200
                concurrent_ids.extend(resp.json()["task_ids"])

            for _ in range(300):
                statuses = [client.get(f"/api/tasks/{cid}").json()["status"] for cid in concurrent_ids]
                if all(s in ("completed", "failed", "cancelled") for s in statuses):
                    break
                time.sleep(0.1)
            final_tasks = [client.get(f"/api/tasks/{cid}").json() for cid in concurrent_ids]
            assert all(t["status"] == "completed" for t in final_tasks), [(t["id"], t["status"], t.get("error_message")) for t in final_tasks]
    finally:
        server.shutdown()
        server.server_close()
