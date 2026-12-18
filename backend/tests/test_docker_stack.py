"""
Docker Compose Stack Integration, Persistence, Container Restart & Raw-Capability Scanner Tests.
Automatically skips when Docker daemon or FlawHawk Compose stack is not running.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import time
import urllib.request
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
COMPOSE_FILE = REPO_ROOT / "docker-compose.yml"
BACKEND_URL = "http://127.0.0.1:8742"
FRONTEND_URL = "http://127.0.0.1:3000"

EXPECTED_CORE_CONTAINERS = {
    "flawhawk-postgres",
    "flawhawk-redis",
    "flawhawk-backend",
    "flawhawk-frontend",
    "flawhawk-worker-orchestrator",
    "flawhawk-worker-network",
    "flawhawk-worker-web",
    "flawhawk-worker-cloud",
}


def _http_json(url: str, method: str = "GET", body: dict | None = None, timeout: int = 10) -> dict:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _require_docker_stack() -> dict:
    if not shutil.which("docker") or not COMPOSE_FILE.is_file():
        pytest.skip("Docker CLI or docker-compose.yml unavailable in this environment.")
    try:
        status = _http_json(f"{BACKEND_URL}/api/docker/status", timeout=15)
    except Exception as exc:
        pytest.skip(f"Live FlawHawk Docker backend not reachable at {BACKEND_URL}: {exc}")
    if not status.get("docker_available") or len(status.get("containers", [])) < len(EXPECTED_CORE_CONTAINERS):
        pytest.skip("FlawHawk Docker Compose core containers are not all running.")
    return status


@pytest.mark.docker
def test_docker_containers_health_logs_and_worker_restart():
    status = _require_docker_stack()
    by_name = {c["name"]: c for c in status["containers"]}
    assert EXPECTED_CORE_CONTAINERS <= set(by_name.keys())
    for cname in EXPECTED_CORE_CONTAINERS:
        assert by_name[cname]["status"] == "running", f"{cname} status was {by_name[cname]['status']}"
        assert by_name[cname]["health"] in ("healthy", "none"), f"{cname} health was {by_name[cname]['health']}"

    # Verify UI and API gateway health
    with urllib.request.urlopen(FRONTEND_URL, timeout=5) as ui_resp:
        assert ui_resp.status == 200
        assert "FlawHawk" in ui_resp.read().decode("utf-8", errors="ignore")

    health = _http_json(f"{BACKEND_URL}/api/health")
    assert health["app"] == "FlawHawk"
    assert health["os"]["db_backend"] == "postgresql"
    assert health["os"]["install_mode"] == "docker"

    # Container logs retrieval via API
    logs_resp = _http_json(f"{BACKEND_URL}/api/docker/logs/flawhawk-worker-network?tail=40")
    assert logs_resp.get("container") == "flawhawk-worker-network"
    assert not logs_resp.get("error")
    assert len(logs_resp.get("logs", "")) > 0

    # Restart individual cloud worker via API without disrupting backend/postgres
    rst = _http_json(f"{BACKEND_URL}/api/docker/restart/flawhawk-worker-cloud", method="POST", timeout=25)
    assert rst.get("status") == "ok"

    recovered = False
    for _ in range(40):
        st = _http_json(f"{BACKEND_URL}/api/docker/status")
        cloud = next((c for c in st["containers"] if c["name"] == "flawhawk-worker-cloud"), None)
        if cloud and cloud["status"] == "running" and cloud["health"] in ("healthy", "none"):
            recovered = True
            break
        time.sleep(1.5)
    assert recovered, "flawhawk-worker-cloud did not recover to healthy after restart"


@pytest.mark.docker
def test_docker_scanners_raw_capabilities_and_postgres_persistence():
    _require_docker_stack()

    # 1. Verify raw-socket Nmap capability inside worker-network & Katana inside worker-web
    nmap_ver = subprocess.run(
        ["docker", "exec", "flawhawk-worker-network", "nmap", "-V"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert nmap_ver.returncode == 0 and "Nmap version" in nmap_ver.stdout

    nmap_syn = subprocess.run(
        ["docker", "exec", "flawhawk-worker-network", "nmap", "-sS", "-Pn", "-n", "-p", "80", "127.0.0.1"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert nmap_syn.returncode == 0, f"Raw SYN scan failed inside worker-network: {nmap_syn.stderr}"

    katana_ver = subprocess.run(
        ["docker", "exec", "flawhawk-worker-web", "katana", "-version"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert katana_ver.returncode == 0

    kr_help = subprocess.run(
        ["docker", "exec", "flawhawk-worker-web", "kr", "--help"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert kr_help.returncode == 0 and "kiterunner" in (kr_help.stdout + kr_help.stderr).lower()

    st_ver = subprocess.run(
        ["docker", "exec", "flawhawk-worker-web", "schemathesis", "--version"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert st_ver.returncode == 0

    # Verify built-in Docker Ollama service & qwen3.5:2b readiness check
    ai_st = _http_json(f"{BACKEND_URL}/api/ai/status", timeout=10)
    assert "ollama_running" in ai_st

    # 2. Verify PostgreSQL data persists across `docker compose down` + `docker compose up -d`
    created = _http_json(
        f"{BACKEND_URL}/api/projects",
        method="POST",
        body={
            "name": "DockerPersistenceVerify",
            "description": "Automated persistence check across compose bounce",
            "notes": "PersistVerifyToken_987",
            "scope": {"authorized_ips": ["127.0.0.1"], "authorized_domains": ["localhost"]},
        },
    )
    pid = created["id"]

    down = subprocess.run(["docker", "compose", "-f", str(COMPOSE_FILE), "down"], capture_output=True, text=True, timeout=60)
    assert down.returncode == 0, down.stderr
    up = subprocess.run(["docker", "compose", "-f", str(COMPOSE_FILE), "up", "-d"], capture_output=True, text=True, timeout=90)
    assert up.returncode == 0, up.stderr

    # Wait for backend + PostgreSQL health after restart
    healthy = False
    for _ in range(60):
        try:
            h = _http_json(f"{BACKEND_URL}/api/health", timeout=3)
            if h.get("status") == "ok":
                healthy = True
                break
        except Exception:
            time.sleep(1.0)
    assert healthy, "Backend failed to recover after docker compose bounce"

    persisted = _http_json(f"{BACKEND_URL}/api/projects/{pid}")
    try:
        assert persisted["name"] == "DockerPersistenceVerify"
        assert persisted["notes"] == "PersistVerifyToken_987"
    finally:
        # Clean test artifact from persistent volume
        _http_json(f"{BACKEND_URL}/api/projects/{pid}", method="DELETE")
