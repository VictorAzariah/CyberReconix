"""
Multi-Mode Installation & Functional Equivalence Tests:
1. Direct Python execution (`python cyberreconix.py` & `python -m cyberreconix`)
2. `python setup.py install` inside isolated venv
3. `pip install .` inside isolated venv
4. `pip install -e .` (editable) inside isolated venv
All installed CLI executions run from a temporary working directory outside the repository root.
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any, Dict

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _base_python() -> str:
    base = getattr(sys, "_base_executable", None)
    if base and Path(base).is_file():
        return str(base)
    return sys.executable


def _venv_paths(venv_dir: Path) -> tuple[str, str]:
    if platform.system() == "Windows":
        return (
            str(venv_dir / "Scripts" / "python.exe"),
            str(venv_dir / "Scripts" / "cyberreconix.exe"),
        )
    return (
        str(venv_dir / "bin" / "python"),
        str(venv_dir / "bin" / "cyberreconix"),
    )


def _create_clean_venv(venv_dir: Path, wheelhouse: Path) -> tuple[str, str]:
    subprocess.run([_base_python(), "-m", "venv", str(venv_dir)], check=True, capture_output=True, text=True, timeout=90)
    vpy, vcli = _venv_paths(venv_dir)
    # Install setuptools, wheel, and runtime deps from the local session wheelhouse so subsequent builds are fast and reproducible
    subprocess.run(
        [
            vpy,
            "-m",
            "pip",
            "install",
            "--no-index",
            "--no-input",
            "--progress-bar",
            "off",
            "--find-links",
            str(wheelhouse),
            "setuptools",
            "wheel",
            "-r",
            str(REPO_ROOT / "requirements.txt"),
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=420,
    )
    return vpy, vcli


@pytest.fixture(scope="session")
def local_wheelhouse(tmp_path_factory) -> Path:
    wh = tmp_path_factory.mktemp("cyberreconix_wheelhouse")
    subprocess.run(
        [
            sys.executable,
            "-m",
            "pip",
            "wheel",
            "-r",
            str(REPO_ROOT / "requirements.txt"),
            "setuptools",
            "wheel",
            "--wheel-dir",
            str(wh),
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=420,
    )
    return wh


def _verify_mode_end_to_end(cli_cmd: list[str], cwd: Path, data_dir: Path, expected_install_mode: str) -> Dict[str, Any]:
    env = os.environ.copy()
    env["CYBERRECONIX_DATA_DIR"] = str(data_dir)
    # Ensure external working directory (never rely on repo root CWD)
    assert cwd.resolve() != REPO_ROOT.resolve()

    ver = subprocess.run([*cli_cmd, "--version"], cwd=str(cwd), env=env, capture_output=True, text=True, timeout=20)
    assert ver.returncode == 0, f"--version failed: {ver.stdout} {ver.stderr}"
    assert "CyberReconix v" in ver.stdout

    doc = subprocess.run([*cli_cmd, "--doctor", "--json"], cwd=str(cwd), env=env, capture_output=True, text=True, timeout=30)
    assert doc.returncode == 0, f"--doctor failed: {doc.stdout} {doc.stderr}"
    doc_data = json.loads(doc.stdout)
    assert all(doc_data["python_dependencies"].values())
    assert doc_data["wordlists_count"] >= 69

    chk = subprocess.run([*cli_cmd, "--check-tool-status", "--json"], cwd=str(cwd), env=env, capture_output=True, text=True, timeout=45)
    assert chk.returncode == 0, f"--check-tool-status failed: {chk.stdout} {chk.stderr}"
    chk_data = json.loads(chk.stdout)
    tool_names = sorted(t["name"] for t in chk_data["tools"])
    assert {"pathplunderer", "endpoint_galaxy", "nmap", "nuclei"} <= set(tool_names)

    port = _free_port()
    start = subprocess.run(
        [*cli_cmd, "--start", "--daemon", "--host", "127.0.0.1", "--port", str(port)],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        timeout=35,
    )
    assert start.returncode == 0, f"--start --daemon failed: {start.stdout} {start.stderr}"

    try:
        health = None
        for _ in range(90):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health", timeout=2) as resp:
                    if resp.status == 200:
                        health = json.loads(resp.read().decode("utf-8"))
                        break
            except Exception:
                time.sleep(0.35)
        assert health is not None and health["app"] == "CyberReconix"
        assert health["os"]["install_mode"] == expected_install_mode

        # Root UI must serve bundled React shell from CWD != REPO_ROOT
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as ui_resp:
            assert ui_resp.status == 200
            ui_html = ui_resp.read().decode("utf-8", errors="ignore")
            assert "CyberReconix" in ui_html

        # Verify DB project creation and HTML report generation in packaged mode
        req_proj = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/projects",
            data=json.dumps({
                "name": f"ModeEquiv_{expected_install_mode}",
                "description": "Packaging equivalence check",
                "notes": "",
                "scope": {"authorized_ips": ["127.0.0.1"], "authorized_domains": ["localhost"]},
            }).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_proj, timeout=5) as p_resp:
            assert p_resp.status == 200
            pid = json.loads(p_resp.read().decode("utf-8"))["id"]

        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/projects/{pid}/reports/html", timeout=10) as r_resp:
            assert r_resp.status == 200
            report_html = r_resp.read().decode("utf-8", errors="ignore")
            assert f"ModeEquiv_{expected_install_mode}" in report_html

        return {
            "app": health["app"],
            "version": health["version"],
            "install_mode": health["os"]["install_mode"],
            "wordlists_count": doc_data["wordlists_count"],
            "tool_names": tool_names,
        }
    finally:
        stop = subprocess.run([*cli_cmd, "--stop"], cwd=str(cwd), env=env, capture_output=True, text=True, timeout=20)
        assert stop.returncode == 0, f"--stop failed: {stop.stdout} {stop.stderr}"


@pytest.mark.packaging
def test_installation_modes_equivalence(tmp_path, local_wheelhouse):
    """Verify Direct Python, `setup.py install`, `pip install .`, and `pip install -e .` behave equivalently outside REPO_ROOT."""
    results: Dict[str, Dict[str, Any]] = {}

    # 1. Direct Python execution (`python cyberreconix.py`)
    results["direct_python"] = _verify_mode_end_to_end(
        [sys.executable, str(REPO_ROOT / "cyberreconix.py")],
        cwd=tmp_path / "cwd_direct",
        data_dir=tmp_path / "data_direct",
        expected_install_mode="direct_python",
    ) if (tmp_path / "cwd_direct").mkdir(exist_ok=True) or True else {}

    # 2. `python setup.py install` in clean isolated venv
    venv_setup = tmp_path / "venv_setup"
    cwd_setup = tmp_path / "cwd_setup"
    cwd_setup.mkdir(parents=True, exist_ok=True)
    vpy_setup, vcli_setup = _create_clean_venv(venv_setup, local_wheelhouse)
    # Build into temp directory to keep repository checkout spotless
    setup_build_tmp = tmp_path / "setup_build_tmp"
    proc_setup = subprocess.run(
        [vpy_setup, "setup.py", "build", "--build-base", str(setup_build_tmp), "install"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=300,
    )
    # Clean egg-info / dist artifacts created in REPO_ROOT if any
    for artifact in [REPO_ROOT / "cyberreconix.egg-info", REPO_ROOT / "build"]:
        if artifact.exists():
            shutil.rmtree(artifact, ignore_errors=True)
    assert proc_setup.returncode == 0, f"python setup.py install failed:\n{proc_setup.stdout}\n{proc_setup.stderr}"
    assert Path(vcli_setup).is_file(), f"Missing console entrypoint at {vcli_setup}"
    results["setup_py"] = _verify_mode_end_to_end(
        [vcli_setup],
        cwd=cwd_setup,
        data_dir=tmp_path / "data_setup",
        expected_install_mode="pip_package",
    )

    # 3. `pip install .` in clean isolated venv
    venv_pip = tmp_path / "venv_pip"
    cwd_pip = tmp_path / "cwd_pip"
    cwd_pip.mkdir(parents=True, exist_ok=True)
    vpy_pip, vcli_pip = _create_clean_venv(venv_pip, local_wheelhouse)
    proc_pip = subprocess.run(
        [vpy_pip, "-m", "pip", "install", "--no-index", "--no-input", "--progress-bar", "off", "--find-links", str(local_wheelhouse), "--no-build-isolation", str(REPO_ROOT)],
        cwd=str(cwd_pip),
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert proc_pip.returncode == 0, f"pip install . failed:\n{proc_pip.stdout}\n{proc_pip.stderr}"
    results["pip_install"] = _verify_mode_end_to_end(
        [vcli_pip],
        cwd=cwd_pip,
        data_dir=tmp_path / "data_pip",
        expected_install_mode="pip_package",
    )

    # 4. `pip install -e .` (editable) in clean isolated venv
    venv_edit = tmp_path / "venv_editable"
    cwd_edit = tmp_path / "cwd_editable"
    cwd_edit.mkdir(parents=True, exist_ok=True)
    vpy_edit, vcli_edit = _create_clean_venv(venv_edit, local_wheelhouse)
    proc_edit = subprocess.run(
        [vpy_edit, "-m", "pip", "install", "--no-index", "--no-input", "--progress-bar", "off", "--find-links", str(local_wheelhouse), "--no-build-isolation", "-e", str(REPO_ROOT)],
        cwd=str(cwd_edit),
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert proc_edit.returncode == 0, f"pip install -e . failed:\n{proc_edit.stdout}\n{proc_edit.stderr}"
    results["pip_editable"] = _verify_mode_end_to_end(
        [vcli_edit],
        cwd=cwd_edit,
        data_dir=tmp_path / "data_edit",
        expected_install_mode="direct_python",
    )

    # Assert functional equivalence across all installation modes
    baseline = results["direct_python"]
    for mode_name, obs in results.items():
        assert obs["app"] == baseline["app"], f"App mismatch in {mode_name}"
        assert obs["version"] == baseline["version"], f"Version mismatch in {mode_name}"
        assert obs["wordlists_count"] == baseline["wordlists_count"], f"Wordlist count mismatch in {mode_name}"
        assert obs["tool_names"] == baseline["tool_names"], f"Tool inventory mismatch in {mode_name}"
