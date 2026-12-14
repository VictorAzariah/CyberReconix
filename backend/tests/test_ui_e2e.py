"""
Playwright Headless UI End-to-End Verification Suite.
Verifies:
- Dark default (`#000000` / `#050505` / `#0A0A0A`) & Light Mode toggle theme styling
- Every sidebar navigation tab rendering without uncaught JS errors
- Real project creation -> persistence across browser reload -> DB check
- Real Mode 3 web scan launch -> Live Scanner log streaming -> Restart button
- Real finding triage status change -> DB persistence
- Real HTML report download via UI button
- Tool Help terminal inspection, Burp Suite enable/disable toggle, Tool Manager filters, Settings backup
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _UiLabHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/robots.txt":
            body = b"User-agent: *\nDisallow: /admin-console\n"
            ctype = "text/plain"
        elif self.path == "/openapi.json":
            body = json.dumps({
                "openapi": "3.0.1",
                "info": {"title": "Lab API", "version": "1.0.0"},
                "paths": {"/api/users": {"get": {"summary": "List users"}}},
            }).encode("utf-8")
            ctype = "application/json"
        else:
            body = b"<html><head><title>CyberReconix UI Lab</title></head><body><h1>Lab App</h1></body></html>"
            ctype = "text/html"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        return


def _launch_browser(p):
    for kwargs in (
        {"channel": "msedge", "headless": True},
        {"headless": True},
    ):
        try:
            return p.chromium.launch(**kwargs)
        except Exception:
            continue
    return None


@pytest.mark.ui
def test_ui_end_to_end_pitch_black_and_real_backend_flows(tmp_path):
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        pytest.skip("playwright package not installed in this Python environment.")

    lab_server = HTTPServer(("127.0.0.1", 0), _UiLabHandler)
    lab_port = lab_server.server_address[1]
    threading.Thread(target=lab_server.serve_forever, daemon=True).start()

    app_port = _free_port()
    data_dir = tmp_path / "ui_e2e_data"
    env = os.environ.copy()
    env["CYBERRECONIX_DATA_DIR"] = str(data_dir)
    env["PYTHONPATH"] = str(REPO_ROOT)

    start = subprocess.run(
        [sys.executable, str(REPO_ROOT / "cyberreconix.py"), "--start", "--daemon", "--host", "127.0.0.1", "--port", str(app_port)],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        timeout=35,
    )
    assert start.returncode == 0, f"Failed to start UI test daemon: {start.stdout} {start.stderr}"

    try:
        ready = False
        for _ in range(90):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{app_port}/api/health", timeout=2) as r:
                    if r.status == 200:
                        ready = True
                        break
            except Exception:
                time.sleep(0.35)
        assert ready, "CyberReconix server failed to become healthy for UI E2E test"

        base_url = f"http://127.0.0.1:{app_port}"

        with sync_playwright() as p:
            browser = _launch_browser(p)
            if browser is None:
                pytest.skip("Headless Edge/Chromium browser binary unavailable in this OS environment.")

            context = browser.new_context(viewport={"width": 1440, "height": 900}, accept_downloads=True)
            page = context.new_page()
            page_errors = []
            page.on("pageerror", lambda exc: page_errors.append(str(exc)))

            # 1. Verify Dark default (#000000) & Light Mode switch persistence + zero stale 'pitch' strings
            page.goto(base_url, wait_until="domcontentloaded")
            page.wait_for_selector("aside", timeout=20000)
            page.wait_for_timeout(400)
            colors = page.evaluate("""() => {
                const bodyBg = getComputedStyle(document.body).backgroundColor;
                const asideBg = getComputedStyle(document.querySelector('aside')).backgroundColor;
                const hasPitch = document.body.innerText.toLowerCase().includes('pitch');
                return { bodyBg, asideBg, hasPitch };
            }""")
            assert colors["bodyBg"] == "rgb(0, 0, 0)", f"Expected #000000 body background, got {colors['bodyBg']}"
            assert colors["asideBg"] == "rgb(5, 5, 5)", f"Expected #050505 sidebar background, got {colors['asideBg']}"
            assert colors["hasPitch"] is False, "Found stale 'pitch' UI text"

            # Verify Light Mode toggle switches theme cleanly and persists across reload, then restore Dark
            page.get_by_role("button", name="Toggle theme").click()
            page.wait_for_timeout(200)
            light_bg = page.evaluate("() => getComputedStyle(document.body).backgroundColor")
            assert light_bg == "rgb(248, 250, 252)", f"Expected light mode background, got {light_bg}"
            page.reload(wait_until="domcontentloaded")
            page.wait_for_selector("aside", timeout=20000)
            assert page.evaluate("() => document.documentElement.classList.contains('theme-light')") is True
            page.get_by_role("button", name="Toggle theme").click()
            page.wait_for_timeout(150)

            for nav_label in [
                "Dashboard", "Projects", "Network Assessment", "Web Assessment", "API Assessment",
                "Red Team Recon", "Cloud Assessment", "Brute Force", "Burp Suite",
                "Vulnerabilities", "Evidence", "Reports", "Tool Manager",
                "Tool Help & Docs", "AI Assistant", "Settings", "Live Scanner",
            ]:
                page.get_by_role("button", name=nav_label, exact=False).first.click()
                page.wait_for_timeout(120)

            # 2. Real UI Project creation -> DB persistence after reload
            page.get_by_role("button", name="Projects", exact=False).first.click()
            page.get_by_role("button", name="New Project").click()
            page.get_by_placeholder("e.g. Internal Lab VAPT").fill("UI E2E Verified Project")
            page.get_by_placeholder("Authorized assessment scope description").fill("Local Playwright verification")
            ip_ta = page.locator("xpath=//label[contains(., 'Authorized IPs')]/following-sibling::textarea")
            ip_ta.fill("127.0.0.1")
            dom_ta = page.locator("xpath=//label[contains(., 'Authorized Domains')]/following-sibling::textarea")
            dom_ta.fill("127.0.0.1\nlocalhost")
            page.get_by_role("button", name="Create Project", exact=True).click()
            page.wait_for_selector("text=Project created with isolated authorization scope.")

            page.reload(wait_until="domcontentloaded")
            page.wait_for_selector("aside", timeout=20000)
            page.get_by_role("button", name="Projects", exact=False).first.click()
            page.get_by_text("UI E2E Verified Project").first.click()

            with urllib.request.urlopen(f"{base_url}/api/projects", timeout=5) as pr:
                projects = json.loads(pr.read().decode("utf-8"))
            created_proj = next((x for x in projects if x["name"] == "UI E2E Verified Project"), None)
            assert created_proj is not None, "Created UI project missing from backend DB"
            proj_id = created_proj["id"]

            # 3. Launch Mode 3 scan against local lab server -> Live Scanner -> Restart
            page.get_by_role("button", name="Web Assessment", exact=False).first.click()
            url_box = page.locator("textarea").first
            url_box.fill(f"http://127.0.0.1:{lab_port}")
            # Keep Stage 1/Web Config + Directory Discovery fast for E2E by toggling external slow CLI steps off
            for cb_text in ["Stage 2: Nuclei safe tags", "Stage 4: Katana Web/JS crawl", "Stage 5: OFFAT OpenAPI spec check", "Include DNS/TLS posture"]:
                cb = page.locator(f"label:has-text('{cb_text}') input[type='checkbox']")
                if cb.is_checked():
                    cb.uncheck()
            page.get_by_role("button", name="Start Web Assessment").click()

            page.wait_for_selector("text=Live Scanner")
            # Wait up to 45s for the task to complete cleanly on loopback
            page.wait_for_selector("button:has-text('Restart')", timeout=45000)
            page.locator("button:has-text('Restart')").first.click()
            page.wait_for_timeout(1500)

            with urllib.request.urlopen(f"{base_url}/api/tasks?project_id={proj_id}", timeout=5) as tr:
                tasks_after_restart = json.loads(tr.read().decode("utf-8"))
            assert len(tasks_after_restart) >= 2, "Expected Restart button to enqueue a second task"

            # Wait for restarted task to also wrap up cleanly before triage/report
            deadline = time.time() + 30
            while time.time() < deadline:
                with urllib.request.urlopen(f"{base_url}/api/tasks?project_id={proj_id}", timeout=5) as tr:
                    ts = json.loads(tr.read().decode("utf-8"))
                if all(t["status"] in ("completed", "failed", "cancelled") for t in ts):
                    break
                time.sleep(0.5)

            # 4. Vulnerabilities triage update -> verify persisted in DB
            page.get_by_role("button", name="Vulnerabilities", exact=False).first.click()
            page.wait_for_selector("tbody tr:not(:has-text('No findings match'))", timeout=15000)
            first_row = page.locator("tbody tr:not(:has-text('No findings match'))").first
            first_row.click()
            status_sel = page.locator("xpath=//label[normalize-space()='Status']/following-sibling::select")
            status_sel.select_option("confirmed")
            page.wait_for_timeout(600)

            with urllib.request.urlopen(f"{base_url}/api/findings?project_id={proj_id}", timeout=5) as fr:
                f_list = json.loads(fr.read().decode("utf-8"))
            assert any(f["verification_status"] == "confirmed" for f in f_list), "Finding status change did not persist in DB"

            # 5. Download HTML Report via Reports page
            page.get_by_role("button", name="Reports", exact=False).first.click()
            page.wait_for_selector("a:has-text('Export html')")
            with page.expect_download(timeout=15000) as dl_info:
                page.get_by_role("link", name="Export html", exact=False).click()
            download = dl_info.value
            dl_path = tmp_path / download.suggested_filename
            download.save_as(str(dl_path))
            assert dl_path.is_file() and dl_path.stat().st_size > 1000
            assert "UI E2E Verified Project" in dl_path.read_text(encoding="utf-8", errors="ignore")

            # 6. Tool Help, Burp Toggle, Tool Manager Filter, and Settings Backup
            page.get_by_role("button", name="Tool Help & Docs", exact=False).first.click()
            page.wait_for_selector("text=Tool Help & Documentation Terminal")

            page.get_by_role("button", name="Burp Suite", exact=False).first.click()
            toggle_btn = page.locator("main button:has-text('Burp ')").first
            toggle_btn.click()
            page.wait_for_selector("text=Burp Suite Integration")
            # Restore disabled state cleanly
            page.locator("main button:has-text('Burp ')").first.click()

            page.get_by_role("button", name="Tool Manager", exact=False).first.click()
            page.get_by_placeholder("Search tools by name or purpose...").fill("nmap")
            page.wait_for_selector("text=nmap")

            page.get_by_role("button", name="Settings", exact=False).first.click()
            page.get_by_role("button", name="Create Backup").click()
            page.wait_for_selector("text=Backup created:")

            assert page_errors == [], f"Uncaught browser JS errors occurred: {page_errors}"
            browser.close()
    finally:
        subprocess.run(
            [sys.executable, str(REPO_ROOT / "cyberreconix.py"), "--stop"],
            cwd=str(tmp_path),
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        lab_server.shutdown()
        lab_server.server_close()
