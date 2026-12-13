# Testing & QA Verification Guide

CyberReconix includes an automated `pytest` suite covering unit checks, local loopback lab integration (never external/public targets), CLI & packaging modes, and optional live Docker/UI checks.

## Test Runners

| Scope | Windows Command | Kali WSL Command |
| --- | --- | --- |
| **Full Regression Suite + Report** | `.\.venv\Scripts\python.exe scripts\run_tests.py all` | `.venv_wsl/bin/python scripts/run_tests.py all` |
| **Separate Runner Suites** | `.\.venv\Scripts\python.exe scripts\run_tests.py <unit\|integration\|cli\|packaging\|docker\|ui>` | Same with `.venv_wsl/bin/python` |
| **Pytest Direct (All Collected)** | `.\.venv\Scripts\python.exe -m pytest -v backend\tests` | `PYTHONPATH=backend:. .venv_wsl/bin/python -m pytest -v backend/tests` |
| **Unit: Validators & Scope** | `.\.venv\Scripts\python.exe -m pytest -v backend\tests\test_validators.py backend\tests\test_scope_and_rate.py backend\tests\test_task_engine.py` | Same with `.venv_wsl/bin/python` |
| **Scanners, Severity & Checklist** | `.\.venv\Scripts\python.exe -m pytest -v backend\tests\test_adapters.py backend\tests\test_cyberreconix_modules.py` | Same with `.venv_wsl/bin/python` |
| **Tool Help, Burp & Advanced Suite** | `.\.venv\Scripts\python.exe -m pytest -v backend\tests\test_advanced_tools_and_burp.py` | Same with `.venv_wsl/bin/python` |
| **Findings, Reports & Redaction** | `.\.venv\Scripts\python.exe -m pytest -v backend\tests\test_findings_reports.py` | Same with `.venv_wsl/bin/python` |
| **CLI, Updater & Direct Python** | `.\.venv\Scripts\python.exe -m pytest -v backend\tests\test_cli_and_modes.py` | Same with `.venv_wsl/bin/python` |
| **Integration Lab (+ Real Nmap when installed)** | `.\.venv\Scripts\python.exe -m pytest -v backend\tests\test_integration_lab.py` | Same with `.venv_wsl/bin/python` |
| **Frontend Production Build** | `cd frontend; npm.cmd run build` | N/A (served via built `frontend/dist` or Docker) |
| **Docker Stack Health & CLI** | `docker compose ps; docker compose exec -T backend python -m cyberreconix --check-tool-status` | Same inside WSL2 with Docker Desktop running |

## Automated Test Matrix

| Suite File | Key Validated Behaviors |
| --- | --- |
| `test_validators.py` | IPv4/IPv6 validation, CIDR normalization, pipe & CSV port enumeration parsing, URL normalization |
| `test_scope_and_rate.py` | Scope allow/exclude enforcement, testing windows, per-host rate governor spacing |
| `test_task_engine.py` | Bounded queue execution, per-task cancellation, emergency stop, stale shutdown recovery |
| `test_adapters.py` | Conservative Nmap Profiles A & B command builders/XML parser, safe Nuclei allowlist/JSONL parser, PathPlunderer v4.3 (`dir` mode only) & EndpointGalaxy v4.2.0 adapters, Trivy parser, ToolManager & 69 wordlists |
| `test_cyberreconix_modules.py` | Deterministic severity & OWASP/CWE mapping (with AI disabled), non-standard-port network protocol checks (SSH/SMB/LDAP/FTP/SNMP/NFS/TLS/DNS/HTTP), PathPlunderer + Gobuster/Feroxbuster fallback, Red Team 9-stage checklist & approval gates, AI config & chatbot error safety |
| `test_advanced_tools_and_burp.py` | 36-tool Help catalog & subcommands (`cache`/`refresh`), ASCII-banner version extraction, tool enable/disable toggles, Burp Suite proxy forwarding + Pro REST `v0.1` issue sync + deduplication, OWASP OFFAT static/source/live CLI audit, Wapiti safe/intrusive module guards + live JSON execution, Katana origin-locked crawler, additional parsers (`httpx`, `WhatWeb`, `Nikto`, `sslscan`, `testssl.sh`, `ssh-audit`, `dnsx`, `Subfinder`), 20 non-standard protocol socket probes (`SSH`, `FTP`, `LDAP`, `SMB2`, `SNMP`, `RDP NLA`, `Telnet`, `VNC`, `MySQL`, `PostgreSQL`, `MSSQL`, `Redis`, `Memcached`, `MongoDB`, `SMTP`, `IMAP/POP3`, `MQTT`, `AMQP`, `SIP`, `Docker HTTP`), All-Port Web Detection table filters + manual `/verify-web` + report export, Gobuster/Feroxbuster fallback |
| `test_findings_reports.py` | Finding deduplication, status lifecycle, HTML/DOCX/PDF report exports with secret redaction |
| `test_cli_and_modes.py` | `--version`, `--help`, invalid args exit code 2, read-only `--check-tool-status` (`--strict` exit code 10), `--doctor`, `--backup` / `--restore`, `update_tools` preserving PathPlunderer & EndpointGalaxy, mocked GitHub `--update` + temporary git bare-remote tag upgrade (`v1.0.0` → `v9.9.0`) + dirty-tree & downgrade guards, `--stop` safety isolation, `POST /api/tasks/{id}/restart`, moderate concurrent scan workload, `cyberreconix.py` & `-m cyberreconix` outside repo root |
| `test_packaging_equivalence.py` | Multi-mode installation equivalence verifying Direct Python, `python setup.py install`, `pip install .`, and `pip install -e .` inside clean isolated virtual environments run from external working directories |
| `test_docker_stack.py` | Live Docker Compose healthchecks across 8 containers, `/api/docker/logs`, individual worker restart & recovery (`/api/docker/restart`), raw SYN Nmap & Katana container execution, and PostgreSQL persistence across `docker compose down` + `up` |
| `test_ui_e2e.py` | Headless Edge Playwright E2E suite verifying pitch-black `#000000` / `#050505` CSS, 16-tab navigation, DB project persistence across reload, Mode 3 launch -> Live Scanner -> Restart button, Vulnerabilities status triage persistence, HTML report download, Tool Help terminal, Burp toggle, Tool Manager search, and Settings backup |
| `test_integration_lab.py` | Localhost-only `127.0.0.1` vulnerable HTTP server, Mode 3 & Mode 2 pipeline, cloud review queue & approval, project/scan HTML/DOCX/PDF export, unreachable Ollama handling, OpenRouter disclosure guard, SSE live stream, Brute Force credential-attack disablement verification, and `test_real_nmap_loopback_integration` (`nmap` TCP + `-sV -sC` against loopback when `nmap` binary is installed) |

See [TEST_REPORT.md](TEST_REPORT.md) for the generated evidence-backed per-test execution matrix (`PASS`, `FAIL`, `SKIP`) across suites.

> [!NOTE]
> Platform note: Environment-gated suites explicitly report `SKIPPED` when a host lacks a specific runtime (`nmap` native binary on Windows, Docker daemon inside Kali WSL without Docker Desktop WSL integration, or headless Edge/Chromium on CLI-only Linux), rather than fabricating fake passes.
