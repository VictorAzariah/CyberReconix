# Testing & QA Verification Guide (`v2.0.0`)

CyberReconix includes an automated `pytest` + Playwright suite covering unit logic, loopback multi-service lab integration, unified CLI workflows, multi-mode packaging equivalence, live Docker Compose clusters, and browser E2E testing.

## Test Runners

| Scope | Windows Command | Kali WSL Command |
| --- | --- | --- |
| **Full Regression Suite + Report** | `.\.venv\Scripts\python.exe scripts\run_tests.py all` | `.venv_wsl/bin/python scripts/run_tests.py all` |
| **Unit Tests (incl. v2.0 Features)** | `.\.venv\Scripts\python.exe scripts\run_tests.py unit` | Same with `.venv_wsl/bin/python` |
| **Integration Lab (+ Real Kali Nmap)** | `.\.venv\Scripts\python.exe scripts\run_tests.py integration` | Same with `.venv_wsl/bin/python` |
| **CLI, Updater & Concurrency** | `.\.venv\Scripts\python.exe scripts\run_tests.py cli` | Same with `.venv_wsl/bin/python` |
| **Packaging Modes Equivalence** | `.\.venv\Scripts\python.exe scripts\run_tests.py packaging` | Same with `.venv_wsl/bin/python` |
| **Docker Compose Cluster** | `.\.venv\Scripts\python.exe scripts\run_tests.py docker` | Requires Docker Desktop WSL integration |
| **Playwright UI E2E (Dark + Light)** | `.\.venv\Scripts\python.exe scripts\run_tests.py ui` | Requires headless Chromium/Edge |

## Automated Test Matrix

| Suite File | Key Validated Behaviors |
| --- | --- |
| `test_validators.py` | IPv4/IPv6 validation, CIDR normalization, pipe/CSV port parsing, URL normalization |
| `test_scope_and_rate.py` | Scope allow/exclude enforcement, testing windows, HostRateGovernor spacing |
| `test_task_engine.py` | Bounded queue execution, per-task cancellation, emergency stop, stale recovery |
| `test_adapters.py` | Conservative Nmap Profiles A/B, safe Nuclei, PathPlunderer v4.3 & EndpointGalaxy v4.3.0, Trivy parser, 74 wordlists |
| `test_cyberreconix_modules.py` | Deterministic severity/OWASP mapping (no AI), non-standard protocol probes, PathPlunderer + fallbacks, Red Team 9-stage gates |
| `test_advanced_tools_and_burp.py` | 41-tool Help catalog/subcommands/toggles, Burp proxy/REST sync, OFFAT, Wapiti, Katana, httpx/WhatWeb/Nikto/TLS/SSH/DNS parsers, 20+ network socket probes, All-Port web verification |
| `test_v2_features.py` | Risk-based (`LOW`/`MEDIUM`/`HIGH`) command differentiation & High-risk guard, JS/TS analyzer + entropy secret classification + source maps, API Assessment (OpenAPI/Postman/WSDL + dual-token BOLA + Kiterunner fallback), SQLMap + Ghauri fallback & destructive flag blocking, BloodHound ZIP/JSON import, WPScan vault key redaction, CVE Version Intelligence + backport confidence + cache, Burp capabilities & HTTP history, Local AI Only cloud blocking + live Ollama inference, Historical Scan Diff, Schedules, 20-field module-scoped reports |
| `test_findings_reports.py` | Finding deduplication, status lifecycle, HTML/DOCX/PDF report generation & secret scrubbing |
| `test_cli_and_modes.py` | `--version`, `--help`, invalid arg exit codes, read-only `--check-tool-status`, `--doctor`, `--backup`/`--restore`, `--update` guards, `--stop` safety, individual task restart |
| `test_packaging_equivalence.py` | Multi-mode equivalence: Direct Python, `setup.py install`, `pip install .`, `pip install -e .` outside repo root |
| `test_docker_stack.py` | Live 8-container Docker Compose healthchecks, worker logs/restart, raw SYN Nmap & Katana execution, PostgreSQL volume persistence |
| `test_ui_e2e.py` | Playwright Edge E2E verifying Dark default (`#000000`), Light Mode toggle persistence, 17-tab navigation (incl. `API Assessment`), DB project persistence, Mode 3 launch -> Live Scanner -> Restart, triage persistence, HTML report download, Tool Help, Burp toggle, Tool Manager, and Settings backup |
| `test_integration_lab.py` | Loopback `127.0.0.1` vulnerable server E2E + `test_real_nmap_loopback_integration` (`nmap` real scan on Kali WSL) |

See [TEST_REPORT.md](TEST_REPORT.md) for the observed per-test execution matrix (`PASS`, `FAIL`, `SKIP`).
