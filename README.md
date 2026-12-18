# FlawHawk v2.1.0

**Automated Vulnerability Assessment — Find the Flaw. Prove the Risk.**

FlawHawk (`v2.1.0`) is a self-hosted automated attack-surface discovery, web/API/network/cloud vulnerability assessment, and evidence-backed VAPT reporting platform. Built across **Windows**, **Kali Linux / WSL2**, and **Docker Compose**, it pairs conservative scope enforcement, rate governance, and deterministic vulnerability analysis with built-in local AI inference (`qwen3.5:2b` via Ollama).

> [!IMPORTANT]
> FlawHawk enforces strict scope allowlists, exclusions, testing windows, rate governance, and safety guardrails before every tool invocation. Destructive SQLMap options (`--dump`, `--os-shell`), DoS/exploit Nuclei tags, automated credential brute-forcing (`Hydra`, `Medusa`), raw multi-wordlist HTTP POST Intruder/attack-payload spraying, and unsolicited third-party crawling remain disabled.

## What's New in v2.1.0

- **Complete FlawHawk Brand & CLI Identity (`flawhawk`)**: Unified **FlawHawk** branding, perched-hawk SVG emblem, colorful CLI ASCII art banner, updated `setup.py` / `pyproject.toml` / Docker assets (`flawhawk-*`), and automatic `frontend/dist` build support on `python setup.py install` / `pip install .`.
- **Inbuilt Docker Ollama & `qwen3.5:2b` Local Inference**: `docker compose up -d --build` automatically provisions `flawhawk-ollama` (mapped to `127.0.0.1:11435` to avoid colliding with host `11434`) plus `ollama-init` to pre-pull `qwen3.5:2b` into `ollama_data` with `Local AI Only` privacy mode active by default.
- **Nmap (`-oN`/`-oX`/`-oG`) & Nessus (`.csv`/`.nessus`) Import Follow-Up**: New Network Assessment sub-tab + `/api/scans/import/{preview,launch}` endpoints filter imported hosts against project scope, import existing findings, detect non-standard web ports, and execute follow-up Nuclei, PathPlunderer, Katana, and 25+ protocol checks.
- **Specific CVE Testing (`Nuclei -id CVE-YYYY-NNNN`) & Ready-Made Command Presets**: Run targeted CVE verification across Mode 1, Mode 2, Deep Network Audit, and Import Follow-up, plus one-click **Light / Normal / Aggressive / `--wayback` / `cve_lookup`** presets with validated optional flags (`GET /api/tools/presets`).
- **Expanded API & Cloud Integrations (`routes.kite`, `Schemathesis`, `Pynt`, `Arjun`, `gcloud`)**: Bundled `wordlists/kiterunner/routes.kite` and `routes-small.kite` (**76 total wordlists**), SHA-256 verified Kiterunner `v1.0.2`, `Schemathesis` OpenAPI auditing, isolated `pyntcli` CLI support (`.venv_pynt` / `/opt/pynt-venv`), `Arjun`, and opt-in `gcloud storage` report export/fetch (`44` registered tools).
- **Bug & Reliability Fixes**:
  - Replaced `psycopg` empty-`project_id` HTTP `500` errors across all scan endpoints with clear HTTP `400` project validation (`_require_valid_project`).
  - Always report open TCP Telnet listeners (`CWE-319`), even when no banner bytes are returned (`probe_telnet_banner`).
  - Fixed Windows `setup.py install` web UI `404` and fixed Windows CP1252 `UnicodeEncodeError` in bundled **PathPlunderer** directory discovery (`path_discovery.py`).

## Three Verified Installation Modes

### 1. Docker Compose (Recommended)
```powershell
git clone https://github.com/VictorAzariah/FlawHawk.git flawhawk
cd flawhawk
docker compose up -d --build
# Open http://127.0.0.1:3000
```
Includes 9 persistent containers (`postgres`, `redis`, `backend`, `frontend`, `worker-orchestrator`, `worker-network` with `CAP_NET_RAW`/`CAP_NET_ADMIN`, `worker-web`, `worker-cloud`, `ollama` on `127.0.0.1:11435`) plus `ollama-init` to pre-pull `qwen3.5:2b`.

### 2. Direct Python Execution
```powershell
.\scripts\install_windows.ps1
.\.venv\Scripts\python.exe flawhawk.py --open-browser
# Or: .\.venv\Scripts\python.exe -m flawhawk --open-browser
# Open http://127.0.0.1:8742
```

### 3. `pip` / `setup.py` Package Install
```powershell
python -m pip install -r requirements.txt
python -m pip install . --no-build-isolation
flawhawk --doctor
flawhawk --start --open-browser
```

## Interface Preview

| Overview Dashboard (Dark Default) | High-Contrast Light Mode |
| --- | --- |
| ![Overview](docs/screenshots/overview.png) | ![Light Mode](docs/screenshots/light-mode.png) |

| Network Import (`-oN` / `.csv`) & Specific CVE | Web Assessment & Command Presets |
| --- | --- |
| ![Network Import](docs/screenshots/network-import.png) | ![Web Assessment](docs/screenshots/new-scan.png) |

| Dedicated API Security (`routes.kite` / Schemathesis / Pynt) | Reports & `gcloud` GCS Export |
| --- | --- |
| ![API Assessment](docs/screenshots/api-assessment.png) | ![Reports](docs/screenshots/reports.png) |

| Tool Manager (44 Tools) & Docker Cluster | AI Assistant (`qwen3.5:2b` Local Mode) |
| --- | --- |
| ![Tool Manager](docs/screenshots/tool-manager.png) | ![AI Assistant](docs/screenshots/ai-assistant.png) |

| Evidence & Artifacts | Settings, Backups & Updater |
| --- | --- |
| ![Evidence](docs/screenshots/evidence.png) | ![Settings](docs/screenshots/settings.png) |

## Quick Lifecycle & Backup Commands

```powershell
flawhawk --version
flawhawk --doctor
flawhawk --check-tool-status
flawhawk --backup --label pre_upgrade
flawhawk --restore <archive.zip> --yes
flawhawk --update
flawhawk --update-tools
```

## Documentation

- [Installation Guide](INSTALLATION.md)
- [Docker Setup](DOCKER_SETUP.md) | [Direct Python](PYTHON_INSTALLATION.md) | [`setup.py` & `pip`](SETUP_PY_INSTALLATION.md) | [Kali WSL Setup](KALI_WSL_SETUP.md)
- [Architecture Overview](ARCHITECTURE.md) | [CLI Reference](CLI_REFERENCE.md) | [Update & Backup Guide](UPDATE_GUIDE.md)
- [Web Assessment](WEB_ASSESSMENT.md) | [API Assessment](API_ASSESSMENT.md) | [Network Assessment](NETWORK_ASSESSMENT.md)
- [Tool Inventory](TOOL_INVENTORY.md) | [Tool Integrations](TOOL_INTEGRATIONS.md) | [AI Privacy & Local Inference](AI_PRIVACY.md) | [Reporting Guide](REPORTING.md)
- [Testing Guide](TESTING.md) | [Test Matrix Report](TEST_REPORT.md) | [Troubleshooting](TROUBLESHOOTING.md) | [Security Policy](SECURITY.md) | [Third-Party Licenses](THIRD_PARTY_LICENSES.md)
