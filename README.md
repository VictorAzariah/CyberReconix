<div align="center">
  <img src="docs/branding/flawhawk-banner.png" alt="FlawHawk — Automated Vulnerability Assessment" width="100%" />

  <br/><br/>

  <img src="https://img.shields.io/badge/version-2.1.1-06B6D4?style=for-the-badge" alt="Version v2.1.1" />
  <img src="https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.11+" />
  <img src="https://img.shields.io/badge/Docker-Compose%209%20Containers-2496ED?style=for-the-badge&logo=docker&logoColor=white" alt="Docker Compose" />
  <img src="https://img.shields.io/badge/Tools-44%20Integrated-22C55E?style=for-the-badge" alt="44 Integrated Tools" />
  <img src="https://img.shields.io/badge/Wordlists-76%20Bundled-F59E0B?style=for-the-badge" alt="76 Wordlists" />
  <img src="https://img.shields.io/badge/Local%20AI-qwen3.5%3A2b-A855F7?style=for-the-badge" alt="Local AI qwen3.5:2b" />
  <img src="https://img.shields.io/badge/License-MIT-E4E4E7?style=for-the-badge" alt="MIT License" />

  <h3>Automated Attack-Surface Discovery &amp; Security Assessment Platform</h3>
  <p><strong>Find the Flaw. Prove the Risk.</strong> — Built for Windows, Kali Linux / WSL2, and Docker Compose.</p>
</div>

<p>
  <img src="docs/branding/flawhawk-logo.svg" alt="FlawHawk Emblem" width="84" align="left" hspace="14" />
  <strong>FlawHawk</strong> (<code>v2.1.1</code>) unifies <strong>44 offensive security tools</strong>, <strong>76 bundled wordlists</strong>, non-destructive protocol probing across <strong>30+ network services</strong>, intelligent web &amp; API vulnerability scanning, and evidence-backed VAPT reporting inside a single scope-locked, pitch-black security operations workspace. It operates deterministically without external cloud dependencies and includes built-in local AI inference via <strong>Ollama (<code>qwen3.5:2b</code>)</strong>.
</p>
<br clear="left"/>

> [!IMPORTANT]
> FlawHawk enforces strict project scope allowlists, exclusions, permitted testing windows, per-host rate limits, and safety guardrails before every tool execution. Destructive SQLMap options (`--dump`, `--os-shell`), DoS/exploit Nuclei tags, automated credential brute-forcing (`Hydra`, `Medusa`), raw multi-wordlist HTTP POST Intruder spraying, and out-of-scope third-party crawling remain disabled.

---

## Why FlawHawk — Flagship Capabilities

- **Brand-First Pitch-Black & High-Contrast Light UI**: Crisp Obsidian & Electric Cyan cybersecurity identity across Web UI, favicon, HTML/DOCX/PDF report covers, and colorful CLI ASCII telemetry — toggleable anytime between Pitch-Black (`#000000`) and Light Mode.
- **Strict Scope & Safety Governance Engine**: Explicit IP/CIDR/domain allowlists, exclusions, active testing hours, per-host request-rate governors, Global Pause/Resume/Emergency Stop, per-task stop/restart, and full command audit logs.
- **44 Integrated Security Tools & 76 Bundled Wordlists**:
  - **Bundled Internal Modules & Wordlists**: Built-in **PathPlunderer v4.3** (`74` wordlists including `common.txt`), **EndpointGalaxy v4.3.0**, and **Kiterunner** `routes.kite` + `routes-small.kite` (`wordlists/kiterunner/`).
  - **Network, Protocol & AD Stack**: `Nmap`, `NetExec`, `Enum4linux-ng`, `smbclient`, `rpcclient`, `ldapsearch`, `snmpwalk`, `showmount`, `rpcinfo`, `ssh-audit`, `testssl.sh`, `sslscan`, and `BloodHound` / `bloodhound-python` — plus FlawHawk's **30+ protocol** non-destructive analyzer (including silent Telnet `CWE-319` detection).
  - **Web, Crawling, JS/TS & SQLi**: `Nuclei`, `httpx`, `Katana`, `OWASP OFFAT`, `Wapiti`, `SQLMap` + `Ghauri` compatibility fallback, `WPScan` (OS-vaulted API key), `Nikto`, `WhatWeb`, `Gobuster`, `Feroxbuster`, `OWASP ZAP`, optional **Burp Suite** proxy/REST bridge (Community & Pro edition-aware), and FlawHawk's **JS/TS Shannon-entropy secret & route analyzer**.
  - **Dedicated API, Recon & Cloud Stack**: `Kiterunner` (`v1.0.2`), `Schemathesis`, `Arjun`, `Pynt` (isolated `.venv_pynt` / `/opt/pynt-venv`), `Subfinder`, `dnsx`, `Amass`, `CloudEnum`, `LazyS3`, `Trivy`, and opt-in `gcloud storage` report export/fetch.
- **All-Port Web Detection & Automated 6-Stage Web Pipeline**: Probes every discovered open TCP port (beyond `80`/`443`/`8080`/`8443`) to catch HTTP/HTTPS services on non-standard ports, feeding verified web apps automatically into `httpx` -> `Nuclei` -> `PathPlunderer` -> `Katana` -> `Wapiti` -> `SQLi`.
- **Nmap (`-oN`/`-oX`/`-oG`) & Nessus (`.csv`/`.nessus`) Import Follow-Up**: Upload prior scan artifacts, validate scope before ingesting, automatically probe non-standard web ports, and launch follow-up Nuclei, directory discovery, CVE verification, and service checks.
- **Targeted Specific CVE Testing (`Nuclei -id CVE-...`) & Ready-Made Presets**: Validate strict `CVE-YYYY-NNNN` targets inside Network Assessment Modes 1/2/3/Import, paired with one-click **Light / Normal / Aggressive / `--wayback` / `cve_lookup`** presets, custom validated flags, and live `? Tool Help` CLI inspection.
- **Version-to-CVE Intelligence**: Correlates discovered Nmap/Nuclei software banners & CPEs against CVE feeds and distro backport awareness (`Ubuntu`, `Debian`, `RHEL/Alma`, `Alpine`) with calibrated confidence scoring.
- **Privacy-First Built-In Local AI (`qwen3.5:2b`)**: Docker Compose provisions `flawhawk-ollama` (`127.0.0.1:11435`) and pre-pulls `qwen3.5:2b` automatically with **Local AI Only** privacy lock and secret vault scrubbing enabled — while still supporting custom Ollama endpoints, OpenRouter, or completely AI-free deterministic operation.
- **20-Field Evidence Reports & Cloud Export**: Generate unified or module-filtered `.html`, `.docx`, and `.pdf` reports with reproduced commands, evidence snippets, endpoint screenshots, historical diff views, and optional `gcloud storage` sync.

---

## What's New in v2.1.1

- **Official FlawHawk Visual Identity**: Introduced custom SVG/PNG cybersecurity hawk crest, widescreen GitHub hero banner (`docs/branding/flawhawk-banner.png`), 2:1 GitHub social preview card (`docs/branding/flawhawk-social-preview.png` — uploadable under GitHub **Settings -> Social preview**), multi-resolution SVG/PNG favicons, Overview hero lockup, and upgraded HTML report emblems.
- **Light Mode Sidebar & Theme Contrast Fix**: Updated `<FlawHawkLogo />` with an always-crisp self-contained dark obsidian crest and electric cyan reticle framing so the white hawk mark remains razor-sharp in both Pitch-Black Mode and Light Mode.
- **README Showcase & Unified `v2.1.1` Packaging**: Synchronized `v2.1.1` across `flawhawk`, FastAPI backend, React frontend, `setup.py`, `pyproject.toml`, Docker Compose stack, and regression verification suite.

> Prior `v2.1.0` milestones: inbuilt Docker Ollama + `qwen3.5:2b` auto-pull on `127.0.0.1:11435`, Nmap/Nessus import follow-up, Specific CVE Nuclei `-id` verification, Ready-Made command presets, bundled `routes.kite`, `Schemathesis`, `Pynt`, `Arjun`, `gcloud storage` export, Telnet silent-port detection, HTTP `400` invalid `project_id` handling, and Windows `setup.py` / UTF-8 PathPlunderer fixes. See [CHANGELOG.md](CHANGELOG.md).

---

## Three Verified Installation Modes

### 1. Docker Compose (Recommended — 9 Containers + Pre-Pulled `qwen3.5:2b`)
```powershell
git clone https://github.com/VictorAzariah/FlawHawk.git flawhawk
cd flawhawk
docker compose up -d --build
# Open http://127.0.0.1:3000
```
Includes persistent containers: `postgres`, `redis`, `backend`, `frontend`, `worker-orchestrator`, `worker-network` (`CAP_NET_RAW`/`CAP_NET_ADMIN`), `worker-web`, `worker-cloud`, and `ollama` (`127.0.0.1:11435`), plus one-shot `ollama-init` to pre-pull `qwen3.5:2b` into `ollama_data`.

### 2. Direct Python Execution
```powershell
.\scripts\install_windows.ps1
.\.venv\Scripts\python.exe flawhawk.py --open-browser
# Or: .\.venv\Scripts\python.exe -m flawhawk --open-browser
# Open http://127.0.0.1:8742
```

### 3. `setup.py` / `pip` Package Install
```powershell
python -m pip install -r requirements.txt
python -m pip install . --no-build-isolation
flawhawk --doctor
flawhawk --start --open-browser
```

---

## Interface Preview

| Overview Dashboard (Pitch-Black Default) | High-Contrast Light Mode |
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

---

## Quick Lifecycle, Update & Verification Commands

```powershell
flawhawk --version
flawhawk --doctor
flawhawk --check-tool-status
flawhawk --backup --label pre_upgrade
flawhawk --restore <archive.zip> --yes
flawhawk --update
flawhawk --update-tools
.\.venv\Scripts\python.exe scripts/run_tests.py all
```

---

## Documentation

- [Installation Guide](INSTALLATION.md) | [Changelog](CHANGELOG.md)
- [Docker Setup](DOCKER_SETUP.md) | [Direct Python](PYTHON_INSTALLATION.md) | [`setup.py` & `pip`](SETUP_PY_INSTALLATION.md) | [Kali WSL Setup](KALI_WSL_SETUP.md)
- [Architecture Overview](ARCHITECTURE.md) | [CLI Reference](CLI_REFERENCE.md) | [Update & Backup Guide](UPDATE_GUIDE.md)
- [Web Assessment](WEB_ASSESSMENT.md) | [API Assessment](API_ASSESSMENT.md) | [Network Assessment](NETWORK_ASSESSMENT.md)
- [Tool Inventory](TOOL_INVENTORY.md) | [Tool Integrations](TOOL_INTEGRATIONS.md) | [AI Privacy & Local Inference](AI_PRIVACY.md) | [Reporting Guide](REPORTING.md)
- [Testing Guide](TESTING.md) | [Test Matrix Report](TEST_REPORT.md) | [Troubleshooting](TROUBLESHOOTING.md) | [Security Policy](SECURITY.md) | [Third-Party Licenses](THIRD_PARTY_LICENSES.md)
