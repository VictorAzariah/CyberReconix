<div align="center">
  <img src="docs/branding/flawhawk-hero.gif" alt="FlawHawk — Automated Vulnerability Assessment" width="100%" />

  <br/><br/>

  <p>
    <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.11%2B-00B4D8?style=plastic&logo=python&logoColor=white&labelColor=1F2937" alt="Python 3.11+" /></a>
    <a href="https://github.com/VictorAzariah/FlawHawk/releases/latest"><img src="https://img.shields.io/github/v/release/VictorAzariah/FlawHawk?label=version&color=EC4899&style=plastic&logo=github&logoColor=white&labelColor=1F2937" alt="Latest Release" /></a>
    <a href="INSTALLATION.md"><img src="https://img.shields.io/badge/platform-Linux%20%7C%20Windows%20%7C%20Docker-16A34A?style=plastic&logo=linux&logoColor=white&labelColor=1F2937" alt="Platform Linux | Windows | Docker" /></a>
    <a href="THIRD_PARTY_LICENSES.md"><img src="https://img.shields.io/badge/license-MIT-64748B?style=plastic&logo=opensourceinitiative&logoColor=white&labelColor=1F2937" alt="MIT License" /></a>
  </p>

  <p>
    <a href="DOCKER_SETUP.md"><img src="https://img.shields.io/badge/docker-9%20containers-0EA5E9?style=plastic&logo=docker&logoColor=white&labelColor=111827" alt="Docker Compose 9 Containers" /></a>
    <a href="TOOL_INVENTORY.md"><img src="https://img.shields.io/badge/tools-45%20integrated-10B981?style=plastic&logo=kalilinux&logoColor=white&labelColor=111827" alt="45 Integrated Tools" /></a>
    <a href="TOOL_INVENTORY.md"><img src="https://img.shields.io/badge/cloud-Prowler%20v5-F59E0B?style=plastic&logo=icloud&logoColor=white&labelColor=111827" alt="Prowler v5 CSPM" /></a>
    <a href="TOOL_INVENTORY.md"><img src="https://img.shields.io/badge/wordlists-76%20bundled-8B5CF6?style=plastic&logo=gnubash&logoColor=white&labelColor=111827" alt="76 Bundled Wordlists" /></a>
    <a href="AI_PRIVACY.md"><img src="https://img.shields.io/badge/local%20AI-qwen3.5%3A2b-A855F7?style=plastic&logo=ollama&logoColor=white&labelColor=111827" alt="Local AI qwen3.5:2b" /></a>
  </p>

  <p>
    <a href="https://github.com/VictorAzariah/FlawHawk/stargazers"><img src="https://img.shields.io/github/stars/VictorAzariah/FlawHawk?style=plastic&color=FACC15&logo=github&logoColor=white&labelColor=0D1117" alt="GitHub Stars" /></a>
    <a href="https://github.com/VictorAzariah/FlawHawk/commits/main"><img src="https://img.shields.io/github/last-commit/VictorAzariah/FlawHawk?style=plastic&color=06B6D4&logo=git&logoColor=white&labelColor=0D1117" alt="Last Commit" /></a>
    <a href="https://github.com/VictorAzariah/FlawHawk/issues"><img src="https://img.shields.io/github/issues/VictorAzariah/FlawHawk?style=plastic&color=22C55E&logo=github&logoColor=white&labelColor=0D1117" alt="Open Issues" /></a>
  </p>

  <h3>Automated Attack-Surface Discovery &amp; Security Assessment Platform</h3>
  <p><strong>Find the Flaw. Prove the Risk.</strong> — Built for Windows, Kali Linux / WSL2, and Docker Compose.</p>
</div>

<p>
  <img src="docs/branding/flawhawk-logo.png" alt="FlawHawk Emblem" width="88" align="left" hspace="14" />
  <strong>FlawHawk</strong> (<code>v2.2.0</code>) unifies <strong>45 offensive &amp; cloud security tools</strong>, <strong>76 bundled wordlists</strong>, non-destructive protocol probing across <strong>30+ network services</strong>, intelligent web/API/CSPM scanning (including <strong>Prowler v5</strong>), and evidence-backed VAPT reporting (HTML/DOCX/PDF + optional <strong>SMTP Email</strong> &amp; <code>gcloud</code> sync) inside a single scope-locked, pitch-black security operations workspace. It operates deterministically without external cloud dependencies and includes built-in local AI inference via <strong>Ollama (<code>qwen3.5:2b</code>)</strong>.
</p>
<br clear="left"/>

> [!IMPORTANT]
> FlawHawk enforces strict project scope allowlists, exclusions, permitted testing windows, per-host rate limits, and safety guardrails before every tool execution. Destructive SQLMap options (`--dump`, `--os-shell`), DoS/exploit Nuclei tags, automated credential brute-forcing (`Hydra`, `Medusa`), raw multi-wordlist HTTP POST Intruder spraying, and out-of-scope third-party crawling remain disabled.

---

## Why FlawHawk — Flagship Capabilities

- **Brand-First Pitch-Black & High-Contrast Light UI**: Crisp Obsidian & Electric Cyan cybersecurity identity across Web UI, favicon, HTML/DOCX/PDF report covers, and colorful CLI ASCII telemetry — toggleable anytime between Pitch-Black (`#000000`) and Light Mode.
- **Strict Scope & Safety Governance Engine**: Explicit IP/CIDR/domain allowlists, exclusions, active testing hours, per-host request-rate governors, Global Pause/Resume/Emergency Stop, per-task stop/restart, and full command audit logs.
- **45 Integrated Security Tools & 76 Bundled Wordlists**:
  - **Bundled Internal Modules & Wordlists**: Built-in **PathPlunderer v4.3** (`74` wordlists including `common.txt`), **EndpointGalaxy v4.3.0**, and **Kiterunner** `routes.kite` + `routes-small.kite` (`wordlists/kiterunner/`).
  - **Network, Protocol & AD Stack**: `Nmap`, `NetExec`, `Enum4linux-ng`, `smbclient`, `rpcclient`, `ldapsearch`, `snmpwalk`, `showmount`, `rpcinfo`, `ssh-audit`, `testssl.sh`, `sslscan`, and `BloodHound` / `bloodhound-python` — plus FlawHawk's **30+ protocol** non-destructive analyzer (including silent Telnet `CWE-319` detection).
  - **Web, Crawling, JS/TS & SQLi**: `Nuclei`, `httpx`, `Katana`, `OWASP OFFAT`, `Wapiti`, `SQLMap` + `Ghauri` compatibility fallback, `WPScan` (OS-vaulted API key), `Nikto`, `WhatWeb`, `Gobuster`, `Feroxbuster`, `OWASP ZAP`, optional **Burp Suite** proxy/REST bridge (Community & Pro edition-aware), and FlawHawk's **JS/TS Shannon-entropy secret & route analyzer**.
  - **Dedicated API, Recon & Cloud Stack**: `Prowler v5` (isolated `/opt/prowler-venv` in `worker-cloud` for IaC/AWS/Azure/GCP/Kubernetes CSPM), `Kiterunner` (`v1.0.2`), `Schemathesis`, `Arjun`, `Pynt` (isolated `.venv_pynt` / `/opt/pynt-venv`), `Subfinder`, `dnsx`, `Amass`, `CloudEnum`, `LazyS3` (scoped metadata policy), `Trivy`, and opt-in `gcloud storage` report export/fetch.
- **All-Port Web Detection & Automated 6-Stage Web Pipeline**: Probes every discovered open TCP port (beyond `80`/`443`/`8080`/`8443`) to catch HTTP/HTTPS services on non-standard ports, feeding verified web apps automatically into `httpx` -> `Nuclei` -> `PathPlunderer` -> `Katana` -> `Wapiti` -> `SQLi`.
- **Nmap (`-oN`/`-oX`/`-oG`) & Nessus (`.csv`/`.nessus`) Import Follow-Up**: Upload prior scan artifacts, validate scope before ingesting, automatically probe non-standard web ports, and launch follow-up Nuclei, directory discovery, CVE verification, and service checks.
- **Targeted Specific CVE Testing (`Nuclei -id CVE-...`) & Ready-Made Presets**: Validate strict `CVE-YYYY-NNNN` targets inside Network Assessment Modes 1/2/3/Import, paired with one-click **Light / Normal / Aggressive / `--wayback` / `cve_lookup`** presets, custom validated flags, and live `? Tool Help` CLI inspection.
- **Version-to-CVE Intelligence**: Correlates discovered Nmap/Nuclei software banners & CPEs against CVE feeds and distro backport awareness (`Ubuntu`, `Debian`, `RHEL/Alma`, `Alpine`) with calibrated confidence scoring.
- **Privacy-First Built-In Local AI (`qwen3.5:2b`)**: Docker Compose provisions `flawhawk-ollama` (`127.0.0.1:11435`) and pre-pulls `qwen3.5:2b` automatically with **Local AI Only** privacy lock and secret vault scrubbing enabled — while still supporting custom Ollama endpoints, OpenRouter, or completely AI-free deterministic operation.
- **20-Field Evidence Reports, Optional Email & Cloud Export**: Generate unified or module-filtered `.html`, `.docx`, and `.pdf` reports with reproduced commands, evidence snippets, endpoint screenshots, historical diff views, **optional SMTP email report delivery** (SecretVault-encrypted password, disabled by default), and optional `gcloud storage` sync.

---

## What's New in v2.2.0

- **Prowler v5 CSPM & IaC Integration (`worker-cloud`)**: Added `prowler` (Tool #45) in an isolated `/opt/prowler-venv` virtualenv inside `flawhawk-worker-cloud` with OCSF JSON parsing, zero-credential local `iac` scanning, approval-gated live `aws`/`azure`/`gcp`/`kubernetes` audits, presets, `? Prowler` Help docs, and `CloudAssessmentPage.tsx` controls.
- **Optional SMTP Email Report Delivery**: Send redacted HTML/DOCX/PDF/JSON reports to any email address from **Reports** or opt into automatic post-scan delivery in **Settings** (`enabled=False` by default, SMTP password vaulted in `SecretVault`, STARTTLS/SSL enforced, CRLF injection rejected).
- **Full 45-Tool Wiring Audit & Distributed Docker Worker Dispatch**: Wired `flawhawk.web.exec_tool` and `flawhawk.network.exec_probe` Celery tasks so Docker UI scans dispatch directly to `worker-web` (`nuclei`, `katana`, `whatweb`, `subfinder`, `dnsx`, `arjun`, `sqlmap`, `testssl.sh`, `wapiti`, `offat`, `gobuster`, `kr`, `pynt`) and `worker-network` (`nmap`, `ssh_audit`, `sslscan`, `smbclient`, `rpcclient`, `ldapsearch`, `snmpwalk`, `showmount`, `rpcinfo`), plus added `netexec`, `enum4linux-ng`, `rpcclient`, `arjun`, `zap`, `subfinder`, `dnsx`, `amass`, and scoped `cloud_enum` adapters.

> Prior `v2.1.1` highlights: Official minimal perched-hawk crest, hero banner, Light Mode contrast fix, favicon & HTML report emblems. See [CHANGELOG.md](CHANGELOG.md).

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

| Tool Manager (45 Tools) & Docker Cluster | AI Assistant (`qwen3.5:2b` Local Mode) |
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

## Brand Identity (GitHub Animated Banners &amp; Monochrome Variants)

<p align="center">
  <img src="docs/branding/flawhawk-hero-bw.gif" alt="FlawHawk Monochrome Animated Banner" width="100%" />
</p>

| Color Shield Emblem (Web UI + GitHub) | Monochrome Shield Emblem (B&amp;W) | Alternate Minimalist Perched Hawk (B&amp;W) |
| :---: | :---: | :---: |
| <img src="docs/branding/flawhawk-logo.png" alt="FlawHawk Color Emblem" width="120" /> | <img src="docs/branding/flawhawk-logo-bw.png" alt="FlawHawk Monochrome Shield Emblem" width="120" /> | <img src="docs/branding/flawhawk-logo-minimal-bw.png" alt="FlawHawk Minimal B&W Emblem" width="120" /> |

## Documentation

- [Installation Guide](INSTALLATION.md) | [Changelog](CHANGELOG.md)
- [Docker Setup](DOCKER_SETUP.md) | [Direct Python](PYTHON_INSTALLATION.md) | [`setup.py` & `pip`](SETUP_PY_INSTALLATION.md) | [Kali WSL Setup](KALI_WSL_SETUP.md)
- [Architecture Overview](ARCHITECTURE.md) | [CLI Reference](CLI_REFERENCE.md) | [Update & Backup Guide](UPDATE_GUIDE.md)
- [Web Assessment](WEB_ASSESSMENT.md) | [API Assessment](API_ASSESSMENT.md) | [Network Assessment](NETWORK_ASSESSMENT.md)
- [Tool Inventory](TOOL_INVENTORY.md) | [Tool Integrations](TOOL_INTEGRATIONS.md) | [AI Privacy & Local Inference](AI_PRIVACY.md) | [Reporting Guide](REPORTING.md)
- [Testing Guide](TESTING.md) | [Test Matrix Report](TEST_REPORT.md) | [Troubleshooting](TROUBLESHOOTING.md) | [Security Policy](SECURITY.md) | [Third-Party Licenses](THIRD_PARTY_LICENSES.md)
