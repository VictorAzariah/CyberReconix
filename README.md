# CyberReconix v2.0.0

**Unified Security Assessment and Penetration Testing Platform**

CyberReconix (`v2.0.0`) is a self-hosted automated attack-surface discovery, web/API/network vulnerability assessment, and evidence-backed VAPT reporting platform. Designed primarily for deterministic, AI-optional operation across **Windows**, **Kali Linux / WSL2**, and **Docker Compose**, it pairs conservative scope enforcement and rate governance with optional strictly-local AI triage.

> [!IMPORTANT]
> CyberReconix enforces strict scope allowlists, exclusions, testing windows, rate governance, and safety guardrails before every tool invocation. Destructive SQLMap options (`--dump`, `--os-shell`), DoS/exploit Nuclei tags, automated credential brute-forcing (`Hydra`, `Medusa`), and unsolicited third-party crawling remain disabled or explicitly approval-gated.

## What's New in v2.0.0

- **Risk-Based Scanning (`LOW` / `MEDIUM` / `HIGH`)**: Distinct execution profiles change actual Nmap timing/NSE scripts, Nuclei template modes (`LOW` safe tags vs `MEDIUM` `nuclei -u` with safe exclusions vs `HIGH` approval-gated intensive coverage), Kiterunner/SQLi activation, and concurrency across Network, Web, API, Cloud, and Red Team modules.
- **Dedicated API Security Assessment Module**: Independent discovery (`OpenAPI v2/v3`, `Postman v2.x`, `WSDL XML`, JS endpoint fusion, and `Kiterunner` with built-in API prober fallback) plus OWASP API Top 10 posture testing (unauthenticated access, JWT header inspection, rate-limit headers, verbose errors, and dual-identity BOLA/BFLA comparison).
- **JavaScript & TypeScript Deep Analyzer**: Crawls in-scope `.js`/`.ts`/minified bundles and `.js.map` source maps; deduplicates API routes/methods/parameters; detects internal URLs and weak client crypto; and separates confirmed secrets from placeholder false positives using Shannon entropy + provider pattern rules.
- **SQLMap + Ghauri Non-Destructive Integration**: Preferred engine selector (`auto`, `sqlmap`, `ghauri`) with `--level=1 --risk=1` safety guardrails and automatic `SQLMap -> Ghauri` compatibility fallback logging.
- **CVE Version Intelligence**: Normalizes Nmap CPEs and web server banners, evaluates distributor backport suffixes (`Ubuntu`, `Debian`, `el8/el9`, `Alpine`) to assign calibrated confidence (`confirmed`, `likely_affected`, `potentially_affected`), and caches advisories offline (`cve_intel_cache`).
- **Optional BloodHound & `bloodhound-python` AD Recon**: Authorization-gated AD collection and BloodHound ZIP/JSON import (`Kerberoastable`, `AS-REP Roastable`, `Unconstrained Delegation`) without auto-starting Neo4j services.
- **Edition-Aware Burp Suite Bridge & HTTP History**: Distinguishes Community proxy workflows from Professional REST `v0.1` active scans, start/stop controls, HTTP history persistence (`burp_http_history`), and issue correlation.
- **WPScan API Key Vault**: Encrypted OS credential storage (`SecretVault`), masked UI controls with validation, and strict redaction from all logs and reports.
- **Local AI Only Privacy Mode**: Default-enabled privacy lock preventing accidental external cloud transmission while supporting local Ollama / `qwen3.5:2b` inference and specialized `analyze_http`, `analyze_js`, `suggest_next_steps`, and `false_positive_check` prompts.
- **Dark Default & High-Contrast Light Mode**: Modern dark security UI (`#000000`) by default with a persistent Light Mode toggle in the sidebar, plus live subprocess `PID` / `RAM (MB)` / `CPU (%)` telemetry, Historical Scan Diffs, Scheduled Scans, and 20-field module-scoped HTML / DOCX / PDF reports.

## Three Verified Installation Modes

### 1. Docker Compose (Recommended)
```powershell
git clone https://github.com/VictorAzariah/CyberReconix.git cyberreconix
cd cyberreconix
docker compose up -d --build
# Open http://127.0.0.1:3000
```
Includes 8 modular containers (`postgres`, `redis`, `backend`, `frontend`, `worker-orchestrator`, `worker-network` with `CAP_NET_RAW`/`CAP_NET_ADMIN`, `worker-web`, `worker-cloud`) plus optional `--profile ai` (`ollama`).

### 2. Direct Python Execution
```powershell
.\scripts\install_windows.ps1
.\.venv\Scripts\python.exe cyberreconix.py --open-browser
# Or: .\.venv\Scripts\python.exe -m cyberreconix --open-browser
# Open http://127.0.0.1:8742
```

### 3. `pip` / `setup.py` Package Install
```powershell
python -m pip install -r requirements.txt
python -m pip install . --no-build-isolation
cyberreconix --doctor
cyberreconix --start --open-browser
```

## Interface Preview

| Overview Dashboard (Dark Default) | High-Contrast Light Mode |
| --- | --- |
| ![Overview](docs/screenshots/overview.png) | ![Light Mode](docs/screenshots/light-mode.png) |

| Web Assessment & Risk Profiles | Dedicated API Security Module |
| --- | --- |
| ![Web Assessment](docs/screenshots/new-scan.png) | ![API Assessment](docs/screenshots/api-assessment.png) |

| Tool Manager (41 Tools) & WPScan Vault | Evidence & Forensic Artifacts |
| --- | --- |
| ![Tool Manager](docs/screenshots/tool-manager.png) | ![Evidence](docs/screenshots/evidence.png) |

| AI Assistant & Local Privacy Mode | Settings, Schedules & Updater |
| --- | --- |
| ![AI Assistant](docs/screenshots/ai-assistant.png) | ![Settings](docs/screenshots/settings.png) |

## Quick Lifecycle & Backup Commands

```powershell
cyberreconix --version
cyberreconix --doctor
cyberreconix --check-tool-status
cyberreconix --backup --label pre_upgrade
cyberreconix --restore <archive.zip> --yes
cyberreconix --update
cyberreconix --update-tools
```

## Documentation

- [Installation Guide](INSTALLATION.md)
- [Docker Setup](DOCKER_SETUP.md) | [Direct Python](PYTHON_INSTALLATION.md) | [`setup.py` & `pip`](SETUP_PY_INSTALLATION.md) | [Kali WSL Setup](KALI_WSL_SETUP.md)
- [Architecture Overview](ARCHITECTURE.md) | [CLI Reference](CLI_REFERENCE.md) | [Update & Backup Guide](UPDATE_GUIDE.md)
- [Web Assessment](WEB_ASSESSMENT.md) | [API Assessment](API_ASSESSMENT.md) | [Network Assessment](NETWORK_ASSESSMENT.md)
- [Tool Inventory](TOOL_INVENTORY.md) | [Tool Integrations](TOOL_INTEGRATIONS.md) | [AI Privacy & Local Inference](AI_PRIVACY.md) | [Reporting Guide](REPORTING.md)
- [Testing Guide](TESTING.md) | [Test Matrix Report](TEST_REPORT.md) | [Troubleshooting](TROUBLESHOOTING.md) | [Security Policy](SECURITY.md) | [Third-Party Licenses](THIRD_PARTY_LICENSES.md)
