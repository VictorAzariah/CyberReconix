# CyberReconix v1.2.0

**Self-Hosted Attack Surface Discovery & Security Assessment Platform**

CyberReconix is a pitch-black, self-hosted security assessment platform built for authorized penetration testing, continuous infrastructure posture auditing, and client-ready VAPT reporting.

> [!IMPORTANT]
> CyberReconix enforces strict scope validation and safety guardrails. Automated credential brute-forcing (`Hydra`, `Medusa`, password spraying, XML-RPC credential attacks), SQL injection exploitation (`SQLMap` destructive modes), denial-of-service checks, and AD exploitation are disabled or strictly approval-gated.

## Key Features

- **Three Verified Installation Modes**:
  1. **Docker Compose** (recommended 8-container modular stack bound to `127.0.0.1:3000` / `8742`, plus optional `ollama` `--profile ai`)
  2. **Direct Python** (`python cyberreconix.py` or `python -m cyberreconix` from any working directory)
  3. **`setup.py` / `pip` Package** (`pip install .`, `pip install -e .`, or `python setup.py install` providing global `cyberreconix` CLI + bundled static UI & wordlists)
- **Pitch-Black SOC Interface (`#000000`)**: 15 structured navigation sections (`Dashboard`, `Projects`, `Network Assessment`, `Web Assessment`, `Red Team Recon`, `Cloud Assessment`, `Brute Force`, `Burp Suite`, `Vulnerabilities`, `Evidence`, `Reports`, `Tool Manager`, `Tool Help & Docs`, `AI Assistant`, `Settings`) plus real-time `Live Scanner` over SSE.
- **Tool Help & Documentation Menu (36 Tools)**: Live `? Help` buttons beside every tool plus a dedicated searchable terminal Help center fetching real local, Kali WSL, and Burp metadata usage/subcommands (`--help`, `-h`, `netexec smb --help`, `medusa -d`, `ldapsearch -?`) with copy and refresh.
- **Bundled & Expanded Toolkit**: Internal **PathPlunderer v4.3** (69 wordlists including `common.txt`) + **EndpointGalaxy v4.2.0** alongside **OWASP OFFAT** (OpenAPI static + source routes + approval-gated live API audit), **Wapiti** (impact-classified safe/intrusive modules), **Katana** (`-fs fqdn` scope-locked + built-in fallback), **Nuclei**, **httpx**, **WhatWeb**, **Nikto**, **testssl.sh**, **sslscan**, **ssh-audit**, **dnsx**, **Subfinder**, **Enum4linux-ng**, **smbclient**, **rpcclient**, **ldapsearch**, **snmpwalk**, **showmount**, **rpcinfo**, **Gobuster**, and **Feroxbuster**.
- **Switchable Burp Suite Integration**: Dedicated enable/disable toggle, `127.0.0.1:8080` configurable proxy forwarding (never altering Windows OS proxy), custom Burp CA verification, loopback REST API (`v0.1`) issue correlation with deduplication, encrypted key storage, and Dashboard status badge.
- **All-Port Web Detection & 6-Stage Automatic Pipeline**: Probes EVERY discovered open TCP port for HTTP/HTTPS on any non-standard port, classifies status (`Yes`/`Pending`/`Error`/`Manual Verified`) in the Discovered Ports table, and automatically triggers `httpx` -> safe `Nuclei` -> `PathPlunderer common.txt` (`Gobuster` -> `Feroxbuster` fallback) -> `Katana` -> optional web checks -> Finding Consolidation.
- **Deep Multi-Protocol Network Assessment**: 20 non-destructive protocol probes across Windows/AD (`SMB`, `RPC`, `LDAP/LDAPS`, `RDP NLA`, `WinRM`), Linux (`SSH`, `FTP`, `NFS`, `RPCBind`, `Telnet`, `VNC RFB`, explicit `SNMP`), Databases (`MySQL`, `PostgreSQL`, `MSSQL`, `MongoDB`, `Redis`, `Elasticsearch`, `Memcached`), Messaging (`SMTP`, `POP3/IMAP`, `MQTT`, `AMQP`, `SIP`), and Container/Infra HTTP APIs (`Docker`, `Kubernetes`) on ANY port.
- **Pre-Scan Checklist, Scan Profiles & Custom Command Builder**: Interactive tool checklist, saved scan profiles, and validated argument-array command previews.
- **Deterministic Rule-Based Severity + Optional 3-Mode AI**: Evidence, CVSS, confidence, and OWASP Top 10 / CWE rules drive severity without AI. Optional support for **OpenRouter**, **Ollama**, and lightweight **`qwen3.5:2b`**, plus Master AI Disable switch.
- **Unified CLI & Lifecycle Operations**: `cyberreconix --start`, `--stop`, `--doctor`, `--check-tool-status`, `--update`, `--update-tools`, `--backup`, `--restore`, individual scan **Restart** (`POST /api/tasks/{id}/restart`), and project/scan-level **HTML / DOCX / PDF** exports.

## Quick Start

### 1. Docker Compose (Recommended)
```powershell
docker compose up -d --build
# Open http://127.0.0.1:3000
```

### 2. Direct Python
```powershell
.\scripts\install_windows.ps1
.\.venv\Scripts\python.exe cyberreconix.py --open-browser
# Or: .\.venv\Scripts\python.exe -m cyberreconix --open-browser
# Open http://127.0.0.1:8742
```

### 3. `pip` / `setup.py` Package
```powershell
python -m pip install -r requirements.txt
python -m pip install . --no-build-isolation
cyberreconix --doctor
cyberreconix --start --open-browser
```

## Interface Preview (Pitch-Black SOC UI)

| Overview Dashboard | Network / Web Assessment & Checklist |
| --- | --- |
| ![Overview](docs/screenshots/overview.png) | ![Assessment](docs/screenshots/new-scan.png) |

| Tool Manager & Wordlists | Docker Container Health & Logs |
| --- | --- |
| ![Tool Manager](docs/screenshots/tool-manager.png) | ![Docker Health](docs/screenshots/docker-health.png) |

| Brute Force / Discovery Gate | Evidence & Forensic Artifacts |
| --- | --- |
| ![Brute Force](docs/screenshots/bruteforce.png) | ![Evidence](docs/screenshots/evidence.png) |

| AI Assistant | Settings & Updates |
| --- | --- |
| ![AI Assistant](docs/screenshots/ai-assistant.png) | ![Settings](docs/screenshots/settings.png) |

## Backup, Restore & Updates

```powershell
# Check tool availability (strictly read-only)
cyberreconix --check-tool-status

# Preflight diagnostics
cyberreconix --doctor

# Create SHA-256 verified ZIP backup & restore
cyberreconix --backup --label pre_upgrade
cyberreconix --restore <archive_filename.zip> --yes

# Safe application & tool updates
cyberreconix --update
cyberreconix --update-tools

# Docker PostgreSQL backup
docker exec cyberreconix-postgres pg_dump -U cyberreconix cyberreconix > cyberreconix_backup.sql
```

## Documentation

- [Installation Guide](INSTALLATION.md)
- [Docker Setup](DOCKER_SETUP.md)
- [Direct Python Installation](PYTHON_INSTALLATION.md)
- [`setup.py` & `pip` Packaging](SETUP_PY_INSTALLATION.md)
- [Kali WSL Setup](KALI_WSL_SETUP.md)
- [CLI Reference](CLI_REFERENCE.md)
- [Update, Backup & Restore Guide](UPDATE_GUIDE.md)
- [Testing & Verification Matrix](TESTING.md)
- [Automated Test Report](TEST_REPORT.md)
- [Troubleshooting](TROUBLESHOOTING.md)
- [Architecture](ARCHITECTURE.md)
- [Tool Inventory](TOOL_INVENTORY.md)
- [Security Policy](SECURITY.md)
- [Third-Party Licenses](THIRD_PARTY_LICENSES.md)
- [Changelog](CHANGELOG.md)

## License

Licensed under the [MIT License](LICENSE). Third-party notices are documented in [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
