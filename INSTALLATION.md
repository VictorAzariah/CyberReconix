# Installation Guide

CyberReconix supports **three independent installation and execution modes** on Windows 10/11 and Kali Linux / Debian / WSL2. Choose the workflow that matches your environment:

| Mode | Command | Default Bind | Data Storage | Best For |
| --- | --- | --- | --- | --- |
| **1. Docker Compose** | `docker compose up -d --build` | `127.0.0.1:3000` (UI), `8742` (API) | Persistent Docker named volumes (`pg_data`, `cyberreconix_data`, `redis_data`) | Full worker stack (`nmap`, `trivy` `v0.77.0`, PostgreSQL, Redis, Celery) |
| **2. Direct Python** | `python cyberreconix.py` / `python -m cyberreconix` | `127.0.0.1:8742` | `<repo>/data` (or `CYBERRECONIX_DATA_DIR`) | Source development, custom editable debugging |
| **3. `setup.py` / `pip`** | `cyberreconix --start` | `127.0.0.1:8742` | `~/.cyberreconix/data` (or `CYBERRECONIX_DATA_DIR`) | Running `cyberreconix` globally from any directory |

## Mode Guides

1. **Docker Compose (Recommended)**: See [DOCKER_SETUP.md](DOCKER_SETUP.md).
2. **Direct Python Execution**: See [PYTHON_INSTALLATION.md](PYTHON_INSTALLATION.md).
3. **`setup.py` / `pip` Package Install**: See [SETUP_PY_INSTALLATION.md](SETUP_PY_INSTALLATION.md).
4. **Kali Linux WSL2 Setup**: See [KALI_WSL_SETUP.md](KALI_WSL_SETUP.md).

## Resource Tuning (i5 / 16 GB RAM)

CyberReconix defaults to conservative concurrency (`max_concurrent_tasks=2`), memory-aware worker admission (`max_ram_percent_threshold=94.0` or lower if needed in Settings), SQLite WAL / PostgreSQL pooling, and keeps all local AI services disabled unless explicitly enabled.

## External Security Tools Note

Installing Python packages via `pip install .` or `requirements.txt` installs Python dependencies and bundles **PathPlunderer v4.3**, **EndpointGalaxy v4.2.0**, and **69 wordlists**, but does **not** install OS-level binaries (`nmap`, `nuclei`, `trivy`, `gobuster`, `feroxbuster`, `httpx`, `netexec`, `sqlmap`, `wpscan`, `zaproxy`). Run:

```powershell
cyberreconix --check-tool-status
cyberreconix --doctor
```

to inspect host, Kali WSL, and Docker worker availability without mutating system state.
