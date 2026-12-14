# Installation Guide (`v2.0.0`)

CyberReconix supports **three independent installation and execution modes** on Windows 10/11 and Kali Linux / Debian / WSL2. Choose the workflow matching your environment:

| Mode | Command | Default Bind | Data Storage | Best For |
| --- | --- | --- | --- | --- |
| **1. Docker Compose** | `docker compose up -d --build` | `127.0.0.1:3000` (UI), `8742` (API) | Persistent Docker named volumes (`cyberreconix_pg_data`, `cyberreconix_cyberreconix_data`, `cyberreconix_redis_data`) | Full worker stack (`nmap`, `nuclei`, `katana`, `offat`, `wapiti3`, `arjun`, `trivy` `v0.77.0`, PostgreSQL, Redis) |
| **2. Direct Python** | `python cyberreconix.py` / `python -m cyberreconix` | `127.0.0.1:8742` | `<repo>/data` (or `CYBERRECONIX_DATA_DIR`) | Local development & custom debugging |
| **3. `setup.py` / `pip`** | `cyberreconix --start` | `127.0.0.1:8742` | `~/.cyberreconix/data` (or `CYBERRECONIX_DATA_DIR`) | Running `cyberreconix` globally from any directory |

## Mode Guides

1. **Docker Compose (Recommended)**: [DOCKER_SETUP.md](DOCKER_SETUP.md)
2. **Direct Python Execution**: [PYTHON_INSTALLATION.md](PYTHON_INSTALLATION.md)
3. **`setup.py` / `pip` Package Install**: [SETUP_PY_INSTALLATION.md](SETUP_PY_INSTALLATION.md)
4. **Kali Linux WSL2 Setup**: [KALI_WSL_SETUP.md](KALI_WSL_SETUP.md)

## Directory Naming Note

Clone or rename the local repository directory to `cyberreconix` cleanly (or run `docker compose up -d --build` directly since `docker-compose.yml` explicitly locks `name: cyberreconix`). Python helpers and Docker volume mounts resolve relative paths automatically without requiring a fixed folder name.

## Resource Tuning (Intel i5 / 16 GB RAM)

CyberReconix defaults to conservative concurrency (`max_concurrent_tasks=2`), memory-aware worker admission (`max_ram_percent_threshold=94.0`), SQLite WAL / PostgreSQL pooling, and keeps all AI engines in **Local AI Only** mode (or disabled) unless explicitly configured.

## External Security Tools Note

Installing Python packages via `pip install .` or `requirements.txt` installs Python dependencies and bundles **PathPlunderer v4.3**, **EndpointGalaxy v4.3.0**, and **74 wordlists**, while system binaries (`nmap`, `nuclei`, `trivy`, `gobuster`, `feroxbuster`, `httpx`, `sqlmap`, `ghauri`, `kiterunner`, `wpscan`, `zaproxy`, `bloodhound-python`) are detected independently via:

```powershell
cyberreconix --check-tool-status
cyberreconix --doctor
```
