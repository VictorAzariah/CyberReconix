# Installation Guide (`v2.1.0`)

FlawHawk supports **three independent installation and execution modes** on Windows 10/11 and Kali Linux / Debian / WSL2. Choose the workflow matching your environment:

| Mode | Command | Default Bind | Data Storage | Best For |
| --- | --- | --- | --- | --- |
| **1. Docker Compose** | `docker compose up -d --build` | `127.0.0.1:3000` (UI), `8742` (API), `11435` (Ollama) | Persistent Docker named volumes (`flawhawk_pg_data`, `flawhawk_flawhawk_data`, `flawhawk_redis_data`, `flawhawk_ollama_data`) | Full worker stack (`nmap`, `nuclei`, `katana`, `kiterunner`, `schemathesis`, `offat`, `wapiti3`, `arjun`, `trivy` `v0.77.0`, `qwen3.5:2b`, PostgreSQL, Redis) |
| **2. Direct Python** | `python flawhawk.py` / `python -m flawhawk` | `127.0.0.1:8742` | `<repo>/data` (or `FLAWHAWK_DATA_DIR`) | Local development & custom debugging |
| **3. `setup.py` / `pip`** | `flawhawk --start` | `127.0.0.1:8742` | `~/.flawhawk/data` (or `FLAWHAWK_DATA_DIR`) | Running `flawhawk` globally from any directory |

## Mode Guides

1. **Docker Compose (Recommended)**: [DOCKER_SETUP.md](DOCKER_SETUP.md)
2. **Direct Python Execution**: [PYTHON_INSTALLATION.md](PYTHON_INSTALLATION.md)
3. **`setup.py` / `pip` Package Install**: [SETUP_PY_INSTALLATION.md](SETUP_PY_INSTALLATION.md)
4. **Kali Linux WSL2 Setup**: [KALI_WSL_SETUP.md](KALI_WSL_SETUP.md)

## Directory Naming Note

Clone or rename the local repository directory to `flawhawk` cleanly (or run `docker compose up -d --build` directly since `docker-compose.yml` explicitly locks `name: flawhawk`). Python helpers and Docker volume mounts resolve relative paths automatically without requiring a fixed folder name.

## Resource Tuning (Intel i5 / 16 GB RAM)

FlawHawk defaults to conservative concurrency (`max_concurrent_tasks=2`), memory-aware worker admission (`max_ram_percent_threshold=94.0`), SQLite WAL / PostgreSQL pooling, and keeps all AI engines in **Local AI Only** mode (or disabled) unless explicitly configured.

## External Security Tools Note

Installing Python packages via `pip install .` or `requirements.txt` installs Python dependencies (`arjun`, `schemathesis`) and bundles **PathPlunderer v4.3**, **EndpointGalaxy v4.3.0**, and **76 wordlists** (including `routes.kite`), while external/isolated binaries (`nmap`, `nuclei`, `trivy`, `gobuster`, `feroxbuster`, `httpx`, `sqlmap`, `ghauri`, `kiterunner`, `pynt`, `wpscan`, `zaproxy`, `bloodhound-python`, `gcloud`) are detected independently via:

```powershell
flawhawk --check-tool-status
flawhawk --doctor
```
