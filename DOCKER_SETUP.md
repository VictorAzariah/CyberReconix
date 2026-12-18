# Docker Setup Guide (`v2.1.0`)

## Architecture Services

`docker-compose.yml` specifies `name: flawhawk` so containers, networks, and persistent volumes always use standardized `flawhawk_*` identifiers regardless of the local checkout folder name. Services bind strictly to `127.0.0.1`:

- `postgres` (`postgres:16-alpine`): Persistent assessment database (`flawhawk_pg_data`).
- `redis` (`redis:7-alpine`): Celery broker and state backend (`flawhawk_redis_data`).
- `backend`: FastAPI `v2.1.0` API server + unified CLI inside container on `127.0.0.1:8742`.
- `worker-orchestrator`: Celery worker handling scan orchestration, JS/API analysis, CVE version intel, evidence, and 20-field HTML/DOCX/PDF reports.
- `worker-network`: Celery worker with `nmap`, `dnsutils`, `sslscan`, `ssh-audit`, `smbclient`, `rpcclient`, `ldapsearch`, `snmpwalk`, `showmount`, `rpcinfo`, and least-privilege `cap_add: [NET_RAW, NET_ADMIN]` (never `privileged: true`).
- `worker-web`: Celery worker bundling **PathPlunderer v4.3**, **EndpointGalaxy v4.3.0**, **76** discovery wordlists (including `routes.kite`), `offat`, `wapiti3`, `arjun`, `schemathesis`, isolated `pyntcli` (`/opt/pynt-venv`), plus SHA-256 checksum-verified upstream binaries (`nuclei v3.11.1`, `katana v1.9.0`, `httpx v1.13.1`, `subfinder v2.17.0`, `dnsx v1.3.1`, `gobuster v3.8.2`, `kiterunner v1.0.2`).
- `worker-cloud`: Celery worker bundling checksum-verified `Trivy v0.77.0` (`sha256sum -c` during build).
- `frontend`: Nginx (`1.27-alpine`) serving the FlawHawk `v2.1.0` React UI on `127.0.0.1:3000` and proxying `/api/` to `backend`.
- `ollama` + `ollama-init`: Built-in local LLM runtime on `http://ollama:11434` (host-mapped cleanly to `127.0.0.1:11435` so host `11434` never collides) that automatically pre-pulls `qwen3.5:2b` into `ollama_data` on startup.

## Start & Stop Commands

Start core platform (includes built-in Ollama `qwen3.5:2b` init):
```powershell
docker compose up -d --build
# Or:
.\scripts\start.ps1
flawhawk --start --docker
# Open http://127.0.0.1:3000
```

Stop cleanly while preserving persistent volumes:
```powershell
docker compose down
# Or:
.\scripts\stop.ps1
flawhawk --stop --docker
```

> [!WARNING]
> Never pass `-v` (`docker compose down -v`) unless you intentionally want to destroy persistent databases and scan volumes.

## Monitoring Health, Logs & Restarting Workers

- **Dashboard UI**: Open **Tool Manager** → **Docker Compose Cluster** to view container status, CPU/RAM usage, live logs, and individual worker restarts (`POST /api/docker/restart/{container_name}`).
- **CLI inside container**:
  ```powershell
  docker compose ps
  docker compose exec -T backend python -m flawhawk --check-tool-status
  ```

## Persistent Volumes

- `flawhawk_pg_data`: PostgreSQL database (projects, scope, `cve_intel_cache`, `api_assessments`, `burp_http_history`, `scheduled_scans`, findings, audit trail)
- `flawhawk_redis_data`: Redis AOF persistence
- `flawhawk_flawhawk_data`: Scan logs, evidence artifacts, screenshots, backups, and exported reports
- `flawhawk_wordlists_data`: PathPlunderer, Kiterunner (`routes.kite`), and built-in wordlists (76 files)
- `flawhawk_ollama_data`: Downloaded Ollama / `qwen3.5:2b` model weights

## Backup & Rebuild Persistence

```powershell
docker exec flawhawk-postgres pg_dump -U flawhawk flawhawk > flawhawk_pg_backup.sql
docker compose up -d --build --no-deps backend frontend worker-network worker-web worker-cloud worker-orchestrator
```
