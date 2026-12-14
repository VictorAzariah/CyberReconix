# Docker Setup Guide (`v2.0.0`)

## Architecture Services

`docker-compose.yml` specifies `name: cyberreconix` so containers, networks, and persistent volumes always use standardized `cyberreconix_*` identifiers regardless of the local checkout folder name. Services bind strictly to `127.0.0.1`:

- `postgres` (`postgres:16-alpine`): Persistent assessment database (`cyberreconix_pg_data`).
- `redis` (`redis:7-alpine`): Celery broker and state backend (`cyberreconix_redis_data`).
- `backend`: FastAPI `v2.0.0` API server + unified CLI inside container on `127.0.0.1:8742`.
- `worker-orchestrator`: Celery worker handling scan orchestration, JS/API analysis, CVE version intel, evidence, and 20-field HTML/DOCX/PDF reports.
- `worker-network`: Celery worker with `nmap`, `dnsutils`, `sslscan`, `ssh-audit`, `smbclient`, `rpcclient`, `ldapsearch`, `snmpwalk`, `showmount`, `rpcinfo`, and least-privilege `cap_add: [NET_RAW, NET_ADMIN]` (never `privileged: true`).
- `worker-web`: Celery worker bundling **PathPlunderer v4.3**, **EndpointGalaxy v4.3.0**, **74** discovery wordlists, `offat`, `wapiti3`, `arjun`, plus SHA-256 checksum-verified upstream binaries (`nuclei v3.11.1`, `katana v1.9.0`, `httpx v1.13.1`, `subfinder v2.17.0`, `dnsx v1.3.1`, `gobuster v3.8.2`).
- `worker-cloud`: Celery worker bundling checksum-verified `Trivy v0.77.0` (`sha256sum -c` during build).
- `frontend`: Nginx (`1.27-alpine`) serving the CyberReconix v2.0 React UI on `127.0.0.1:3000` and proxying `/api/` to `backend`.
- `ollama` (optional `--profile ai`): Local LLM runtime on `127.0.0.1:11434`.

## Start & Stop Commands

Start core platform:
```powershell
docker compose up -d --build
# Or:
.\scripts\start.ps1
cyberreconix --start --docker
# Open http://127.0.0.1:3000
```

Start with optional Ollama AI service:
```powershell
.\scripts\start.ps1 -WithAI
# Or: docker compose --profile ai up -d --build
```

Stop cleanly while preserving persistent volumes:
```powershell
docker compose down
# Or:
.\scripts\stop.ps1
cyberreconix --stop --docker
```

> [!WARNING]
> Never pass `-v` (`docker compose down -v`) unless you intentionally want to destroy persistent databases and scan volumes.

## Monitoring Health, Logs & Restarting Workers

- **Dashboard UI**: Open **Tool Manager** → **Docker Compose Cluster** to view container status, CPU/RAM usage, live logs, and individual worker restarts (`POST /api/docker/restart/{container_name}`).
- **CLI inside container**:
  ```powershell
  docker compose ps
  docker compose exec -T backend python -m cyberreconix --check-tool-status
  ```

## Persistent Volumes

- `cyberreconix_pg_data`: PostgreSQL database (projects, scope, `cve_intel_cache`, `api_assessments`, `burp_http_history`, `scheduled_scans`, findings, audit trail)
- `cyberreconix_redis_data`: Redis AOF persistence
- `cyberreconix_cyberreconix_data`: Scan logs, evidence artifacts, screenshots, backups, and exported reports
- `cyberreconix_wordlists_data`: PathPlunderer and built-in wordlists (74 files)
- `cyberreconix_ollama_data`: Downloaded Ollama / `qwen3.5:2b` model weights

## Backup & Rebuild Persistence

```powershell
docker exec cyberreconix-postgres pg_dump -U cyberreconix cyberreconix > cyberreconix_pg_backup.sql
docker compose up -d --build --no-deps backend frontend worker-network worker-web worker-cloud worker-orchestrator
```
