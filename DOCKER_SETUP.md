# Docker Setup Guide

## Architecture Services

`docker-compose.yml` defines a modular 8-service stack (+ optional `ollama`) bound strictly to `127.0.0.1`:
- `postgres` (`postgres:16-alpine`): Persistent assessment database (`pg_data`).
- `redis` (`redis:7-alpine`): Celery broker and state backend (`redis_data`).
- `backend`: FastAPI API server + unified CLI inside container on `127.0.0.1:8742`.
- `worker-orchestrator`: Celery worker handling orchestration, evidence, and HTML/DOCX/PDF reports.
- `worker-network`: Celery worker with `nmap` (`7.95`), `dnsutils`, `sslscan`, `ssh-audit`, `smbclient`, `rpcclient`, `ldapsearch`, `snmpwalk`, `showmount`, `rpcinfo`, and least-privilege `cap_add: [NET_RAW, NET_ADMIN]` (never `privileged: true`).
- `worker-web`: Celery worker bundling `PathPlunderer v4.3`, `EndpointGalaxy v4.2.0`, **69** discovery wordlists, `offat` (`0.19.4`), `wapiti3` (`3.3.6`), plus SHA-256 checksum-verified upstream binaries (`nuclei v3.11.1`, `katana v1.9.0`, `httpx v1.13.1`, `subfinder v2.17.0`, `dnsx v1.3.1`, `gobuster v3.8.2`).
- `worker-cloud`: Celery worker bundling checksum-verified `Trivy v0.77.0` (`sha256sum -c` during image build).
- `frontend`: Nginx (`1.27-alpine`) serving the pitch-black React dashboard on `127.0.0.1:3000` and dynamically proxying `/api/` to `backend`.
- `ollama` (optional `--profile ai`): Local LLM runtime on `127.0.0.1:11434`.

## Start & Stop Commands

Start core platform:
```powershell
docker compose up -d --build
# Or via helper script / CLI:
.\scripts\start.ps1
cyberreconix --start --docker
# Open http://127.0.0.1:3000
```

Start with optional Ollama AI service:
```powershell
.\scripts\start.ps1 -WithAI
# or: docker compose --profile ai up -d --build
```

Stop cleanly while preserving persistent volumes:
```powershell
docker compose down
# Or:
.\scripts\stop.ps1
cyberreconix --stop --docker
```

> [!WARNING]
> Avoid `docker compose down -v` unless you intentionally want to destroy `pg_data`, `redis_data`, and `cyberreconix_data`.

## Monitoring Health, Logs & Restarting Workers

- **Dashboard UI**: Open **Tool Manager** and switch to **Docker Container Health & Logs** to view live `postgres`, `redis`, `backend`, `frontend`, and worker states, stream logs, and trigger single-container restarts (`POST /api/docker/restart/{container_name}`).
- **CLI inside backend container**:
  ```powershell
  docker compose ps
  docker compose exec -T backend python -m cyberreconix --check-tool-status
  ```

## Persistent Volumes

- `pg_data`: PostgreSQL database (projects, scope policies, tasks, findings, audit trail)
- `redis_data`: Redis AOF persistence
- `cyberreconix_data`: Scan logs, evidence artifacts, screenshots, backups, and exported HTML/DOCX/PDF reports
- `wordlists_data`: PathPlunderer and built-in wordlists (69 files)
- `ollama_data`: Downloaded Ollama / `qwen3.5:2b` model weights

## Backup & Rebuild Persistence

```powershell
# Export SQL backup
docker exec cyberreconix-postgres pg_dump -U cyberreconix cyberreconix > cyberreconix_pg_backup.sql

# Rebuild images without deleting volumes
docker compose up -d --build --no-deps backend frontend worker-network worker-web worker-cloud worker-orchestrator
```
