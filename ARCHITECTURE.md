# Architecture Overview (`v2.0.0`)

## Modular Native & Dockerized Design

```
┌─────────────────────────────────────────────────────────────────────────┐
│    React 19 + TypeScript + Tailwind UI (127.0.0.1:3000 / Dark & Light)  │
│  Overview | Projects | Network | Web | API | RedTeam | Cloud | Burp | AI│
└─────────────────────────────────┬───────────────────────────────────────┘
                                  │ REST JSON + SSE (/api/tasks/stream)
┌─────────────────────────────────▼───────────────────────────────────────┐
│               FastAPI Backend (127.0.0.1:8742)                          │
│  ScopeEngine | RiskProfiles (L/M/H) | HostRateGovernor | TaskEngine     │
│  VersionIntelService | ApiAssessor | JSAnalyzer | BurpService | Reports │
└───────┬──────────────────────────┬───────────────────────────┬──────────┘
        │ Docker Mode (Celery)     │ Native Mode (Async Tasks) │
┌───────▼──────────────────┐ ┌─────▼────────────────────┐ ┌────▼─────────────────┐
│ Redis + Celery           │ │ Bundled & Internal       │ │ Database & Cache     │
│ - worker-orchestrator    │ │ - PathPlunderer v4.3     │ │ - PostgreSQL 16      │
│ - worker-network (nmap,  │ │ - EndpointGalaxy v4.3.0  │ │   (Docker Compose)   │
│   sslscan, ssh-audit,    │ │ - NetworkProbes (30+ svc)│ │ - SQLite WAL         │
│   smb/ldap/snmp/nfs/rpc) │ │ - JS/TS & API Assessors  │ │   (Native Mode)      │
│ - worker-web (nuclei,    │ │ - SQLi/Ghauri & Kiterunr │ │ - cve_intel_cache    │
│   katana, httpx, wapiti, │ │ - BloodHound AD Parser   │ │ - burp_http_history  │
│   offat, arjun, gobuster)│ └──────────────────────────┘ │ - api_assessments    │
│ - worker-cloud (trivy)   │                              │ - scheduled_scans    │
└──────────────────────────┘                              └──────────────────────┘
```

## Risk-Based Execution Engine (`LOW` / `MEDIUM` / `HIGH`)

Each module executes distinct commands, concurrency tiers, and template scopes determined by `backend/app/core/risk_profiles.py`:
- **LOW**: `-T2 @ 10 pps`, safe Nuclei tags (`misconfig,exposure,ssl,tls,tech`) at `1 req/s`, passive network service posture, no SQLi/Kiterunner fuzzing.
- **MEDIUM**: `-T3 @ 25 pps`, Nmap `default,safe,vuln` NSE scripts excluding DoS/exploit/brute, default `nuclei -u` (`-etags dos,exploit,bruteforce,brute-force,fuzz`), Kiterunner route discovery, JS/TS deep scan, non-destructive SQLMap/Ghauri parameter checks.
- **HIGH**: Explicit `approve_high_risk_intrusive=True` gate required before queuing; expands Nmap `discovery` NSE scripts and top ports (`5000`), intensive non-DoS Nuclei (`-rl 6 -c 6`), and deeper active enumeration.

## Resource & Telemetry Controls (Intel i5 / 16 GB RAM)

- Default `max_concurrent_tasks = 2` and `max_ram_percent_threshold = 94.0`.
- `TaskEngine` tracks child process `pid`, RSS memory (`memory_mb`), and `cpu_percent` telemetry via `psutil` and broadcasts live updates over SSE.
- Optional `ollama` service sits behind Docker Compose `--profile ai` so it consumes zero memory unless started.
