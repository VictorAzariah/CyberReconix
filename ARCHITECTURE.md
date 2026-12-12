# Architecture Overview (v1.1.0)

## Modular Native & Dockerized Design

```
┌─────────────────────────────────────────────────────────────────────────┐
│             React 19 + TypeScript + Tailwind UI (127.0.0.1:3000)        │
│  Overview | Projects | Network | Web | RedTeam | Cloud | Burp | ToolHelp│
└─────────────────────────────────┬───────────────────────────────────────┘
                                  │ REST JSON + SSE (/api/tasks/stream)
┌─────────────────────────────────▼───────────────────────────────────────┐
│               FastAPI Backend (127.0.0.1:8742)                          │
│  ScopeEngine | HostRateGovernor | TaskEngine (RAM-Aware) | SecretVault  │
│  ToolHelpService | BurpService (Proxy/REST) | DiscoveredPorts Engine    │
│  SeverityEngine | ReportGenerator (HTML/DOCX/PDF) | Updater | DockerSvc │
└───────┬──────────────────────────┬───────────────────────────┬──────────┘
        │ Docker Mode (Celery)     │ Native Mode (Async Tasks) │
┌───────▼──────────────────┐ ┌─────▼────────────────────┐ ┌────▼─────────────────┐
│ Redis + Celery           │ │ Internal & Bundled       │ │ Database             │
│ - worker-orchestrator    │ │ - PathPlunderer v4.3     │ │ - PostgreSQL 16      │
│ - worker-network (nmap,  │ │ - EndpointGalaxy v4.2.0  │ │   (Docker Compose)   │
│   sslscan, ssh-audit,    │ │ - NetworkProbes (20 svc) │ │ - SQLite WAL         │
│   smb/ldap/snmp/nfs/rpc) │ │ - All-Port Web Detector  │ │   (Native Mode)      │
│ - worker-web (nuclei,    │ │ - ToolHelp Cache & WSL   │ │ - discovered_ports / │
│   katana, httpx, wapiti, │ │   Bridge (Windows<->Kali)│ │   tool_states tables │
│   offat, subfinder, dnsx,│ └──────────────────────────┘ └──────────────────────┘
│   gobuster)              │
│ - worker-cloud (trivy)   │
└──────────────────────────┘
```

## All-Port Web Detection & 6-Stage Automatic Web Pipeline

1. **Port Discovery & Service Enumeration**: Nmap (or Mode 2 user records) populates `discovered_ports` (`IP | Port | Protocol | Nmap Service | Web server | URL | Confidence`), supporting non-standard ports.
2. **Every-Port HTTP/HTTPS Classification**: Every open TCP port not known to be purely binary (`ssh`, `smb`, etc.) is conservatively probed over HTTP and TLS; ambiguous/unknown ports are categorized as `Pending` for optional one-click manual verification (`POST /api/projects/{id}/ports/{port_id}/verify-web`).
3. **6-Stage Pipeline**: Every confirmed web endpoint automatically flows through:
   - Stage 1: **httpx** + Built-in HTTP/TLS/CORS/Cookie auditor
   - Stage 2: Safe **Nuclei** (`misconfig,exposure,ssl,tls,tech`, `-rl 1`, `-duc`, local template check)
   - Stage 3: **PathPlunderer v4.3** (`common.txt`) with **Gobuster** -> **Feroxbuster** -> Built-in fallback
   - Stage 4: **Katana** (`-fs fqdn` origin-locked + built-in fallback) extracting APIs/JS/params/forms
   - Stage 5: Conditional **OWASP OFFAT** static spec audit, **Wapiti** safe profile, **WhatWeb**, **Nikto**
   - Stage 6: Fingerprint-based Finding Consolidation & Deduplication

## Resource Optimization (16 GB RAM / i5)

- Default `max_concurrent_tasks = 2` and `max_ram_percent_threshold = 88%`.
- `TaskEngine` checks `psutil.virtual_memory().percent` before acquiring worker slots.
- Optional `ollama` service sits behind `profiles: ["ai"]` so it uses zero RAM unless explicitly enabled.
