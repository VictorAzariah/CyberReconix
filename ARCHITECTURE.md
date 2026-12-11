# Architecture Overview

## Modular Native & Dockerized Design

```
┌─────────────────────────────────────────────────────────────────────────┐
│             React 19 + TypeScript + Tailwind UI (127.0.0.1:3000)        │
│  Overview | Projects | New Scan | Live | Assets | Findings | Docker | AI│
└─────────────────────────────────┬───────────────────────────────────────┘
                                  │ REST JSON + SSE (/api/tasks/stream)
┌─────────────────────────────────▼───────────────────────────────────────┐
│               FastAPI Backend (127.0.0.1:8742)                          │
│  ScopeEngine | HostRateGovernor | TaskEngine (RAM-Aware) | SecretVault  │
│  SeverityEngine | ReportGenerator (HTML/DOCX/PDF) | Updater | DockerSvc │
└───────┬──────────────────────────┬───────────────────────────┬──────────┘
        │ Docker Mode (Celery)     │ Native Mode (Async Tasks) │
┌───────▼──────────┐    ┌──────────▼──────────┐    ┌───────────▼──────────┐
│ Redis + Celery   │    │ Internal Python     │    │ Database             │
│ - orchestrator   │    │ - PathPlunderer 4.3 │    │ - PostgreSQL 16      │
│ - worker-network │    │ - EndpointGalaxy 4.2│    │   (Docker Compose)   │
│ - worker-web     │    │ - NetworkAssessor   │    │ - SQLite WAL         │
│ - worker-cloud   │    │ - WebAssessor       │    │   (Native Mode)      │
└──────────────────┘    └─────────────────────┘    └──────────────────────┘
```

## Resource Optimization (16 GB RAM / i5)

- Default `max_concurrent_tasks = 2` and `max_ram_percent_threshold = 88%`.
- `TaskEngine` checks `psutil.virtual_memory().percent` before acquiring worker slots.
- Optional `ollama` service sits behind `profiles: ["ai"]` so it uses zero RAM unless explicitly enabled.
