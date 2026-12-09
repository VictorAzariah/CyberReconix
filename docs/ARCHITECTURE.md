# Architecture Overview

## System Design

```
┌─────────────────────────────────────────────────────────────────────────┐
│                    React + TypeScript + Tailwind UI                     │
│  Overview | Projects | New Scan | Live Scanner | Assets | Findings | AI │
└─────────────────────────────────┬───────────────────────────────────────┘
                                  │ REST JSON + SSE (/api/tasks/stream)
┌─────────────────────────────────▼───────────────────────────────────────┐
│                FastAPI Backend (bound strictly to 127.0.0.1)            │
│  ┌──────────────┐ ┌──────────────┐ ┌───────────────┐ ┌───────────────┐ │
│  │ ScopeEngine  │ │ RateGovernor │ │  TaskEngine   │ │ SecretVault   │ │
│  │ Allow/Excl.  │ │ Token Bucket │ │ Bounded Queue │ │ Win DPAPI /   │ │
│  │ Win & Cats   │ │ Per-Host Cap │ │ Tree Kill/SSE │ │ POSIX 0600    │ │
│  └──────┬───────┘ └──────┬───────┘ └───────┬───────┘ └───────────────┘ │
│         └────────────────┼─────────────────┘                            │
│  ┌───────────────────────▼───────────────────────────────────────────┐  │
│  │            Orchestrator & Built-in Assessment Engines             │  │
│  │  Validators | WebAssessor | Discovery | CloudAssessor | AuthAudit │  │
│  │  FindingsService (Dedup + Calibration) | ReportGen (HTML/DOCX/PDF)│  │
│  └───────────────────────┬───────────────────────────────────────────┘  │
│                          │ Validated Argument Lists (No shell=True)     │
│  ┌───────────────────────▼───────────────────────────────────────────┐  │
│  │                 Optional External Tool Adapters                   │  │
│  │  Nmap | Nuclei (Safe Tags) | PathPlunderer (-m dir) | Gobuster    │  │
│  │  Feroxbuster | EndpointGalaxy (Passive) | Trivy                   │  │
│  └───────────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────┬───────────────────────────────────────┘
                                  │
                     ┌────────────▼────────────┐
                     │ SQLite (WAL) + Task Logs│
                     │   Stored in data/       │
                     └─────────────────────────┘
```

## Key Architectural Decisions

1. **Non-blocking Execution**: All scans execute inside `TaskEngine` async background tasks and subprocess monitors, never inside HTTP request handlers.
2. **Shutdown Recovery**: On startup, `Database.recover_stale_tasks()` marks any leftover `running`/`validating`/`paused` tasks as `failed` so interrupted jobs never appear stuck.
3. **Process-Tree Cleanup**: Cancellation and Emergency Stop terminate child process trees cross-platform using `psutil`.
4. **AI Isolation**: Optional Ollama and OpenRouter integrations operate purely as read-only analytical helpers over sanitized finding/task context and cannot execute shell commands, alter scope, or trigger scans.
