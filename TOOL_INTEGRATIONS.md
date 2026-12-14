# Tool Integrations Guide (`v2.0.0`)

CyberReconix (`backend/app/adapters/tool_registry.py`) registers **41** security utilities and internal engines across native hosts, Kali Linux/WSL2, Docker Compose workers, and Windows Desktop integrations.

## Bundled In-Process Modules

1. **PathPlunderer v4.3** (`backend/vendor/pathplunderer`): Primary rate-governed directory discovery engine (`common.txt` default) with `modes/fuzz.py` and `modes/xmlrpc.py` bundled and **74** discovery wordlists accessible across all install modes. Fallback chain on failure: `PathPlunderer -> Gobuster -> Feroxbuster -> built-in prober`.
2. **EndpointGalaxy v4.3.0** (`backend/vendor/endpointgalaxy`): Passive and approval-gated Red Team subdomain and endpoint correlation engine integrated into Mode 3, Subdomain Discovery, and the 9-Stage Red Team workflow.

## Edition-Aware Burp Suite Bridge (`backend/app/services/burp_service.py`)

- Automatically inspects Windows Desktop or Linux `/usr/bin/burpsuite` metadata (`i4jparams.conf`) to detect **Community** vs **Professional**.
- **Community Edition**: Proxy traffic forwarding (`127.0.0.1:8080`, never mutating OS-wide proxy settings), CA verification, and persisted `burp_http_history` inspection. Automated Pro REST scans are cleanly marked unavailable.
- **Professional Edition**: Adds REST API v0.1 (`127.0.0.1:1337`) scan start (`POST /api/burp/scan/start`), scan stop (`POST /api/burp/scan/{task_id}/stop`), and deduplicated issue import (`POST /api/burp/sync-issues`).

## SQLMap + Ghauri Non-Destructive Integration (`backend/app/adapters/sqli_adapter.py`)

- Strictly enforces `--batch`, `--level=1`, `--risk=1`, rejecting `--dump`, `--dump-all`, `--os-shell`, `--sql-shell`, `--file-read`, `--file-write`, `--passwords`, `-a`.
- Supports operator engine preference (`auto`, `sqlmap`, `ghauri`). When SQLMap hits WAF/403 or recoverable failures (`exit_code != 0`, timeout, critical error), CyberReconix automatically falls back to Ghauri and records the trigger reason inside task logs and evidence artifacts.

## Optional BloodHound & `bloodhound-python` (`backend/app/adapters/bloodhound_adapter.py`)

- Never auto-installs or auto-starts heavyweight Neo4j or BloodHound GUI containers.
- Collection requires `explicit_authorization=true` + scope validation (`POST /api/scans/bloodhound`).
- Supports offline ZIP/JSON collection analysis (`POST /api/projects/{id}/bloodhound/import`), extracting Kerberoastable (`HasSPN`), AS-REP Roastable (`DONT_REQ_PREAUTH`), and Unconstrained Delegation AD findings into Red Team reports.

## WPScan API Key Vault (`PUT /api/tools/wpscan/key`)

- Token stored exclusively inside OS `SecretVault` (Windows DPAPI / POSIX `0o600`), masked in UI (`Tool Manager`) with a Show/Hide toggle and live API validation (`POST /api/tools/wpscan/key/test`). Automatically scrubbed from stdout/stderr, logs, AI prompts, and HTML/DOCX/PDF exports.
