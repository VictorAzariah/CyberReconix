# CyberReconix CLI Reference (`v2.0.0`)

The unified CLI entrypoint works identically across all three installation modes:
- **Docker**: `docker compose exec -T backend python -m cyberreconix <flags>`
- **Direct Python**: `python cyberreconix.py <flags>` or `python -m cyberreconix <flags>`
- **`setup.py` / `pip`**: `cyberreconix <flags>`

*(Running `cyberreconix` with no flags starts the foreground server on `127.0.0.1:8742`.)*

## Global Flags

| Flag | Description | Exit Codes |
| --- | --- | --- |
| `--version` | Show installed version (`CyberReconix v2.0.0`). | `0` |
| `-h`, `--help` | Show complete CLI usage and exit. | `0` |
| `--json` | Emit machine-readable JSON (`--check-tool-status`, `--doctor`, `--update`, `--update-tools`, `--backup`, `--restore`). | `0` / mode code |
| `--yes` | Non-interactive confirmation for `--update`, `--update-tools`, or `--restore`. | Mode code |
| `--break-system-packages` | **Explicit opt-in only** during `--update` when upgrading packages on PEP 668 externally-managed Linux hosts without a virtualenv. Never enabled automatically. | Mode code |

## Lifecycle Commands

| Command | Description |
| --- | --- |
| `cyberreconix --start [--daemon] [--host 127.0.0.1] [--port 8742] [--open-browser]` | Start native FastAPI + bundled React UI (`127.0.0.1` default). Use `--daemon` to detach and track PID under `<data_dir>/cyberreconix.pid`. |
| `cyberreconix --start --docker` | Start the 8-container Docker Compose cluster (`docker compose up -d --build`). |
| `cyberreconix --stop` | Stop the tracked native daemon cleanly via PID termination (never stops Docker unless `--docker` is passed). |
| `cyberreconix --stop --docker` | Run `docker compose down` while preserving persistent volumes. |

## Diagnostics & Tool Inspection

| Command | Description | Exit Codes |
| --- | --- | --- |
| `cyberreconix --doctor [--json]` | Read-only environment diagnostic checking Python version, virtualenv status, core Python packages (`12/12`), built frontend bundle, bundled wordlists (`74`), Docker daemon availability, Kali WSL passwordless `sudo`, and security binaries (`41` tracked tools). | `0` if runtime healthy; `1` if missing core Python dependencies |
| `cyberreconix --check-tool-status [--strict] [--json]` | **Strictly read-only.** Reports each tool's installation state, version, latest known version, executable location, install method, dependency status, Docker worker availability, Kali WSL availability, and update status without modifying system state. | `0` healthy / optional missing; `1` mandatory tool missing; `10` optional tool missing with `--strict` |

## Application & Tool Updates

| Command | Description |
| --- | --- |
| `cyberreconix --update [--repo owner/repo] [--yes] [--docker] [--break-system-packages]` | Checks GitHub release tags (using `gh` fallback for private repos), blocks downgrades and uncommitted dirty trees, creates a SHA-256 backup under `<data_dir>/backups`, upgrades Git/pip/Docker, runs DB migrations, and rolls back on failure. |
| `cyberreconix --update-tools [--tools t1,t2] [--yes] [--docker]` | Updates external binaries cleanly while **preserving bundled PathPlunderer v4.3, EndpointGalaxy v4.3.0, and 74 wordlists**. Logs results to `<data_dir>/task_logs/tool_updates.log`. |

## Backup & Restore

| Command | Description |
| --- | --- |
| `cyberreconix --backup [--label TAG]` | Creates a SHA-256 verified ZIP archive containing SQLite DB, settings, evidence, scan logs, and exported reports under `<data_dir>/backups`. |
| `cyberreconix --restore <filename_or_path> [--yes]` | Creates a `pre_restore_safety` ZIP backup first, then restores archive contents cleanly (`0` on success, `1` if missing). |
