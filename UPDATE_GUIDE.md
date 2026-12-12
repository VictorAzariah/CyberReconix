# Update, Backup & Restore Guide

## Application Self-Update (`cyberreconix --update`)

Check and apply CyberReconix releases across Docker, Direct Python, or `pip` / `setup.py` installations:

```powershell
# Interactive check & confirmation prompt
cyberreconix --update

# Non-interactive confirmation after reviewing release notes
cyberreconix --update --yes

# Docker Compose deployment upgrade (preserves volumes)
cyberreconix --update --docker --yes
```

### How Safety & Rollback Work

1. Detects the current install mode (`docker`, `direct_python`, or `pip_package`) and `origin` Git remote.
2. Checks latest published release tags (`api.github.com`, with authenticated `gh api` fallback for private repositories).
3. Refuses downgrades (`target_tag < current_version`).
4. Refuses to pull/merge over uncommitted Git changes (`git status --porcelain`).
5. Creates a SHA-256 verified ZIP archive (`pre_upgrade`) under `<data_dir>/backups` preserving DB records, settings, evidence artifacts, screenshots, and reports.
6. Updates dependencies / rebuilds affected Docker images (`docker compose up -d --build`) without deleting persistent volumes, runs `init_schema()`, and rolls back on non-zero failure.

## Dashboard Updater

Open **Settings** → **Application Updates & Backups** → **Check for Updates**. If a newer tag is detected, click **Apply Verified Update**.

## Security Tool Updates (`cyberreconix --update-tools`)

Update external security binaries independently without overwriting bundled local `PathPlunderer v4.3` or `EndpointGalaxy v4.2.0`:

```powershell
# Interactive per-tool status & update
cyberreconix --update-tools

# Target specific tools without prompting
cyberreconix --update-tools --tools trivy,nmap --yes

# Rebuild Docker worker tools cleanly
cyberreconix --update-tools --docker --yes
```

- Uses official upstream installers (`apt-get`, `winget`, pinned checksum-verified GitHub releases such as `Trivy v0.77.0`, `Nuclei v3.11.1`, `Katana v1.9.0`, `httpx v1.13.1`, `Subfinder v2.17.0`, `dnsx v1.3.1`, and `Gobuster v3.8.2` verified with `sha256sum -c`).
- Individual tool update failures are recorded cleanly in `task_logs/tool_updates.log` without aborting remaining tools.

## Backup & Restore Scan History

```powershell
# Create ZIP backup (SQLite / settings / evidence / screenshots / reports)
cyberreconix --backup --label weekly_backup

# Restore archive (automatically writes a pre_restore_safety ZIP first)
cyberreconix --restore cyberreconix_weekly_backup_20261211_120000.zip --yes

# Docker PostgreSQL logical dump & restore
docker exec cyberreconix-postgres pg_dump -U cyberreconix cyberreconix > cyberreconix_pg_backup.sql
Get-Content cyberreconix_pg_backup.sql | docker exec -i cyberreconix-postgres psql -U cyberreconix cyberreconix
```
