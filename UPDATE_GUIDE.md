# Update, Backup & Restore Guide (`v2.0.0`)

## Application Self-Update (`cyberreconix --update`)

Check and apply CyberReconix releases across Docker, Direct Python, or `pip` / `setup.py` installations:

```powershell
# Interactive check & confirmation prompt
cyberreconix --update

# Non-interactive confirmation after reviewing release notes
cyberreconix --update --yes

# Docker Compose deployment upgrade (preserves volumes)
cyberreconix --update --docker --yes

# Opt-in flag when updating non-venv system Python on PEP 668 Linux hosts
cyberreconix --update --yes --break-system-packages
```

### Safety & Rollback Pipeline

1. Detects the current install mode (`docker`, `direct_python`, or `pip_package`) and `origin` Git remote.
2. Checks published GitHub release tags (`api.github.com`, plus authenticated `gh api` fallback for private repositories).
3. Refuses silent downgrades (`target_tag < current_version`).
4. Refuses to pull/merge over uncommitted Git changes (`git status --porcelain`).
5. Creates a SHA-256 verified ZIP archive (`pre_upgrade`) under `<data_dir>/backups` preserving DB records, settings, evidence artifacts, screenshots, and reports.
6. Updates dependencies / rebuilds affected Docker images (`docker compose up -d --build`) without deleting persistent volumes, runs additive migrations (`init_schema()`), and rolls back automatically on failure.

## Security Tool Updates (`cyberreconix --update-tools`)

Update external security binaries independently without overwriting bundled local `PathPlunderer v4.3` or `EndpointGalaxy v4.3.0`:

```powershell
cyberreconix --update-tools
cyberreconix --update-tools --tools trivy,nmap --yes
cyberreconix --update-tools --docker --yes
```

- Uses official upstream installers (`apt-get`, `winget`, `pip`, checksum-verified GitHub releases).
- Logs per-tool results to `task_logs/tool_updates.log` without aborting remaining tools if one update fails.

## Backup & Restore Scan History

```powershell
cyberreconix --backup --label weekly_backup
cyberreconix --restore cyberreconix_weekly_backup_20261214_120000.zip --yes

# Docker PostgreSQL logical dump & restore
docker exec cyberreconix-postgres pg_dump -U cyberreconix cyberreconix > cyberreconix_pg_backup.sql
Get-Content cyberreconix_pg_backup.sql | docker exec -i cyberreconix-postgres psql -U cyberreconix cyberreconix
```
