# Changelog

## v1.0.0 (2026-12-11)

### Added & Upgraded
- Rebranded platform from AegisScope to **CyberReconix v1.0**.
- **Three Verified Installation & Execution Modes**:
  - **Docker Compose**: 8-container modular stack (`postgres`, `redis`, `backend`, `frontend`, `worker-orchestrator`, `worker-network` with `CAP_NET_RAW`/`CAP_NET_ADMIN`, `worker-web`, `worker-cloud` with SHA-256 verified **Trivy v0.77.0**), plus optional `ollama` `--profile ai` and dynamic Nginx DNS resolver (`127.0.0.11`).
  - **Direct Python Execution**: `python cyberreconix.py` and `python -m cyberreconix` runnable from outside the repository directory.
  - **`setup.py` / `pip` Package Installation**: `setup.py` (`CyberReconixBuildPy`), `pyproject.toml`, and `MANIFEST.in` bundling `app/_pkg_data/wordlists` (69 files) and `app/_pkg_data/frontend/dist`, installing the standalone `cyberreconix` CLI entrypoint (`~/.cyberreconix/data` default data path).
- **Unified CLI & Updater**: Added `--version`, `--help`, `--start` (`--daemon`, `--docker`, `--host`, `--port`, `--open-browser`), `--stop`, `--doctor`, strictly read-only `--check-tool-status` (with exit codes `0`/`1`/`10`), `--update` (with authenticated `gh` fallback for private repositories, dirty-tree protection, semver downgrade prevention, SHA-256 backups, and rollback), `--update-tools` (preserving local PathPlunderer v4.3 & EndpointGalaxy v4.2.0), `--backup`, and `--restore`.
- **Pitch-Black SOC Dashboard Redesign**: True pitch-black `#000000` canvas (`#050505` sidebar, `#0A0A0A` panels, `#101010` elevated surfaces) with 13 structured navigation views (`Dashboard`, `Projects`, `Network Assessment`, `Web Assessment`, `Red Team Recon`, `Cloud Assessment`, `Brute Force`, `Vulnerabilities`, `Evidence`, `Reports`, `Tool Manager`, `AI Assistant`, `Settings`) plus real-time `Live Scanner`.
- **Integrated Recon & Posture Engines**: Bundled **PathPlunderer v4.3** (69 wordlists including `common.txt`) and **EndpointGalaxy v4.2.0**; Nmap Profiles A & B with reviewed non-destructive NSE allowlist; standard & non-standard port auditing (SSH/SMB/LDAP/FTP/SNMP/NFS/HTTP/TLS/DNS); 9-stage Red Team workflow; deterministic OWASP/CWE severity engine; and optional 3-mode AI (**OpenRouter**, **Ollama**, **`qwen3.5:2b`**).
- **Kali WSL & Automated QA**: Passwordless `sudo -n true` provisioning (`scripts/setup_kali_wsl.sh`) into `.venv_wsl`, HTML/DOCX/PDF project-level & scan-level reports with secret redaction, and an 8-file `pytest` suite including live loopback HTTP + Nmap integration tests.
