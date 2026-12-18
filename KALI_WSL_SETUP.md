# Kali WSL Setup Guide (`v2.1.0`)

## Prerequisites

Ensure WSL2 (`kali-linux`) is available on Windows:
```powershell
wsl --list --verbose
```

FlawHawk respects non-interactive `sudo` (`sudo -n true`) when already configured in Kali WSL and never stores, prints, commits, or requests hardcoded sudo passwords inside repository files or scripts.

## Automated Setup Inside Kali WSL

From Windows PowerShell (use `--cd` with the project path, e.g. `C:\Users\user\Downloads\flawhawk` or your local clone directory):
```powershell
wsl --cd "C:\Users\user\Downloads\flawhawk" -d kali-linux -e bash -lc "chmod +x scripts/setup_kali_wsl.sh && ./scripts/setup_kali_wsl.sh"
```

Or interactively inside `wsl -d kali-linux`:
```bash
cd /mnt/c/Users/user/Downloads/flawhawk
chmod +x scripts/setup_kali_wsl.sh
./scripts/setup_kali_wsl.sh
```

What `scripts/setup_kali_wsl.sh` does:
1. Checks `sudo -n true` (falls back cleanly to interactive `sudo` only if required).
2. Updates apt metadata (`DEBIAN_FRONTEND=noninteractive`) and installs Python 3, `python3-venv`, `python3-pip`, `nmap`, `dnsutils`, `curl`, `git`, `nuclei`, `katana`, `httpx-toolkit`, `wapiti`, `whatweb`, `nikto`, `testssl.sh`, `sslscan`, `ssh-audit`, `dnsx`, `subfinder`, `enum4linux-ng`, `smbclient`, `ldap-utils`, `snmp`, `nfs-common`, `rpcbind`, `gobuster`, `feroxbuster`, `sqlmap`, `netexec`, `hydra`, `medusa`, and `dirb`.
3. Creates an isolated Linux virtual environment `.venv_wsl` alongside the repository without interfering with Windows `.venv` (avoiding PEP 668 system-package conflicts) and installs `requirements.txt` (`arjun`, `schemathesis`), `ssh-audit`, optional `offat`/`wapiti3`, native `bloodhound.py`/`bloodhound-python`, isolated `.venv_pynt_wsl` (`pyntcli`), and SHA-256 verified Kiterunner `v1.0.2` (`/usr/local/bin/kr`).

## Optional Extra Security Binaries in Kali

```bash
sudo -n apt-get update && sudo -n apt-get install -y amass wpscan zaproxy
# Optional Ghauri SQLi fallback inside venv:
.venv_wsl/bin/pip install git+https://github.com/r0oth3x49/ghauri.git
```

## Verify & Run Inside Kali WSL

```bash
# Read-only status & preflight diagnostics
.venv_wsl/bin/flawhawk --doctor
.venv_wsl/bin/flawhawk --check-tool-status

# Run integration + v2.0/v2.1 + real Kali Nmap loopback suite
PYTHONPATH=backend:backend/vendor/pathplunderer:backend/vendor/endpointgalaxy:. .venv_wsl/bin/python -m pytest -v backend/tests/test_v2_1_flawhawk.py backend/tests/test_integration_lab.py backend/tests/test_v2_features.py

# Start backend on 127.0.0.1:8742
.venv_wsl/bin/flawhawk --start --host 127.0.0.1 --port 8742
```

## PEP 668 Externally-Managed Systems & Self-Update

FlawHawk strongly recommends running inside `.venv_wsl` or Docker. If explicitly updating a system Python environment on Debian/Kali without a virtualenv, `--break-system-packages` is opt-in only via `flawhawk --update --break-system-packages` and is never passed silently.
