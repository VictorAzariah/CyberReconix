# Kali WSL Setup Guide

## Prerequisites

Ensure WSL2 (`kali-linux`) is available on Windows:
```powershell
wsl --list --verbose
```

CyberReconix respects standard non-interactive `sudo` (`sudo -n true`) when already configured in Kali WSL and never stores, prints, commits, or requests hardcoded sudo passwords inside repository files or scripts.

## Automated Setup Inside Kali WSL

From Windows PowerShell (note `--cd` avoids space-quoting issues on folders named `"New folder"`):
```powershell
wsl --cd "C:\Users\user\Downloads\New folder" -d kali-linux -e bash -lc "chmod +x scripts/setup_kali_wsl.sh && ./scripts/setup_kali_wsl.sh"
```

Or interactively inside `wsl -d kali-linux`:
```bash
cd "/mnt/c/Users/user/Downloads/New folder"
chmod +x scripts/setup_kali_wsl.sh
./scripts/setup_kali_wsl.sh
```

What `scripts/setup_kali_wsl.sh` does:
1. Checks `sudo -n true` (falls back gracefully to interactive `sudo` only if required).
2. Updates packages with `DEBIAN_FRONTEND=noninteractive` and installs Python 3, `python3-venv`, `python3-pip`, `nmap`, `dnsutils`, `curl`, `git`, `nuclei`, `katana`, `httpx-toolkit`, `wapiti`, `whatweb`, `nikto`, `testssl.sh`, `sslscan`, `ssh-audit`, `dnsx`, `subfinder`, `enum4linux-ng`, `smbclient`, `ldap-utils`, `snmp`, `nfs-common`, `rpcbind`, `gobuster`, `feroxbuster`, `sqlmap`, `netexec`, `hydra`, `medusa`, and `dirb`.
3. Creates an isolated Linux virtual environment `.venv_wsl` alongside the repository without overwriting Windows `.venv`.
4. Installs `requirements.txt`, `offat`, `wapiti3`, `ssh-audit`, and prepares `.venv_wsl/bin/python cyberreconix.py`.

## Optional Extra Kali Security Binaries

```bash
sudo -n apt-get update && sudo -n apt-get install -y amass wpscan zaproxy
```

## Verify & Run Inside Kali WSL

```bash
# Read-only status & preflight diagnostics
.venv_wsl/bin/cyberreconix --doctor
.venv_wsl/bin/cyberreconix --check-tool-status

# Run full pytest suite including real Kali Nmap loopback test
PYTHONPATH=backend:. .venv_wsl/bin/python -m pytest -v backend/tests

# Start backend on 127.0.0.1:8742
.venv_wsl/bin/cyberreconix --start --host 127.0.0.1 --port 8742
```

## Docker-to-WSL2 Integration

When Docker Desktop (WSL2 backend) is running on Windows, both Windows PowerShell and Kali WSL can manage the same CyberReconix Docker cluster (`docker compose up -d --build`).
