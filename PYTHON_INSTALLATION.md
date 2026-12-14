# Direct Python Installation & Execution (Mode 2 — `v2.0.0`)

Run CyberReconix directly from a cloned or downloaded source directory without Docker or package installation into `site-packages`. Both `python cyberreconix.py` and `python -m cyberreconix` operate from inside the repository or from any external working directory.

## Prerequisites

- Python `>= 3.11` (verified on Python `3.13` Windows and Python `3.14` Kali Linux)
- Node.js `>= 20` & npm (only needed when rebuilding `frontend/dist`)
- Optional external tools (`nmap`, `nuclei`, `trivy`, `gobuster`, `feroxbuster`, `httpx`, `sqlmap`, `ghauri`, `kiterunner`, `wpscan`, `netexec`, `bloodhound-python`) — missing binaries are reported transparently in `--check-tool-status` while internal CyberReconix fallbacks remain active.

## Automated Windows Setup

```powershell
.\scripts\install_windows.ps1
```

## Manual Setup (Windows)

```powershell
git clone https://github.com/VictorAzariah/CyberReconix.git cyberreconix
cd cyberreconix
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip setuptools wheel
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

cd frontend
npm.cmd install
npm.cmd run build
cd ..
```

## Launch & Stop Commands

```powershell
# Preflight and strictly read-only tool inventory check
.\.venv\Scripts\python.exe cyberreconix.py --doctor
.\.venv\Scripts\python.exe cyberreconix.py --check-tool-status

# Start foreground dashboard on 127.0.0.1:8742 and open browser
.\.venv\Scripts\python.exe cyberreconix.py --open-browser

# Or via module entrypoint + daemon mode
.\.venv\Scripts\python.exe -m cyberreconix --start --daemon --host 127.0.0.1 --port 8742
.\.venv\Scripts\python.exe -m cyberreconix --stop
```

## Running From a Different Working Directory

```powershell
$env:CYBERRECONIX_DATA_DIR = "D:\AssessmentData\CyberReconix"
python "C:\Users\user\Downloads\cyberreconix\cyberreconix.py" --start
```
