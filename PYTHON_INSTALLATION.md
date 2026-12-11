# Direct Python Installation & Execution (Mode 2)

Run CyberReconix directly from a cloned or downloaded source directory without Docker or package installation into `site-packages`. Both `python cyberreconix.py` and `python -m cyberreconix` work from inside the repository or from any external working directory.

## Prerequisites

- Python `>= 3.11` (verified on Python `3.13` Windows and Python `3.14` Kali Linux)
- Node.js `>= 20` & npm (only required if rebuilding `frontend/dist`; pre-compiled assets are checked before serving)
- Optional native OS tools (`nmap`, `nuclei`, `trivy`, `gobuster`, `feroxbuster`, `httpx`, `sqlmap`, `wpscan`, `netexec`) — missing tools are surfaced clearly in `--check-tool-status` and built-in safe fallbacks remain active where supported.

## Automated Windows Setup

```powershell
.\scripts\install_windows.ps1
```

## Manual Setup (Windows)

> [!NOTE]
> Always create a virtual environment using the **base system Python executable** rather than nested inside an existing virtual environment (Windows Store Python copies `venvlauncher.exe` only from the base prefix).

```powershell
git clone https://github.com/VictorAzariah/CyberReconix.git
cd CyberReconix
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip setuptools wheel
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

# Optional frontend rebuild
cd frontend
npm.cmd install
npm.cmd run build
cd ..
```

## Manual Setup (Kali Linux / Debian / Ubuntu)

```bash
chmod +x scripts/setup_kali_wsl.sh
./scripts/setup_kali_wsl.sh
# Or manually:
python3 -m venv .venv_wsl
.venv_wsl/bin/python -m pip install --upgrade pip setuptools wheel
.venv_wsl/bin/python -m pip install -r requirements.txt
```

## Launch & Stop Commands

```powershell
# Preflight and read-only tool health check
.\.venv\Scripts\python.exe cyberreconix.py --doctor
.\.venv\Scripts\python.exe cyberreconix.py --check-tool-status

# Start foreground dashboard on 127.0.0.1:8742 and open browser
.\.venv\Scripts\python.exe cyberreconix.py --open-browser

# Or via module entrypoint (can be run from any working directory)
.\.venv\Scripts\python.exe -m cyberreconix --start --daemon --host 127.0.0.1 --port 8742
.\.venv\Scripts\python.exe -m cyberreconix --stop
```

## Running From a Different Working Directory

Set `PYTHONPATH` to the CyberReconix source root (or use the full path to `cyberreconix.py`), and optionally isolate data storage with `CYBERRECONIX_DATA_DIR`:

```powershell
$env:CYBERRECONIX_DATA_DIR = "D:\AssessmentData\CyberReconix"
python "C:\Users\user\Downloads\New folder\cyberreconix.py" --start
```
