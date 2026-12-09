# Installation Guide

## Windows 11 / Windows 10

1. **Install Python 3.11+** and **Node.js 20+**.
2. Clone or navigate to `AegisScope`:
   ```powershell
   cd C:\Users\user\Downloads\AegisScope
   python -m venv .venv
   .\.venv\Scripts\python.exe -m pip install --upgrade pip
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   ```
3. Build the React frontend:
   ```powershell
   cd frontend
   npm.cmd install
   npm.cmd run build
   cd ..
   ```
   *(If PowerShell blocks `npm.ps1` due to execution policy, use `npm.cmd`.)*
4. Launch AegisScope:
   ```powershell
   .\.venv\Scripts\python.exe aegisscope.py --open-browser
   ```

## Kali Linux / Debian / Ubuntu / WSL2

1. Install Python 3.11+, pip, venv, and Node.js:
   ```bash
   sudo apt update && sudo apt install -y python3 python3-venv python3-pip nodejs npm
   ```
2. Install optional external tools as needed:
   ```bash
   sudo apt install -y nmap dirb
   # Optional: trivy, nuclei, gobuster, feroxbuster
   ```
3. Set up the virtual environment and build the frontend:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   cd frontend && npm install && npm run build && cd ..
   python3 aegisscope.py --open-browser
   ```

## Wordlist Detection Order

AegisScope checks for directory wordlists in the following cross-platform order:
1. Custom wordlist configured in Settings or per-scan override
2. `/usr/share/dirb/wordlists/common.txt` (Kali/Linux)
3. `/usr/share/wordlists/dirb/common.txt`
4. `/usr/share/seclists/Discovery/Web-Content/common.txt`
5. `wordlists/common.txt` or `~/wordlists/common.txt`
6. Built-in safe baseline `wordlists/common_paths_safe.txt`
