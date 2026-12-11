# Troubleshooting Guide

## 1. Windows Store Python `venv` Error (`Unable to copy ... venvlauncher.exe`)
- **Symptom**: Running `.\.venv\Scripts\python.exe -m venv <new_venv>` from inside an existing `.venv` fails on Windows Store Python 3.13 because `sys.prefix` points to `.venv` rather than the base installation.
- **Fix**: Create new virtual environments using your base system `python.exe`:
  ```powershell
  $basePy = (.\.venv\Scripts\python.exe -c "import sys; print(sys._base_executable)")
  & $basePy -m venv my_new_venv
  ```

## 2. Private GitHub Repository Shows HTTP 404 During Update Check
- **Symptom**: Unauthenticated `api.github.com` requests return `404 Not Found` for private repositories like `VictorAzariah/CyberReconix`.
- **Fix**: CyberReconix automatically falls back to authenticated GitHub CLI (`gh api`) when present on `PATH`. Authenticate once with:
  ```powershell
  gh auth login
  ```
  (Tokens are never written to logs, reports, or frontend storage.)

## 3. WSL Path Errors on Folders Containing Spaces (`"New folder"`)
- **Symptom**: `wsl bash -lc "cd '/mnt/c/.../New folder'"` fails when invoked from PowerShell because PowerShell strips nested inner quotes before passing to WSL.
- **Fix**: Always pass `--cd`:
  ```powershell
  wsl --cd "C:\Users\user\Downloads\New folder" -d kali-linux -e bash -lc ".venv_wsl/bin/cyberreconix --doctor"
  ```

## 4. `setup.py install` vs `pip install .` Warnings
- **Symptom**: Recent `setuptools` emits deprecation notices for legacy `python setup.py install` or `project.license` table formatting.
- **Fix**: Both `python setup.py install` and `pip install . --no-build-isolation` work cleanly; pre-install `setuptools>=68.0`, `wheel`, and `-r requirements.txt` inside the target environment before `--no-build-isolation`.

## 5. High RAM Guardrail (`max_ram_percent_threshold`) on 16 GB Laptops
- **Symptom**: Running Docker Desktop + WSL2 + local browser simultaneously on a 16 GB laptop pushes host RAM past `88–94%`, causing task scheduling headroom waits (~4s).
- **Fix**: CyberReconix ships with `max_ram_percent=94.0` and bounded 4s admission check. Close unused Docker profiles (keep `--profile ai` stopped when not actively querying Ollama) or adjust resource limits under **Settings** → **Global Scan & Concurrency Guardrails**.

## 6. Nginx Frontend Shows 502 Bad Gateway Right After Restart
- **Fix**: `docker/nginx.conf` uses Docker's internal DNS resolver (`127.0.0.11 valid=10s`) so Nginx recovers within seconds after `backend` restarts without requiring a manual `frontend` restart. Wait 5–10s for `cyberreconix-backend` healthcheck to transition to `(healthy)` (`docker compose ps`).

## 7. PowerShell Pipe Encoding Issue With `--json`
- **Symptom**: Piping CLI JSON output directly in Windows PowerShell 5.1 (`cli --doctor --json | python -c ...`) fails with `Unexpected UTF-8 BOM`.
- **Fix**: Either parse via PowerShell `ConvertFrom-Json` (`(cyberreconix --backup | Out-String | ConvertFrom-Json)`) or run Python `subprocess.check_output([...])` directly.
