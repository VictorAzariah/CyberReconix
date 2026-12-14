# Troubleshooting Guide (`v2.0.0`)

## 1. Windows Store Python `venv` Error (`Unable to copy ... venvlauncher.exe`)
- **Symptom**: Running `.venv\Scripts\python.exe -m venv <new_venv>` from inside an existing `.venv` fails on Windows Store Python 3.13 because `sys.prefix` points to `.venv`.
- **Fix**: Create new virtual environments using the base system `python.exe`:
  ```powershell
  $basePy = (.\.venv\Scripts\python.exe -c "import sys; print(sys._base_executable)")
  & $basePy -m venv my_new_venv
  ```

## 2. Private GitHub Repository Shows HTTP 404 During Update Check
- **Symptom**: Unauthenticated `api.github.com` requests return `404` for private repositories.
- **Fix**: CyberReconix falls back automatically to authenticated GitHub CLI (`gh api`). Authenticate with `gh auth login`. (Tokens are never written to logs or reports.)

## 3. WSL Path Errors on Folders Containing Spaces
- **Symptom**: `wsl bash -lc "cd '/mnt/c/.../Folder With Spaces'"` strips nested quotes when invoked from PowerShell.
- **Fix**: Rename/clone into `C:\Users\user\Downloads\cyberreconix` OR pass `--cd`:
  ```powershell
  wsl --cd "C:\Users\user\Downloads\cyberreconix" -d kali-linux -e bash -lc ".venv_wsl/bin/cyberreconix --doctor"
  ```

## 4. PEP 668 `externally-managed-environment` on Debian/Kali During `--update`
- **Fix**: Run CyberReconix inside `.venv_wsl` (recommended via `scripts/setup_kali_wsl.sh`). Only if upgrading a non-virtualenv system Python install explicitly, pass `--break-system-packages` to `cyberreconix --update --break-system-packages`.

## 5. High RAM Usage With Local LLMs (`qwen3.5:9b`) or Docker
- **Fix**: Use lightweight `qwen3.5:2b` (~1.3 GB quantized) instead of 9B on 16 GB RAM hosts, keep Ollama `--profile ai` stopped unless needed, and note that `AIService` passes `"think": False` for `qwen3` models for sub-5s replies on CPU/iGPU.

## 6. Container Name Conflict After Renaming / Upgrading Docker Compose
- **Symptom**: `Container "/cyberreconix-redis" is already in use` when migrating from an older project name.
- **Fix**: Stop old stack cleanly without deleting volumes (`docker compose -p newfolder down`), then bring up the standardized stack (`docker compose up -d`).

## 7. Nginx Frontend Shows 502 Bad Gateway Right After Restart
- **Fix**: `docker/nginx.conf` uses Docker's internal DNS resolver (`127.0.0.11 valid=10s`), recovering within ~5–10s as soon as `cyberreconix-backend` healthcheck turns `(healthy)`.
