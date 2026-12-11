$ErrorActionPreference = "Stop"
Write-Host "=== CyberReconix Windows Setup ===" -ForegroundColor Cyan

$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if (-not (Test-Path ".venv")) {
    Write-Host "[1/3] Creating Python virtual environment..."
    python -m venv .venv
}

Write-Host "[2/3] Installing Python dependencies..."
& ".\.venv\Scripts\python.exe" -m pip install --upgrade pip
& ".\.venv\Scripts\python.exe" -m pip install -r requirements.txt

Write-Host "[3/3] Building React frontend..."
Push-Location frontend
& npm.cmd install
& npm.cmd run build
Pop-Location

Write-Host ""
Write-Host "CyberReconix installation complete." -ForegroundColor Green
Write-Host "Native start:  .\.venv\Scripts\python.exe cyberreconix.py --open-browser"
Write-Host "Docker start:  docker compose up -d --build"
