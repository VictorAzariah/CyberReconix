param([switch]$WithAI, [switch]$Native)
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if ($Native) {
    & ".\.venv\Scripts\python.exe" cyberreconix.py --open-browser
    exit $LASTEXITCODE
}

if ($WithAI) {
    docker compose --profile ai up -d --build
} else {
    docker compose up -d --build
}
Write-Host "CyberReconix Docker stack running at http://127.0.0.1:3000 (API: http://127.0.0.1:8742)" -ForegroundColor Green
