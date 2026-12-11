$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
docker compose --profile ai down
Write-Host "CyberReconix Docker stack stopped (persistent volumes preserved)." -ForegroundColor Yellow
