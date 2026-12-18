$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
docker compose --profile ai down
Write-Host "FlawHawk Docker stack stopped (persistent volumes preserved)." -ForegroundColor Yellow
