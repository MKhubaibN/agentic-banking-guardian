# Helper for Windows PowerShell. Usage: .\scripts\dev.ps1 up | seed | test | reset | demo | down | logs
param([ValidateSet("up", "seed", "test", "reset", "demo", "down", "logs")][string]$Command = "up")
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")

function Up    { docker compose up -d --build; if ($LASTEXITCODE) { exit 1 } }
function Seed  { docker compose run --rm api python -m guardian.seed; if ($LASTEXITCODE) { exit 1 } }
function Test {
    docker compose exec -T db psql -U guardian -d guardian -v ON_ERROR_STOP=1 -f /tests/schema_tests.sql
    if ($LASTEXITCODE) { exit 1 }
    docker compose run --rm api pytest
    if ($LASTEXITCODE) { exit 1 }
}

switch ($Command) {
    "up"    { Up; Write-Host "App: http://localhost:5173   API: http://localhost:8000/docs" }
    "seed"  { Seed }
    "test"  { Test }
    "reset" { docker compose down -v; Up; Seed; Write-Host "Fresh bank seeded. App: http://localhost:5173" }
    "demo"  { docker compose run --rm api python -m guardian.demo --api http://api:8000/v1 --agent-api http://agent-gateway:8100
              Write-Host "Now sign or decline at http://localhost:5173/#approvals and watch http://localhost:5173/#holds" }
    "down"  { docker compose down }
    "logs"  { docker compose logs -f api }
}
