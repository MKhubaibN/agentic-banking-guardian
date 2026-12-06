# Run the project WITHOUT Docker on Windows (PowerShell). Needs: PostgreSQL 16, Python 3.10+, Node 20.19+ or 22.12+.
#
#   .\scripts\local.ps1 setup   # once: Python venv + packages, database "guardian" (schema, roles, seed), DB tests
#   .\scripts\local.ps1 api     # terminal 1: API on http://localhost:8000 (docs at /docs)
#   .\scripts\local.ps1 web     # terminal 2: web app on http://localhost:5173
#   .\scripts\local.ps1 demo    # terminal 3: scripted assistant; leaves approvals and a hold in the web app
#   .\scripts\local.ps1 test    # database tests + all Python tests
#   .\scripts\local.ps1 reset   # drop and rebuild the database (needed after any change in db\init)
#
# The PostgreSQL superuser (default "postgres") is asked for once per command; set $env:PGUSER and
# $env:PGPASSWORD to skip the prompt. Database passwords below are development-only (synthetic bank).
param([ValidateSet("setup", "reset", "api", "web", "demo", "test")][string]$Command = "setup")
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

$PgHost = if ($env:PGHOST) { $env:PGHOST } else { "localhost" }
$PgPort = if ($env:PGPORT) { $env:PGPORT } else { "5432" }
$PgUser = if ($env:PGUSER) { $env:PGUSER } else { "postgres" }
$AppDsn = "postgresql://guardian_app:guardian_app_dev@${PgHost}:${PgPort}/guardian"
$Py = Join-Path $Root ".venv\Scripts\python.exe"

function Find-Psql {
    $cmd = Get-Command psql -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    foreach ($v in 17, 16) {
        $p = Join-Path $env:ProgramFiles "PostgreSQL\$v\bin\psql.exe"
        if (Test-Path $p) { return $p }
    }
    throw "psql not found. Install PostgreSQL 16 (https://www.postgresql.org/download/windows/) or add its bin folder to PATH."
}

function Use-Superuser {
    if (-not $env:PGPASSWORD) {
        $s = Read-Host "Password for PostgreSQL user '$PgUser'" -AsSecureString
        $env:PGPASSWORD = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s))
    }
    $env:PGHOST = $PgHost; $env:PGPORT = $PgPort; $env:PGUSER = $PgUser
    $pw = [uri]::EscapeDataString($env:PGPASSWORD)
    return "postgresql://${PgUser}:${pw}@${PgHost}:${PgPort}"
}

function Invoke-Psql([string]$Database, [string[]]$Arguments) {
    & $script:Psql -d $Database -v ON_ERROR_STOP=1 -q @Arguments
    if ($LASTEXITCODE -ne 0) { throw "psql failed: $Arguments" }
}

function Ensure-Venv {
    if (-not (Test-Path $Py)) {
        Write-Host "Creating Python virtual environment in .venv ..."
        python -m venv .venv
        if ($LASTEXITCODE -ne 0) { throw "python not found: install Python 3.10+ and tick 'Add to PATH'" }
    }
    & $Py -m pip install --quiet --upgrade pip
    & $Py -m pip install --quiet -r requirements-dev.txt
    if ($LASTEXITCODE -ne 0) { throw "pip install failed" }
}

function Build-Database {
    $admin = Use-Superuser
    $exists = & $script:Psql -d postgres -tAc "SELECT 1 FROM pg_database WHERE datname = 'guardian'"
    if ($exists -eq "1") { throw "Database 'guardian' already exists. Use: .\scripts\local.ps1 reset" }
    Invoke-Psql "postgres" @("-c", "CREATE DATABASE guardian")
    foreach ($f in Get-ChildItem db\init\*.sql | Sort-Object Name) {
        Write-Host "  applying $($f.Name)"
        Invoke-Psql "guardian" @("-f", $f.FullName)
    }
    $env:PYTHONPATH = "src"
    & $Py -m guardian.seed --dsn "$admin/guardian"
    if ($LASTEXITCODE -ne 0) { throw "seeding failed" }
    Write-Host "Database tests:"
    Invoke-Psql "guardian" @("-f", "db\tests\schema_tests.sql")
}

$script:Psql = $null
switch ($Command) {
    "setup" {
        $script:Psql = Find-Psql
        Ensure-Venv
        Build-Database
        Write-Host "`nReady. Next: '.\scripts\local.ps1 api' in one terminal and '.\scripts\local.ps1 web' in another."
    }
    "reset" {
        $script:Psql = Find-Psql
        Use-Superuser | Out-Null
        Invoke-Psql "postgres" @("-c", "DROP DATABASE IF EXISTS guardian WITH (FORCE)")
        Build-Database
        Write-Host "`nRebuilt. Restart the API if it is running."
    }
    "api" {
        if (-not (Test-Path $Py)) { throw "Run '.\scripts\local.ps1 setup' first." }
        $env:PYTHONPATH = "src"
        $env:DATABASE_URL = $AppDsn
        & $Py -m uvicorn guardian.api.main:app --port 8000 --reload --reload-dir src
    }
    "web" {
        $node = Get-Command node -ErrorAction SilentlyContinue
        if (-not $node) { throw "Node.js not found: install Node 22 LTS from https://nodejs.org" }
        Set-Location frontend
        if (-not (Test-Path node_modules)) { npm install; if ($LASTEXITCODE -ne 0) { throw "npm install failed" } }
        npm run dev
    }
    "demo" {
        $env:PYTHONPATH = "src"
        $env:DATABASE_URL = $AppDsn
        & $Py -m guardian.demo --api http://localhost:8000/v1
    }
    "test" {
        $script:Psql = Find-Psql
        $admin = Use-Superuser
        Invoke-Psql "guardian" @("-f", "db\tests\schema_tests.sql")
        $env:PYTHONPATH = "src"
        $env:DATABASE_URL = $AppDsn
        $env:GUARDIAN_TEST_ADMIN_DSN = "$admin/postgres"
        & $Py -m pytest
    }
}
