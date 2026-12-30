<#
.SYNOPSIS
    AEGIS ONE â€” Development Environment Launcher (Foreground & Detached)
.DESCRIPTION
    Starts and monitors PostgreSQL 16 (aegis-pg16-test), Redis (aegis-redis-test),
    FastAPI backend (127.0.0.1:8000), and Vite frontend (127.0.0.1:3000).
    Use -Detached so backend/frontend survive closing the launching terminal.
    Use -Watchdog to run a bounded retry/backoff recovery loop for managed processes.
    Preserves existing containers, volumes, and .env.
#>

param(
    [switch]$Detached,
    [switch]$Watchdog
)

$ErrorActionPreference = "Stop"
$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $RootDir

$VenvPython = Join-Path $RootDir ".venv\Scripts\python.exe"
$FrontendDir = Join-Path $RootDir "frontend"
$LogsDir = Join-Path $RootDir "logs"
$StateFile = Join-Path $LogsDir "aegis-state.json"
$WatchdogLog = Join-Path $LogsDir "watchdog.log"

if (-not (Test-Path $VenvPython)) {
    Write-Error "[ERROR] Python virtual environment not found at $VenvPython"
    exit 1
}
if (-not (Test-Path (Join-Path $FrontendDir "package.json"))) {
    Write-Error "[ERROR] Frontend package.json not found in $FrontendDir"
    exit 1
}
if (-not (Test-Path $LogsDir)) {
    New-Item -ItemType Directory -Path $LogsDir | Out-Null
}

$BackendLog = Join-Path $LogsDir "backend.log"
$BackendErrLog = Join-Path $LogsDir "backend.err.log"
$FrontendLog = Join-Path $LogsDir "frontend.log"
$FrontendErrLog = Join-Path $LogsDir "frontend.err.log"

function Test-PortListening([int]$Port) {
    $conn = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
    return ($null -ne $conn)
}

function Write-WatchdogLog([string]$Message) {
    $ts = (Get-Date).ToUniversalTime().ToString("o")
    Add-Content -Path $WatchdogLog -Value "[$ts] $Message" -ErrorAction SilentlyContinue
}

function Save-AegisState($StateObj) {
    $StateObj | ConvertTo-Json -Depth 4 | Set-Content -Path $StateFile -Encoding UTF8
}

function New-TrackedEntry($Proc, [string]$Role) {
    return [ordered]@{
        role      = $Role
        pid       = $Proc.Id
        startTime = $Proc.StartTime.ToUniversalTime().ToString("o")
        name      = $Proc.ProcessName
    }
}

function Start-BackendProc([bool]$IsDetached) {
    $params = @{
        FilePath               = $VenvPython
        ArgumentList           = @("-m", "uvicorn", "backend.app.main:app", "--host", "127.0.0.1", "--port", "8000")
        WorkingDirectory       = $RootDir
        RedirectStandardOutput = $BackendLog
        RedirectStandardError  = $BackendErrLog
        PassThru               = $true
    }
    if ($IsDetached) {
        $params.WindowStyle = "Hidden"
    } else {
        $params.NoNewWindow = $true
    }
    return Start-Process @params
}

function Start-FrontendProc([bool]$IsDetached) {
    $params = @{
        FilePath               = "npm.cmd"
        ArgumentList           = @("run", "dev", "--", "--host", "127.0.0.1", "--port", "3000")
        WorkingDirectory       = $FrontendDir
        RedirectStandardOutput = $FrontendLog
        RedirectStandardError  = $FrontendErrLog
        PassThru               = $true
    }
    if ($IsDetached) {
        $params.WindowStyle = "Hidden"
    } else {
        $params.NoNewWindow = $true
    }
    return Start-Process @params
}

# 1. Verify native PostgreSQL 16 service
$pgService = Get-Service -Name "postgresql-x64-16" -ErrorAction SilentlyContinue
if ($null -eq $pgService) {
    Write-Host "[ERROR] Native PostgreSQL 16 service not found." -ForegroundColor Red
    exit 1
}
if ($pgService.Status -ne "Running") {
    Write-Host "[ERROR] PostgreSQL service is not running. Start it manually, then retry." -ForegroundColor Red
    exit 1
}
if (-not (Test-PortListening 5432)) {
    Write-Host "[ERROR] PostgreSQL service is running but port 5432 is not listening." -ForegroundColor Red
    exit 1
}
Write-Host "[DATABASE] Native PostgreSQL 16 ready on port 5432." -ForegroundColor Green

# 2. Redis is optional; backend has an in-memory fallback
$redisConfigured = Select-String -Path (Join-Path $RootDir ".env") -Pattern '^\s*RATE_LIMIT_REDIS_URL\s*=\s*.+\S' -Quiet -ErrorAction SilentlyContinue
if ($redisConfigured) {
    if (Test-PortListening 6379) {
        Write-Host "[REDIS] Port 6379 is listening; backend will attempt Redis." -ForegroundColor Green
    } else {
        Write-Host "[REDIS] Not available; backend will use its in-memory rate-limit fallback." -ForegroundColor Yellow
    }
} else {
    Write-Host "[REDIS] Not configured; backend will use its in-memory rate-limit fallback." -ForegroundColor Gray
}
$StartedProcs = @()
$State = [ordered]@{
    backend  = $null
    frontend = $null
    watchdog = $null
}
if (Test-Path $StateFile) {
    try {
        $existing = Get-Content $StateFile -Raw | ConvertFrom-Json
        if ($existing.backend) { $State.backend = $existing.backend }
        if ($existing.frontend) { $State.frontend = $existing.frontend }
        if ($existing.watchdog) { $State.watchdog = $existing.watchdog }
    } catch {}
}

$ShouldCleanup = -not $Detached

try {
    # 4. Start Backend if port 8000 is free
    if (Test-PortListening 8000) {
        Write-Host "[BACKEND] Port 8000 already listening. Reusing existing backend." -ForegroundColor Yellow
    } else {
        Write-Host "[BACKEND] Starting FastAPI on http://127.0.0.1:8000 (detached=$Detached)..." -ForegroundColor Cyan
        $bProc = Start-BackendProc -IsDetached $Detached.IsPresent
        $StartedProcs += $bProc
        $State.backend = New-TrackedEntry -Proc $bProc -Role "backend"
        Save-AegisState $State
    }

    # 5. Start Frontend if port 3000 is free
    if (Test-PortListening 3000) {
        Write-Host "[FRONTEND] Port 3000 already listening. Reusing existing frontend." -ForegroundColor Yellow
    } else {
        Write-Host "[FRONTEND] Starting Vite on http://127.0.0.1:3000 (detached=$Detached)..." -ForegroundColor Cyan
        $fProc = Start-FrontendProc -IsDetached $Detached.IsPresent
        $StartedProcs += $fProc
        $State.frontend = New-TrackedEntry -Proc $fProc -Role "frontend"
        Save-AegisState $State
    }

    # 6. Verify HTTP readiness
    $backendOk = $false
    for ($i = 0; $i -lt 20; $i++) {
        try {
            $r = Invoke-WebRequest -Uri "http://127.0.0.1:8000/healthz/readiness" -UseBasicParsing -TimeoutSec 2
            if ($r.StatusCode -eq 200) { $backendOk = $true; break }
        } catch {}
        Start-Sleep -Seconds 1
    }
    if (-not $backendOk) {
        Write-Host "[ERROR] Backend failed HTTP liveness check. See $BackendErrLog" -ForegroundColor Red
        exit 1
    }
    Write-Host "[BACKEND] Application startup complete (HTTP 200)" -ForegroundColor Green

    $frontendOk = $false
    for ($i = 0; $i -lt 20; $i++) {
        try {
            $r = Invoke-WebRequest -Uri "http://127.0.0.1:3000" -UseBasicParsing -TimeoutSec 2
            if ($r.StatusCode -eq 200) { $frontendOk = $true; break }
        } catch {}
        Start-Sleep -Seconds 1
    }
    if (-not $frontendOk) {
        Write-Host "[ERROR] Frontend failed HTTP readiness check. See $FrontendErrLog" -ForegroundColor Red
        exit 1
    }
    Write-Host "[FRONTEND] VITE ready (HTTP 200)" -ForegroundColor Green

    Write-Host ""
    Write-Host "=== AEGIS ONE READY ===" -ForegroundColor Green
    Write-Host "  Dashboard     : http://127.0.0.1:3000"
    Write-Host "  Backend Health: http://127.0.0.1:8000/healthz/readiness"
    Write-Host "  API Docs      : http://127.0.0.1:8000/docs"
    Write-Host "  Logs          : $LogsDir"
    Write-Host "  State File    : $StateFile"

    if ($Detached) {
        Write-Host "[DETACHED] Backend and frontend are running independently of this terminal." -ForegroundColor Cyan
        Write-Host "           Check status: .\status-aegis.ps1"
        Write-Host "           Stop safely : .\stop-aegis.ps1"
        exit 0
    }

    if ($Watchdog) {
        Write-Host "[WATCHDOG] Bounded recovery enabled (max 3 restarts/service, backoff 2s/4s/8s)." -ForegroundColor Cyan
        Write-WatchdogLog "Watchdog started (PID $PID)."
        $State.watchdog = [ordered]@{
            role      = "watchdog"
            pid       = $PID
            startTime = (Get-Process -Id $PID).StartTime.ToUniversalTime().ToString("o")
            name      = (Get-Process -Id $PID).ProcessName
        }
        Save-AegisState $State
    }

    Write-Host "Press Ctrl+C to stop backend/frontend (Docker containers will remain running)." -ForegroundColor Cyan

    $backendRestarts = 0
    $frontendRestarts = 0
    $maxRestarts = 3

    while ($true) {
        Start-Sleep -Seconds 5
        if ($Watchdog) {
            if (-not (Test-PortListening 8000)) {
                if ($backendRestarts -lt $maxRestarts) {
                    $delay = [Math]::Pow(2, $backendRestarts + 1)
                    Write-WatchdogLog "Backend down. Restart attempt $($backendRestarts + 1)/$maxRestarts in ${delay}s."
                    Start-Sleep -Seconds $delay
                    $bProc = Start-BackendProc -IsDetached $true
                    $StartedProcs += $bProc
                    $State.backend = New-TrackedEntry -Proc $bProc -Role "backend"
                    Save-AegisState $State
                    $backendRestarts++
                } else {
                    Write-WatchdogLog "Backend reached max restarts ($maxRestarts). Halting auto-restart."
                }
            }
            if (-not (Test-PortListening 3000)) {
                if ($frontendRestarts -lt $maxRestarts) {
                    $delay = [Math]::Pow(2, $frontendRestarts + 1)
                    Write-WatchdogLog "Frontend down. Restart attempt $($frontendRestarts + 1)/$maxRestarts in ${delay}s."
                    Start-Sleep -Seconds $delay
                    $fProc = Start-FrontendProc -IsDetached $true
                    $StartedProcs += $fProc
                    $State.frontend = New-TrackedEntry -Proc $fProc -Role "frontend"
                    Save-AegisState $State
                    $frontendRestarts++
                } else {
                    Write-WatchdogLog "Frontend reached max restarts ($maxRestarts). Halting auto-restart."
                }
            }
        } else {
            foreach ($p in $StartedProcs) {
                if ($p.HasExited) {
                    Write-Host "[WARN] Managed process $($p.Id) exited with code $($p.ExitCode)." -ForegroundColor Yellow
                }
            }
        }
    }
}
finally {
    if ($ShouldCleanup -and $StartedProcs.Count -gt 0) {
        Write-Host "[SHUTDOWN] Stopping launcher-managed backend/frontend processes..." -ForegroundColor Yellow
        foreach ($p in $StartedProcs) {
            if (-not $p.HasExited) {
                Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
            }
        }
        Remove-Item -Path $StateFile -Force -ErrorAction SilentlyContinue
    }
}
