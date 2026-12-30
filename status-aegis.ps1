<#
.SYNOPSIS
    AEGIS ONE â€” Read-Only Infrastructure & Process Status Checker
.DESCRIPTION
    Reports Docker Engine, PostgreSQL (aegis-pg16-test), Redis (aegis-redis-test),
    tracked AEGIS backend/frontend process state, ports, HTTP health endpoints,
    and log locations. Never prints credentials or secrets.
#>

$ErrorActionPreference = "Continue"
$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$LogsDir = Join-Path $RootDir "logs"
$StateFile = Join-Path $LogsDir "aegis-state.json"

function Test-PortListening([int]$Port) {
    $conn = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
    return ($null -ne $conn)
}

function Test-HttpOk([string]$Url) {
    try {
        $resp = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 3 -ErrorAction Stop
        return "HTTP $($resp.StatusCode)"
    } catch {
        return "UNREACHABLE"
    }
}

Write-Host "=== AEGIS ONE STATUS ===" -ForegroundColor Cyan

# 1. Native PostgreSQL 16
$pgService = Get-Service -Name "postgresql-x64-16" -ErrorAction SilentlyContinue
if ($null -ne $pgService -and $pgService.Status -eq "Running" -and (Test-PortListening 5432)) {
    Write-Host "[POSTGRES]  Native PostgreSQL 16 RUNNING (port 5432 listening)" -ForegroundColor Green
} else {
    Write-Host "[POSTGRES]  Native PostgreSQL 16 unavailable or port 5432 not listening" -ForegroundColor Red
}

# 2. Optional Redis
$redisConfigured = Select-String -Path (Join-Path $RootDir ".env") -Pattern '^\s*RATE_LIMIT_REDIS_URL\s*=\s*.+\S' -Quiet -ErrorAction SilentlyContinue
if ($redisConfigured -and (Test-PortListening 6379)) {
    Write-Host "[REDIS]     Configured; port 6379 listening (backend connection still needs verification)" -ForegroundColor Green
} elseif ($redisConfigured) {
    Write-Host "[REDIS]     Unavailable; backend in-memory rate-limit fallback expected" -ForegroundColor Yellow
} else {
    Write-Host "[REDIS]     Not configured; optional in-memory fallback" -ForegroundColor Gray
}
# 4. Tracked Processes
if (Test-Path $StateFile) {
    try {
        $state = Get-Content $StateFile -Raw | ConvertFrom-Json
        foreach ($role in @("backend", "frontend", "watchdog")) {
            $entry = $state.$role
            if ($null -ne $entry -and $null -ne $entry.pid) {
                $proc = Get-Process -Id ([int]$entry.pid) -ErrorAction SilentlyContinue
                $alive = $false
                if ($null -ne $proc) {
                    $alive = $true
                    if ($entry.startTime) {
                        $expected = [datetime]::Parse($entry.startTime).ToUniversalTime()
                        $actual = $proc.StartTime.ToUniversalTime()
                        if ([Math]::Abs(($actual - $expected).TotalSeconds) -gt 2) {
                            $alive = $false
                        }
                    }
                }
                if ($alive) {
                    Write-Host "[PROCESS]    $role PID $($entry.pid) RUNNING ($($proc.ProcessName))" -ForegroundColor Green
                } else {
                    Write-Host "[PROCESS]    $role PID $($entry.pid) NOT RUNNING (stale state entry)" -ForegroundColor Yellow
                }
            }
        }
    } catch {
        Write-Host "[PROCESS]    Unable to parse state file: $StateFile" -ForegroundColor Yellow
    }
} else {
    Write-Host "[PROCESS]    No state file ($StateFile)" -ForegroundColor Gray
}

# 5. Ports & HTTP Endpoints
$bListen = Test-PortListening 8000
$fListen = Test-PortListening 3000
$bHttp = Test-HttpOk "http://127.0.0.1:8000/healthz/readiness"
$fHttp = Test-HttpOk "http://127.0.0.1:3000"

Write-Host "[BACKEND]    127.0.0.1:8000 listening=$bListen | /healthz/readiness -> $bHttp" -ForegroundColor $(if ($bHttp -eq "HTTP 200") { "Green" } else { "Red" })
Write-Host "[FRONTEND]   127.0.0.1:3000 listening=$fListen | / -> $fHttp" -ForegroundColor $(if ($fHttp -eq "HTTP 200") { "Green" } else { "Red" })

# 6. Logs
Write-Host "[LOGS]       Directory: $LogsDir" -ForegroundColor Gray
Write-Host "             Backend : backend.log / backend.err.log" -ForegroundColor Gray
Write-Host "             Frontend: frontend.log / frontend.err.log" -ForegroundColor Gray
Write-Host "             Watchdog: watchdog.log" -ForegroundColor Gray
