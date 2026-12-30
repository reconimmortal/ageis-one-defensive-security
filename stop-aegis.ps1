<#
.SYNOPSIS
    AEGIS ONE — Safe Stopper for Tracked Application Processes
.DESCRIPTION
    Stops only backend, frontend, and watchdog processes started and tracked in
    logs/aegis-state.json after verifying process identity (PID + start time).
    Never stops PostgreSQL, Redis, or unrelated Python/Node processes.
#>

$ErrorActionPreference = "Continue"
$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$LogsDir = Join-Path $RootDir "logs"
$StateFile = Join-Path $LogsDir "aegis-state.json"

if (-not (Test-Path $StateFile)) {
    Write-Host "[STOP] No state file found ($StateFile). Nothing tracked to stop." -ForegroundColor Yellow
    exit 0
}

try {
    $state = Get-Content $StateFile -Raw | ConvertFrom-Json
} catch {
    Write-Host "[STOP] Failed to parse $StateFile. Aborting safely without killing processes." -ForegroundColor Red
    exit 1
}

function Stop-TrackedProcess([string]$Role, $Entry) {
    if ($null -eq $Entry -or $null -eq $Entry.pid) { return }
    $procId = [int]$Entry.pid
    $proc = Get-Process -Id $procId -ErrorAction SilentlyContinue
    if ($null -eq $proc) {
        Write-Host "[STOP] $Role PID $procId already exited." -ForegroundColor Gray
        return
    }

    if ($Entry.startTime) {
        try {
            $expected = [datetime]::Parse($Entry.startTime).ToUniversalTime()
            $actual = $proc.StartTime.ToUniversalTime()
            if ([Math]::Abs(($actual - $expected).TotalSeconds) -gt 2) {
                Write-Host "[STOP] SKIP $Role PID ${procId}: start time mismatch (PID reused)." -ForegroundColor Yellow
                return
            }
        } catch {
            Write-Host "[STOP] SKIP $Role PID ${procId}: unable to verify start time." -ForegroundColor Yellow
            return
        }
    }

    Write-Host "[STOP] Stopping tracked $Role PID $procId ($($proc.ProcessName))..." -ForegroundColor Cyan
    try {
        # Terminate child processes created by npm.cmd/uvicorn cleanly where possible
        $children = Get-CimInstance Win32_Process -Filter "ParentProcessId = $procId" -ErrorAction SilentlyContinue
        foreach ($c in $children) {
            Stop-Process -Id $c.ProcessId -Force -ErrorAction SilentlyContinue
        }
        Stop-Process -Id $procId -Force -ErrorAction SilentlyContinue
        Write-Host "[STOP] Stopped $Role PID $procId." -ForegroundColor Green
    } catch {
        Write-Host "[STOP] Failed to stop $Role PID ${procId}: $_" -ForegroundColor Red
    }
}

# Stop watchdog first so it does not restart backend/frontend during shutdown
Stop-TrackedProcess "watchdog" $state.watchdog
Stop-TrackedProcess "frontend" $state.frontend
Stop-TrackedProcess "backend" $state.backend

Remove-Item -Path $StateFile -Force -ErrorAction SilentlyContinue
Write-Host "[STOP] Done. Docker containers (aegis-pg16-test, aegis-redis-test) were left untouched." -ForegroundColor Green
