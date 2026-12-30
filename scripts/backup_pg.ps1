<#
.SYNOPSIS
    AEGIS ONE — Automated PostgreSQL Custom-Format Backup Script
.DESCRIPTION
    Creates a timestamped pg_dump -Fc backup from aegis-pg16-test, verifies the
    archive with pg_restore --list, calculates SHA-256 checksum, and logs status
    without exposing credentials. Never deletes the newest valid backup.
    Expired backup pruning requires -PruneExpired.
#>

param(
    [string]$Container = "aegis-pg16-test",
    [string]$Database = "aegis_one_db",
    [string]$BackupDir = "",
    [int]$RetentionDays = 7,
    [switch]$PruneExpired
)

$ErrorActionPreference = "Stop"
$RootDir = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
if ([string]::IsNullOrWhiteSpace($BackupDir)) {
    $BackupDir = Join-Path $RootDir "backups"
}
$LogsDir = Join-Path $RootDir "logs"
if (-not (Test-Path $BackupDir)) { New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null }
if (-not (Test-Path $LogsDir)) { New-Item -ItemType Directory -Path $LogsDir -Force | Out-Null }
$LogFile = Join-Path $LogsDir "backup_pg.log"

function Write-BackupLog([string]$Message) {
    $ts = (Get-Date).ToUniversalTime().ToString("o")
    $line = "[$ts] $Message"
    Add-Content -Path $LogFile -Value $line -ErrorAction SilentlyContinue
    Write-Host $line
}

try {
    # 1. Verify container is running
    $running = & docker inspect -f "{{.State.Running}}" $Container 2>$null
    if ($LASTEXITCODE -ne 0 -or $running.Trim() -ne "true") {
        throw "Container '$Container' is not running."
    }

    # 2. Check pg_isready
    & docker exec $Container pg_isready -q 2>$null
    if ($LASTEXITCODE -ne 0) {
        throw "PostgreSQL inside '$Container' is not ready."
    }

    $timestamp = (Get-Date).ToUniversalTime().ToString("yyyyMMdd_HHmmss")
    $dumpName = "${Database}_${timestamp}.dump"
    $containerDump = "/tmp/$dumpName"
    $localDump = Join-Path $BackupDir $dumpName
    $checksumFile = "${localDump}.sha256"

    Write-BackupLog "START backup container=$Container db=$Database file=$dumpName"

    # 3. Create custom-format backup using container's own POSTGRES_USER (no secrets printed)
    $dumpCmd = "pg_dump -U `"`$POSTGRES_USER`" -d `"$Database`" -Fc -f `"$containerDump`""
    & docker exec $Container sh -c $dumpCmd 2>$null
    if ($LASTEXITCODE -ne 0) {
        throw "pg_dump failed with exit code $LASTEXITCODE."
    }

    # 4. Verify archive integrity inside container
    & docker exec $Container pg_restore --list $containerDump > $null 2>&1
    if ($LASTEXITCODE -ne 0) {
        & docker exec $Container rm -f $containerDump > $null 2>&1
        throw "pg_restore --list verification failed (exit code $LASTEXITCODE)."
    }

    # 5. Copy archive to host and remove temporary container file
    & docker cp "${Container}:${containerDump}" $localDump | Out-Null
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $localDump)) {
        throw "docker cp failed for $containerDump."
    }
    & docker exec $Container rm -f $containerDump > $null 2>&1

    # 6. Compute SHA-256 checksum
    $sizeBytes = (Get-Item $localDump).Length
    $hash = (Get-FileHash -Path $localDump -Algorithm SHA256).Hash
    "$hash  $dumpName" | Set-Content -Path $checksumFile -Encoding UTF8

    Write-BackupLog "SUCCESS file=$localDump size_bytes=$sizeBytes sha256=$hash"

    # 7. Optional retention pruning (only when explicitly requested; never deletes newest)
    if ($PruneExpired) {
        $cutoff = (Get-Date).AddDays(-$RetentionDays)
        $allDumps = Get-ChildItem -Path $BackupDir -Filter "${Database}_*.dump" | Sort-Object LastWriteTime -Descending
        $toCheck = $allDumps | Select-Object -Skip 1
        foreach ($old in $toCheck) {
            if ($old.LastWriteTime -lt $cutoff) {
                Remove-Item -Path $old.FullName -Force -ErrorAction SilentlyContinue
                Remove-Item -Path "$($old.FullName).sha256" -Force -ErrorAction SilentlyContinue
                Write-BackupLog "PRUNED expired backup: $($old.Name)"
            }
        }
    }

    exit 0
}
catch {
    Write-BackupLog "FAILURE error=$($_.Exception.Message)"
    exit 1
}
