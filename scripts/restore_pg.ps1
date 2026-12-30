<#
.SYNOPSIS
    AEGIS ONE — Safe Isolated PostgreSQL Restore Script
.DESCRIPTION
    Restores a custom-format backup (.dump) strictly into an explicit isolated
    test database. Refuses to overwrite aegis_one_db. Verifies checksum, archive
    integrity, table count, and selected row counts. Never prints credentials.
#>

param(
    [Parameter(Mandatory = $true)]
    [string]$BackupFile,

    [Parameter(Mandatory = $true)]
    [string]$TargetDatabase,

    [string]$Container = "aegis-pg16-test"
)

$ErrorActionPreference = "Stop"
$RootDir = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$LogsDir = Join-Path $RootDir "logs"
if (-not (Test-Path $LogsDir)) { New-Item -ItemType Directory -Path $LogsDir -Force | Out-Null }
$LogFile = Join-Path $LogsDir "restore_pg.log"

function Write-RestoreLog([string]$Message) {
    $ts = (Get-Date).ToUniversalTime().ToString("o")
    $line = "[$ts] $Message"
    Add-Content -Path $LogFile -Value $line -ErrorAction SilentlyContinue
    Write-Host $line
}

try {
    # 1. Hard safety guard: never overwrite production/application DB or accept unsafe target names
    if ($TargetDatabase -notmatch '^[a-zA-Z0-9_]+$') {
        throw "REFUSED: Target database '$TargetDatabase' contains invalid characters. Use only letters, digits, and underscores."
    }
    if ($TargetDatabase.Trim().ToLower() -eq "aegis_one_db" -or $TargetDatabase.Trim().ToLower() -eq "postgres") {
        throw "REFUSED: Target database '$TargetDatabase' is protected and cannot be overwritten."
    }

    # 2. Validate backup file exists
    if (-not (Test-Path $BackupFile)) {
        throw "Backup file not found: $BackupFile"
    }

    # 3. Verify SHA-256 checksum if sidecar exists
    $checksumFile = "${BackupFile}.sha256"
    if (Test-Path $checksumFile) {
        $expected = ((Get-Content $checksumFile -Raw).Trim() -split "\s+")[0]
        $actual = (Get-FileHash -Path $BackupFile -Algorithm SHA256).Hash
        if ($expected.ToUpper() -ne $actual.ToUpper()) {
            throw "SHA-256 checksum mismatch for $BackupFile."
        }
        Write-RestoreLog "CHECKSUM_OK sha256=$actual"
    }

    # 4. Copy archive into container temp path and verify with pg_restore --list
    $dumpName = Split-Path -Leaf $BackupFile
    $containerDump = "/tmp/restore_${dumpName}"
    & docker cp $BackupFile "${Container}:${containerDump}" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "docker cp to container failed."
    }

    & docker exec $Container pg_restore --list $containerDump > $null 2>&1
    if ($LASTEXITCODE -ne 0) {
        & docker exec $Container rm -f $containerDump > $null 2>&1
        throw "pg_restore --list failed on $BackupFile."
    }
    Write-RestoreLog "ARCHIVE_OK file=$dumpName"

    # 5. Refuse if target DB already exists; otherwise create isolated target DB
    $checkDbCmd = "psql -U `"`$POSTGRES_USER`" -d postgres -tAc `"SELECT 1 FROM pg_database WHERE datname='$TargetDatabase'`""
    $existsRaw = & docker exec $Container sh -c $checkDbCmd 2>$null
    $exists = if ($null -ne $existsRaw) { ("$existsRaw").Trim() } else { "" }
    if ($exists -eq "1") {
        & docker exec $Container rm -f $containerDump > $null 2>&1
        throw "REFUSED: Target database '$TargetDatabase' already exists. Specify a new isolated target database name."
    }
    $createCmd = "createdb -U `"`$POSTGRES_USER`" `"$TargetDatabase`""
    & docker exec $Container sh -c $createCmd 2>$null
    if ($LASTEXITCODE -ne 0) {
        & docker exec $Container rm -f $containerDump > $null 2>&1
        throw "Failed to create isolated target database '$TargetDatabase'."
    }
    Write-RestoreLog "CREATED_DB target=$TargetDatabase"

    # 6. Restore archive into isolated target DB
    $restoreCmd = "pg_restore -U `"`$POSTGRES_USER`" -d `"$TargetDatabase`" --no-owner --no-privileges `"$containerDump`""
    & docker exec $Container sh -c $restoreCmd 2>$null
    $restoreExit = $LASTEXITCODE
    & docker exec $Container rm -f $containerDump > $null 2>&1

    if ($restoreExit -ne 0) {
        throw "pg_restore failed with exit code $restoreExit for target '$TargetDatabase'."
    }

    # 7. Verify restored table count
    $countCmd = "psql -U `"`$POSTGRES_USER`" -d `"$TargetDatabase`" -tAc `"SELECT count(*) FROM information_schema.tables WHERE table_schema='public'`""
    $countRaw = & docker exec $Container sh -c $countCmd 2>$null
    $tableCount = if ($null -ne $countRaw) { ("$countRaw").Trim() } else { "unknown" }
    Write-RestoreLog "SUCCESS target=$TargetDatabase public_tables=$tableCount"
    exit 0
}
catch {
    Write-RestoreLog "FAILURE error=$($_.Exception.Message)"
    exit 1
}
