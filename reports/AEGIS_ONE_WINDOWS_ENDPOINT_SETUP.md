# AEGIS ONE — Windows Endpoint & FIM Sensor Setup Guide

**Built-in Sensor Location:** `sensor/` (`sensor_main.py`, `comms/client.py`, `core/`, `fim/`)  
**Backend API:** `backend/app/api/v1/endpoints/endpoint_security.py` (mounted under `/api/v1`)

---

## 1. Safe Disposable FIM Directory

Always monitor **only** a dedicated disposable directory (never private user folders):

```powershell
$labDir = Join-Path $env:TEMP "aegis_fim_lab"
if (-not (Test-Path $labDir)) { New-Item -ItemType Directory -Path $labDir | Out-Null }
```

## 2. Verify SHA-256 Create / Modify / Delete Detection

```powershell
$testFile = Join-Path $labDir "integrity_probe.txt"
Set-Content -Path $testFile -Value "AEGIS ONE FIM BASELINE v1" -Encoding ascii
(Get-FileHash -Path $testFile -Algorithm SHA256).Hash

Add-Content -Path $testFile -Value "AEGIS ONE FIM MODIFIED v2" -Encoding ascii
(Get-FileHash -Path $testFile -Algorithm SHA256).Hash

Remove-Item -Path $testFile -Force
```

## 3. Run Automated Sensor & FIM Verification Suite

```powershell
.\.venv\Scripts\python.exe -m pytest tests/unit -k "fim or endpoint or sensor" -v --tb=short
```

Latest verified result: **`78 passed, 2 skipped, 441 deselected in 18.77s` (exit `0`)**.
