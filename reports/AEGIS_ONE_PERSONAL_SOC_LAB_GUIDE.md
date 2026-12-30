# AEGIS ONE — Personal Device SOC Lab Guide (Windows 11)

**Date:** 2026-12-27  
**Target Host:** Your authorized Windows 11 laptop (`127.0.0.1` loopback only)  
**Database:** Native PostgreSQL 16.16 (`aegis_one_db`, 50 tables, `0006`–`0024`, 19 RLS-enabled/forced tables)

---

## 1. Quick Start

```powershell
# Start AEGIS ONE (native PostgreSQL 16 — no Docker required)
.\start-aegis.ps1 -Detached

# Verify status
.\status-aegis.ps1

# Stop safely (never stops PostgreSQL)
.\stop-aegis.ps1
```

- **Dashboard:** `http://127.0.0.1:3000`
- **Backend Readiness:** `http://127.0.0.1:8000/healthz/readiness`
- **API Docs (Swagger):** `http://127.0.0.1:8000/docs`

---

## 2. Lab Architecture

```text
Windows 11 Laptop (Authorized Endpoint)
    ↓
Built-in Python Sensor (`sensor/sensor_main.py`, FIM on `%TEMP%\aegis_fim_lab` ONLY)
    ↓
AEGIS ONE FastAPI Backend (`http://127.0.0.1:8000/api/v1`)
    ↓
PostgreSQL 16.16 (`aegis_one_db`, least-privilege `aegis_admin`, FORCE RLS)
    ↓
Detection, Correlation & Audit Ledger (HMAC-verified)
    ↓
AEGIS ONE React Dashboard (`http://127.0.0.1:3000`)
```

---

## 3. Verified Baseline Evidence

- **Backend Unit Suite (`pytest tests/unit`):** **519 passed, 2 skipped** (`54.00s`, exit `0`)
- **Backend Integration Suite (`pytest tests/integration`):** **137 passed, 3 skipped** (`79.79s`, exit `0`)
- **Endpoint / FIM / Sensor (`-k "fim or endpoint or sensor"`):** **78 passed, 2 skipped** (`18.77s`, exit `0`)
- **SIEM & Threat Detection (`test_siem`):** **16 passed** (`0.64s`, exit `0`)
- **Network NDR (`test_phase8`):** **56 passed** (`2.60s`, exit `0`)
- **Static & Security Gates:** Ruff **`0`** · Mypy **`0`** · Bandit (`-ll`) **`0`** · ESLint `--max-warnings 0` · `tsc && vite build` (`12.68s`)
- **Playwright E2E (`--workers=1`):** **5/5 passed** (exit `0`)
- **Responsive UI (`24` routes × 3 viewports):** **72/72 passed, `0` overflows, `0` console errors**

---

## 4. Honest Limitations (External Tools Not Installed)

- `Docker`, `Redis` (in-memory rate-limit fallback active), `Suricata`, `Zeek`, `Wazuh`, `MISP`, `OpenCTI`, `ClamAV`, `YARA` are **not installed** on this host.
- Do **not** point the FIM sensor at personal documents or private directories — use only `%TEMP%\aegis_fim_lab`.
- No autonomous firewall, routing, or destructive remediation actions are enabled; HITL approval remains mandatory.
