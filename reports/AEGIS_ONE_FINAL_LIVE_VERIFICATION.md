# AEGIS ONE — Sample Data Seeder & Authenticated Cross-Tenant Isolation Live Verification

**Date:** 2026-12-27  
**Database:** PostgreSQL 16.16 (`aegis_one_db`, role `aegis_admin`: `rolsuper=False`, `rolbypassrls=False`)  
**Seeder:** `scripts/seed_sample_events.py` (no source code modified during this verification)

---

## 1. Exact CLI Arguments (`--help`)

```text
usage: seed_sample_events.py [-h] [--tenant-id TENANT_ID] [--dry-run]
                             [--rollback]

AEGIS ONE Idempotent Synthetic Sample Data Seeder

options:
  -h, --help            show this help message and exit
  --tenant-id TENANT_ID
                        Target tenant ID
  --dry-run             Preview seed plan without writing to DB
  --rollback            Remove only records created by this seeder
```

---

## 2. Dry-Run & Idempotency Verification

- **`--dry-run`:** Exited `0` with `mode: "dry-run"`, `tenant_id: "org-00000000-0000-0000-0000-000000000001"`, `label: "SYNTHETIC / DEMO DATA"`, listing all 14 planned module groups without writing to PostgreSQL.
- **Idempotency (two consecutive runs of `python scripts/seed_sample_events.py`):** Both runs exited `0` with `inserted: 0` across all `27` tables — zero duplicates created.

---

## 3. Authenticated Tenant A vs. Authenticated Disposable Tenant B Isolation

A disposable Tenant B (`t-disposable-b-*`) was inserted into `iam_tenants` for the test (so it passed authentication with **`HTTP 200`**, not `401`) and removed immediately after.

| Endpoint | Tenant A (`org-0000...0001`) | Auth Disposable Tenant B |
|---|---|---|
| `/api/v1/siem/dashboard` | `200` (`6`) | `200` (`0`) |
| `/api/v1/siem/events` | `200` (`6`) | `200` (`0`) |
| `/api/v1/siem/alerts` | `200` (`3`) | `200` (`0`) |
| `/api/v1/siem/incidents` | `200` (`3`) | `200` (`0`) |
| `/api/v1/endpoints` | `200` (`3`) | `200` (`0`) |
| `/api/v1/endpoints/events/fim` | `200` (`10`) | `200` (`0`) |
| `/api/v1/app-security/findings` | `200` (`2`) | `200` (`0`) |
| `/api/v1/cloud-security/findings` | `200` (`2`) | `200` (`0`) |
| `/api/v1/data-security/findings` | `200` (`2`) | `200` (`0`) |
| `/api/v1/ai-security/findings` | `200` (`2`) | `200` (`0`) |
| `/api/v1/zero-trust/findings` | `200` (`2`) | `200` (`0`) |
| `/api/v1/email-security/findings` | `200` (`2`) | `200` (`0`) |
| `/api/v1/iot-security/findings` | `200` (`2`) | `200` (`0`) |
| `/api/v1/mobile-security/findings` | `200` (`2`) | `200` (`0`) |
| `/api/v1/compliance/controls` | `200` (`2`) | `200` (`0`) |
| `/api/v1/fleet/nodes` | `200` (`2`) | `200` (`0`) |
| `/api/v1/network/ndr/dns/logs` | `200` (`2`) | `200` (`0`) |

- **PostgreSQL `FORCE RLS` Verification:** Tenant B returned **`0`** rows across all 15 checked tables and `rule_004_alerts: []`.
- **Real `RULE-004` FIM-to-SIEM Bridge Evidence (Tenant A):** `alt_fae454fa0141960f3e4c8037429954ac` (`rule_id: "RULE-004"`, `severity: "HIGH"`, `evidence_event_ids: ["seed-fim-demo-0001"]`).

---

## 4. Scoped Rollback Verification (`--rollback`)

- `python scripts/seed_sample_events.py --rollback` deleted **exactly `1`** seeded row from each of the `27` tables.
- Pre-existing records remained intact:
  - `endpoints`: `3 → 2`
  - `fim_events`: `10 → 9`
  - `siem_events`: `6 → 5`
  - `siem_alerts`: `3 → 2`
  - `siem_incidents`: `3 → 2`
  - `app_security_findings`: `2 → 1`
- Disposable `iam_tenants` rows with `created_by = 'live_isolation_verify'` were removed.

---

## 5. Remaining Limitations

- Live interactive browser refresh of `http://127.0.0.1:3000` was not driven in a headless browser session here; backend APIs and React production build (`eslint` + `tsc && vite build`) are verified clean.
- No source code, `.env`, backups, permanent admin accounts, or Git state were modified; no commit or push was executed.
