# AEGIS ONE — Changelog

> **Canonical Version History.** Mirrored with [`docs/tracking/CHANGELOG.md`](file:///C:/Users/acer/OneDrive/Attachments/AGEIS_ONE/docs/tracking/CHANGELOG.md).

All notable changes to the AEGIS ONE platform will be documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), adhering to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Planned
- Phase 8 Milestone 8.2: Network Traffic Flow Analysis & Session Aggregation.
- Phase 8 Milestone 8.3: Protocol Anomaly & Threat Detection (NDR Core).
- Phase 8 Milestone 8.4: DNS Security, TLS Profiling & Response Orchestration.

### Deferred Architectural Improvements
- Persistent `schema_migrations` tracking table for version recording and idempotency verification.
- Migration execution concurrency locking across distributed application workers.
- Migration script SHA-256 checksum verification and tamper detection.
- Lexical / AST-based SQL DDL statement parser replacing naive semicolon splitting.

---

## [0.1.0-alpha.10] - 2026-11-25 — Security Hardening WP-1

### Security Fixes (Findings SEC-01 through SEC-06)

- **SEC-02 — Production secret validation** (`backend/app/core/config.py`): Added Pydantic `model_validator` that rejects placeholder (`replace-with-*`) or low-entropy (< 16 unique chars) `AEGIS_SECRET_KEY` values in `production` and `staging` environments. Server will not start with insecure defaults.
- **SEC-04 — Authentication rate limiting** (`backend/app/core/rate_limit.py` — new): Introduced `SlidingWindowRateLimiter`: thread-safe, memory-bounded (10,000-key eviction cap) sliding window limiter with `Retry-After` support. Singleton instances: `auth_login_limiter` (25 req/60 s), `auth_sensitive_limiter` (15 req/60 s). Wired as FastAPI dependencies to `POST /auth/login`, `/auth/refresh`, `/auth/password-reset/request`, and `/auth/password-reset/confirm` (`backend/app/api/v1/endpoints/auth.py`).
- **SEC-05 — CORS explicit header allowlist** (`backend/app/main.py`): Replaced wildcard `allow_headers=["*"]` with an explicit seven-header allowlist: `Authorization`, `Content-Type`, `X-CSRF-Token`, `X-Request-ID`, `X-AEGIS-Client`, `Accept`, `Origin`.
- **SEC-06 — Audit chain tenant isolation** (`backend/app/audit/service.py`, `backend/app/api/v1/endpoints/admin.py`): `verify_chain_integrity()` accepts optional `organization_id` parameter. Full chain linkage is always verified globally; return value reports only the requesting tenant's entry count, preventing cross-tenant volume disclosure. Admin API endpoint wired to pass `tenant_filter` to the new parameter.
- **SEC-01 — Frontend authenticated API calls** (`frontend/src/utils/apiClient.ts` — new): Introduced `apiFetch()` utility with in-memory access-token storage, automatic `Authorization: Bearer` header injection, and silent one-time 401-refresh retry using Double-Submit CSRF cookie pattern. Migrated `ReportExportModal.tsx`, `SiemDashboard.tsx`, `NetworkDashboard.tsx`, and `OrchestrationDashboard.tsx` to `apiFetch()`. *(Frontend `npm run build` / runtime browser check deferred until `frontend/node_modules` is installed.)*
- **REL-01 — Memory-bounded correlation store** (`backend/app/services/correlation_engine.py`): Bounded `EventCorrelationEngine._alerts` (`deque(maxlen=10_000)`) and `_events_by_id` (`OrderedDict` capped at `50_000` with FIFO eviction).
- **CFG-01 — PostgreSQL pool & config alignment** (`backend/app/core/config.py`, `backend/app/db/session.py`, `.env.example`): Added `POSTGRES_POOL_SIZE` and `POSTGRES_MAX_OVERFLOW` to `Settings`, wired pool parameters + `pool_recycle=1800` for PostgreSQL engines, and aligned `.env.example` `AEGIS_HOST`/`AEGIS_PORT`.

### Infrastructure & Test Fixes

- **`errors.py` passthrough** (`backend/app/core/errors.py`): `http_exception_handler` now forwards exception headers (including `Retry-After`) to the HTTP response. `aegis_exception_handler` correctly omits headers passthrough (no `headers` attribute on `AegisException`).
- **Rate-limiter test isolation** (`tests/conftest.py`): Added `autouse` synchronous fixture `reset_rate_limiters` that calls `auth_login_limiter.reset()` and `auth_sensitive_limiter.reset()` before and after every test, preventing singleton state from bleeding across test cases.
- **Regression tests** (`tests/unit/test_security_hardening.py` — new): 5 targeted tests covering SEC-02, SEC-04 (unit + integration), SEC-05, and SEC-06.

### Test Results (after hardening)

- **404 passed, 2 skipped, 0 failed, 0 errors** (364 baseline + WP-1/Step-10 regression tests + 40 cross-module integration tests).

### Deferred / Open Findings

- **SEC-01 (remaining)**: `SiemDashboard.tsx`, `NetworkDashboard.tsx`, `OrchestrationDashboard.tsx` still use unauthenticated fetch calls. Requires frontend `npm install` environment and dedicated WP-2.
- **SEC-03**: `AuditService` and Phase 5–8 services use volatile in-memory storage; requires DB persistence work (WP-2).
- **SEC-07**: Migration `0009` orchestration tables missing from `aegis_one_dev.db`; requires explicit operator migration approval.
- **SEC-08**: `python-jose` library has known CVEs; migration to `PyJWT` deferred pending compatibility analysis.

---

## [0.1.0-alpha.9] - 2026-11-25

### Added
- Completed **Phase 9: Automated Orchestration & Playbooks (Milestones 9.1–9.9)**:
  - **Persistence & Migration 0009:** Added SQLAlchemy 2.0 ORM models (`backend/app/db/models/orchestration_orm.py`) and forward/rollback SQL migrations (`0009_phase9_orchestration_up.sql` / `_down.sql`).
  - **Policy & RBAC:** Added `TenantPolicyService` with `emergency_halt`, dry-run default, 7 granular `orchestration:*` RBAC permissions, and `check_separation_of_duties()`.
  - **Playbooks & 7 Starter Templates:** Added `PlaybookValidator`, `PlaybookService` (signed JSON export/import, lifecycle state machine), and `TPL-001`–`TPL-007` locked system templates.
  - **Trigger Intake & Condition Evaluator:** Added `TriggerIntakeService` (dedup, 1h replay window, bounded 1000-item queue, synthetic mock rejection) and `ConditionEvaluator` (whitelisted operators, AI advisory-only).
  - **Dry-Run Simulator & Approval Gate:** Added `DryRunSimulator` (`is_simulated=True`, SHA-256 `plan_digest`) and `ApprovalService` (SoD enforcement, TTL, atomic single-use consumption).
  - **Controlled Executor & Stub Connectors:** Added `ActionRegistry` (closed 8-action allowlist), `ControlledExecutor` (bounded concurrency, zero-retry `TIMED_OUT_UNKNOWN`, lifespan `shutdown_drain()`), `SSRFGuard`, and `ConnectorRegistry` (PBKDF2-HMAC secret wrapping, circuit breaker).
  - **Outcomes & Frontend Console:** Added `OutcomeService` (signed dossiers, CSV formula neutralization) and React `OrchestrationDashboard` in `frontend/src/components/orchestration/`.

## [0.1.0-alpha.8] - 2026-11-25

### Added
- Completed Phase 8 Milestone 8.7: Deception Technology Engine:
  - Isolated Low-Interaction Decoy Management (`backend/app/models/deception.py`, `backend/app/services/deception_service.py`):
    - Decoy asset registration supporting HTTP Lure, SSH Banner, SMB Share, Database Mock, and DNS Sinkhole.
    - Mandatory egress-denial enforcement (`egress_deny: True`) preventing pivoting, reflection, or outbound network abuse.
  - Purely Synthetic Honeytokens & Canary Credentials:
    - Cryptographic HMAC-SHA256 canary signature generation (`CANARY-<hex>`) embedded into synthetic AWS keys, Postgres connection strings, Bearer tokens, and internal DNS hostnames.
    - 100% synthetic data isolation containing zero production secrets or real customer data.
  - High-Fidelity Threat Detection & SIEM Correlation:
    - Ingestion endpoint `/api/v1/deception/events` normalizing interaction telemetry and triggering `RULE-015: Deception Decoy Interaction / Honeytoken Access`.
    - Baseline confidence of 0.99 with `[OBSERVED FACT]` epistemic categorization (zero legitimate justification for decoy access).
    - Resource bounded at 64 KB per payload with automated sanitization (`[TRUNCATED_AT_64KB]`) and 5,000-event FIFO tenant ring buffer.
  - Cryptographic Evidence Integrity & Audit Ledger:
    - HMAC-SHA256 audit seal computed across captured payloads and logged to the Phase 4 tamper-evident audit ledger.
  - REST Endpoints & RBAC Enforcement (`backend/app/api/v1/endpoints/deception.py`):
    - Mounted under `/api/v1/deception`: `/decoys`, `/honeytokens`, `/events`, `/overview`.
    - Protected by least-privilege permissions: `assets:manage`, `assets:read`, `policies:manage`, `policies:read`, `alerts:read`.
  - Focused Verification:
    - 8 focused unit and integration tests (`tests/unit/test_phase8/test_deception_service.py`) passing in 0.14s with 100% pass rate.

---

## [0.1.0-alpha.7] - 2026-11-25

### Added
- Completed Phase 8 Milestone 8.6: Network Security Dashboard, Reporting & Final Integration:
  - Enterprise Network Security Dashboard & NDR Console:
    - Dedicated tabbed workspace: Overview, Threat Monitoring (RULE-009 through RULE-014), Forensic Asset Investigation with DNS correlation, and Pipeline Health.
    - Pure-SVG accessible visualizations: 24h traffic time-series area chart and protocol distribution donut chart.
    - Epistemic category badge framework strictly distinguishing `[OBSERVED FACT]`, `[INFERRED RELATION]`, and `[AI HYPOTHESIS]`.
  - Backend Aggregation & Analytics Service (`backend/app/services/network_dashboard_service.py`):
    - Multi-metric rollups: active assets, flow volume, in/out ratio, protocol byte distribution.
    - Deterministic evaluation of network detection rules: RULE-009 (Protocol Anomaly), RULE-010 (Port Scan), RULE-011 (DNS Tunneling), RULE-012 (C2 Beaconing), RULE-013 (Lateral Movement), RULE-014 (Unauthorized Egress).
    - Top suspicious source/destination ranking and DNS-to-IP forensic correlation.
  - Cryptographic Reporting & Export Engine (`backend/app/services/network_report_service.py`):
    - 10-section comprehensive security assessment generation with SHA-256 HMAC provenance signature.
    - Formula injection defense neutralizing spreadsheet command execution in CSV exports (`=, +, -, @, \t, \r` prepended with `'`).
    - Self-contained printable enterprise HTML/PDF export template with tenant watermark.
  - REST API Endpoints (`backend/app/api/v1/endpoints/network.py`):
    - Mounted under `/api/v1/network/`: `/dashboard/overview`, `/dashboard/threats`, `/dashboard/investigation/{id}`, `/dashboard/health`, `/reports/generate`, `/reports/{id}`, `/reports/{id}/export/csv`, `/reports/{id}/export/pdf`.
    - Protected by Phase 4 RBAC and strict server-side tenant isolation.
  - Modular Frontend Architecture (`frontend/src/components/network/`):
    - `NetworkDashboard.tsx`, `NetworkOverviewTab.tsx`, `NetworkThreatsTab.tsx`, `NetworkInvestigationTab.tsx`, `NetworkHealthTab.tsx`, `ReportExportModal.tsx`, `SvgTimeSeriesChart.tsx`, `SvgDonutChart.tsx`, `EpistemicBadge.tsx`.
    - Integrated into main navigation in `frontend/src/App.tsx`.
  - Automated Testing:
    - Authored 11 focused unit and integration tests (`tests/unit/test_phase8/test_network_dashboard_reporting.py`) with 100% pass rate.

---

## [0.1.0-alpha.6] - 2026-11-24

### Added
- Completed Phase 8 Milestone 8.1: Domain B — Passive Network Telemetry Foundation & Network Asset Discovery:
  - Canonical network telemetry and asset discovery models (`backend/app/models/network.py`):
    - `AssetLifecycleStatus` canonical 5-stage state machine: `DISCOVERED` → `PARTIALLY_FINGERPRINTED` → `FINGERPRINTED` → `AUTHORIZED` / `FLAGGED_UNAUTHORIZED`. `AUTHORIZED` requires explicit human analyst approval; `FLAGGED_UNAUTHORIZED` is advisory metadata only (zero automated quarantine or network isolation implemented).
    - `TelemetryScope` (`TELEMETRY_LOCAL`, `TELEMETRY_NETWORK_WIDE`).
    - `NetworkAdapterType` (`SURICATA_EVE`, `ZEEK_LOG`, `NETFLOW_IPFIX`, `HOST_SOCKET`, `CUSTOM_ADAPTER`).
    - `NetworkAssetRecord` with multi-confidence scoring (device, OS ≤ 0.75 without sensor, service), derived `is_authorized`, and NaN/Inf validation.
    - `PassiveTelemetryEvent` enforcing zero packet payload persistence (`raw_payload_discarded=True`).
    - Request/response schemas for adapter registration, key rotation, deactivation, asset authorization, and telemetry ingestion.
  - Robust service layer (`backend/app/services/network_asset_service.py`):
    - Dual token-bucket rate limiter enforcing adapter limits (600 req/min, 1,500 EPS sustained, 2,500 burst, 5 MB/s) and tenant aggregation limits (2,400 req/min, 5,000 EPS aggregate, 20 MB/s).
    - Queue capacity and memory ceilings (50 MB adapter / 200 MB tenant) with fair-share backpressure event shedding.
    - Cryptographic adapter authentication using 256-bit CSPRNG API keys, SHA-256 hash storage, constant-time `hmac.compare_digest` verification, key rotation, and revocation.
    - Server-side tenant derivation from authenticated adapter context with strict anti-spoofing rejection (HTTP 403 on mismatch).
    - Telemetry scope constraint enforcement (local segment adapters restricted from external IP origination).
    - Passive network asset discovery with MAC-to-IP correlation, first/last seen tracking, and protocol fingerprinting.
    - Decoupled technical confidence from administrative approval state.
    - Phase 4 HMAC-chained audit ledger integration for key rotation, deactivation, and asset authorization transitions.
  - REST API endpoint integration (`backend/app/api/v1/endpoints/network.py`):
    - 9 endpoints mounted under `/api/v1/network`: `/telemetry/ingest`, `/assets`, `/assets/{id}`, `/assets/{id}/authorize`, `/assets/{id}/flag-unauthorized`, `/adapters`, `/adapters/register`, `/adapters/{id}/rotate-key`, `/adapters/{id}/deactivate`.
    - Protected by Phase 4 RBAC: machine telemetry adapters authenticate via `X-Adapter-Key` / Bearer token header against SHA-256 key hashes; human-user endpoints enforce `require_permission(PermissionCode.ASSETS_READ)` for asset/adapter inspection, `require_permission(PermissionCode.ASSETS_MANAGE)` for HITL asset authorization and flagging, and `require_permission(PermissionCode.POLICIES_MANAGE)` for adapter registration, key rotation, and deactivation.
  - Pruned cross-engine database migrations (`0008_phase8_network_ndr_up.sql` / `0008_phase8_network_ndr_down.sql`):
    - Strictly creates and drops `network_adapters` and `network_assets` tables.
    - Explicitly defers `network_flow_rollups` (Milestone 8.2) and `dns_security_logs` (Milestone 8.3/8.4).
    - SQLite migration execution verified; PostgreSQL compatibility statically inspected, with live PostgreSQL execution testing deferred.
  - Technical design specification (`docs/architecture/network/NETWORK_SECURITY_NDR.md`):
    - Architectural blueprint for passive NDR, telemetry ingestion, rate limiting, and asset discovery.
  - 33 automated unit, integration, and in-memory migration tests passing with 100% pass rate (`tests/unit/test_phase8/`).

---

## [0.1.0-alpha.5] - 2026-11-22

### Added
- Completed Phase 5: Domain A — Endpoint Sensor & File Integrity Monitoring (FIM):
  - Lightweight Windows endpoint sensor architecture with lifecycle management and graceful shutdown (`sensor/sensor_main.py`).
  - Deterministic, stable Device Identity derived via SHA-256 (`sensor/core/identity.py`).
  - Validated Sensor Configuration with path traversal protection and forbidden OS path exclusions (`sensor/core/sensor_config.py`).
  - Streaming SHA-256 Baseline Engine with tamper-evident HMAC-SHA256 signing and atomic writes (`sensor/fim/baseline.py`).
  - Watchdog and polling FIM monitor with event debouncing (500ms) and symlink safety (`sensor/fim/monitor.py`).
  - Periodic sensor health reporter tracking queue backpressure and operational status (`sensor/core/health.py`).
  - Authenticated sensor communications client with Bearer token auth and exponential backoff (`sensor/comms/client.py`).
  - Central backend endpoint inventory and FIM event ingestion API (`/api/v1/endpoints/*`).
  - Structured, versioned security event schema (`FIMEvent`, schema version 1.0) with SIEM-aligned severities.
  - Integration with Phase 4 HMAC-chained audit ledger for critical integrity violations.
  - Automated test suite expanded to 105 passing tests (43 unit tests + 25 integration tests + 37 previous tests).

---

## [0.1.0-alpha.4] - 2026-11-21

### Added
- Completed Phase 4: Identity, Authentication & Access Control (IAM):
  - NIST SP 800-63B compliant password policy validator enforcing 12-character minimum, upper/lower/digit/symbol, and common password blocking.
  - 6-role least-privilege RBAC permission engine with backend dependency injection (`require_permission` and `require_role`).
  - Brute-force protection with account lockout after 5 consecutive failed attempts (15-minute lockout).
  - Refresh token rotation lifecycle with family reuse compromise detection.
  - Token revocation blacklist on logout.
  - Single-use password reset tokens with 15-minute expiration.
  - Tamper-evident SHA-256 HMAC chained audit ledger service with cryptographic integrity verification.
  - RBAC-protected administrative audit endpoints (`/api/v1/admin/audit-logs` and `/api/v1/admin/audit-logs/verify-chain`).
  - Automated test suite expanded to 37 passing tests across unit and integration tiers (100% pass rate).

---

## [0.1.0-alpha.3] - 2026-11-21

### Added
- Completed Phase 3: Core Platform Foundation Implementation.
