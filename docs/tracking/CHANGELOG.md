# AEGIS ONE — Changelog

> **Canonical Version History.** Mirrored with [`docs/tracking/CHANGELOG.md`](file:///C:/Users/acer/OneDrive/Attachments/AGEIS_ONE/docs/tracking/CHANGELOG.md).

All notable changes to the AEGIS ONE platform will be documented in this file.  
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), adhering to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Planned
- Phase 6: Threat Detection & SIEM Engine (Domain B).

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
