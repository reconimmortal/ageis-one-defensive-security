# AEGIS ONE — Changelog

> **Canonical Version History.** Mirrored with [`docs/tracking/CHANGELOG.md`](file:///C:/Users/acer/OneDrive/Attachments/AGEIS_ONE/docs/tracking/CHANGELOG.md).

All notable changes to the AEGIS ONE platform will be documented in this file.  
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), adhering to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Planned
- Phase 5: First Defensive Security Module (Domain A — Endpoint Sensor & File Integrity Monitoring).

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
