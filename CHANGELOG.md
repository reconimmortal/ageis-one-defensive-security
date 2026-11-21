# AEGIS ONE — Changelog

> **Canonical Version History.** Mirrored with [`docs/tracking/CHANGELOG.md`](file:///C:/Users/acer/OneDrive/Attachments/AGEIS_ONE/docs/tracking/CHANGELOG.md).

All notable changes to the AEGIS ONE platform will be documented in this file.  
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), adhering to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Planned
- Phase 4: Identity, Authentication & Access Control (IAM) — PostgreSQL User & Role models, Argon2id, TOTP MFA, refresh token rotation, permission-based RBAC, audit logging.

---

## [0.1.0-alpha.3] - 2026-11-21

### Added
- Completed Phase 3: Core Platform Foundation Implementation:
  - Backend application bootstrap with FastAPI lifespan handler, graceful startup/shutdown.
  - Pydantic v2 BaseSettings configuration with secret validation and safe dict redaction.
  - Centralized structured JSON logging with automated credential redaction and correlation IDs (`X-Request-ID`).
  - Standardized error handling adhering strictly to RFC 7807 Problem Details.
  - Asynchronous database connectivity with pool pre-ping and timeout health check.
  - Kubernetes-compatible `/healthz/liveness` and `/healthz/readiness` probes, plus `/api/v1/health`.
  - Defensive security headers middleware (`X-Content-Type-Options`, `X-Frame-Options`, `Strict-Transport-Security`, `CSP`).
  - Baseline authentication architecture with bcrypt password hashing and JWT access token issuance/verification.
  - React 18+ / TypeScript / Vite frontend web console bootstrap with real-time health diagnostic view.
  - Automated test suite with 15 passing tests across unit and integration tiers (100% pass rate).

---

## [0.1.0-alpha.2] - 2026-11-21

### Added
- Completed Phase 2: Core Platform Technical Design with 8 detailed architecture specifications.

---

## [0.1.0-alpha.1] - 2026-11-21

### Added
- Created 16-directory decoupled repository scaffold.

---

## [0.1.0-alpha.0] - 2026-11-21

### Added
- Initialized empty Git repository baseline (commit `eb406cf`).
