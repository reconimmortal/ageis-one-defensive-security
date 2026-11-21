# AEGIS ONE — Changelog

> **Canonical Version History.** Mirrored with [`docs/tracking/CHANGELOG.md`](file:///C:/Users/acer/OneDrive/Attachments/AGEIS_ONE/docs/tracking/CHANGELOG.md).

All notable changes to the AEGIS ONE platform will be documented in this file.  
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), adhering to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Planned
- Phase 3 Python 3.12 virtualenv tooling (`pyproject.toml`, `ruff`, `mypy`, `bandit`).
- Phase 4 Central API Gateway and Tamper-Evident Audit Logger skeleton.

---

## [0.1.0-alpha.2] - 2026-11-21

### Added
- Completed Phase 2: Core Platform Technical Design with 8 detailed architecture specifications under `docs/architecture/`:
  - `BACKEND_DESIGN.md`: FastAPI asynchronous service layer, API Gateway, and 9 modular service boundaries.
  - `FRONTEND_DESIGN.md`: React 18+ / TypeScript enterprise security console with 10 dedicated SOC views.
  - `DATABASE_DESIGN.md`: PostgreSQL 16+ ER diagram, RLS multi-tenant policies, declarative partitioning, and WAL disaster recovery.
  - `API_DESIGN.md`: REST OpenAPI 3.1 specifications, RFC 7807 Problem Details, and endpoint catalog.
  - `IAM_DESIGN.md`: Argon2id password security, RFC 6238 TOTP MFA, rotating refresh tokens, and least-privilege RBAC.
  - `EVENT_PIPELINE_DESIGN.md`: 8-stage event lifecycle (OCSF normalization, Redis Streams, Sigma rules, risk scoring).
  - `RELIABILITY_DESIGN.md`: Watchdog monitoring, fault isolation, circuit breakers, and RTO/RPO recovery targets.
  - `AI_INTEGRATION_DESIGN.md`: Dual-focus AI architecture, explainable feature attribution, prompt injection shields, and mandatory Human-in-the-Loop gates.
- Added 9 complete Mermaid architecture and sequence diagrams.
- Logged ADR-0004, ADR-0005, and ADR-0006.

---

## [0.1.0-alpha.1] - 2026-11-21

### Added
- Created 16-directory decoupled repository scaffold.
- Authored foundation governance files: `.env.example`, `CONTRIBUTING.md`, `SECURITY.md`.
- Synchronized root tracking documents.
- Authored initial technical documentation under `docs/`.

---

## [0.1.0-alpha.0] - 2026-11-21

### Added
- Initialized empty Git repository baseline (commit `eb406cf`).
- Configured `.gitignore` and `.gitattributes`.
- Authored initial project specification `README.md`.
