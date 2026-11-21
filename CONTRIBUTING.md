# AEGIS ONE — Contributing Guidelines

Thank you for contributing to **AEGIS ONE: AI-First Unified Cybersecurity Protection, Detection, Response & Recovery Platform**.

As a commercial-grade defensive cybersecurity platform, AEGIS ONE enforces rigorous engineering, security, and verification standards. Every code contribution directly impacts the protection, reliability, and privacy of enterprise digital environments.

---

## 1. Core Engineering Principles

1. **Defensive Focus:** All features must serve defensive discovery, protection, detection, response, or recovery.
2. **Evidence-Based Progress:** Never mark a module or task complete without automated test evidence and security verification.
3. **No Monolithic Sprawl:** Follow the 5-layer decoupled architecture. Probes never import backend internals; engines communicate via versioned schemas.
4. **Mandatory Human-in-the-Loop (HITL):** Destructive actions (quarantine, process termination, network isolation) must require human confirmation.

---

## 2. Git Workflow & Branching Model

- `main` / `master`: Production-ready, signed release branch.
- `develop`: Integration branch for verified feature phases.
- Feature branches: `feat/<domain-or-feature-name>` (e.g. `feat/dom-a-fim-sensor`).
- Fix branches: `fix/<issue-id>` (e.g. `fix/rsk-001-onedrive-lock`).
- Documentation: `docs/<topic>` (e.g. `docs/adr-0002-crypto-baseline`).

### Conventional Commit Standards
All commits must follow the [Conventional Commits](https://www.conventionalcommits.org/) specification:
```text
<type>(<scope>): <short description>

[optional body explaining context and architectural rationale]

[optional footer: Task-ID, Co-authored-by, Fixes #]
```
Allowed types: `feat`, `fix`, `docs`, `style`, `refactor`, `perf`, `test`, `build`, `ci`, `chore`, `revert`.

---

## 3. Code Quality & Type Safety

- **Backend (Python 3.11+ / 3.12):**
  - Type hints are **mandatory** on all function signatures (`mypy --strict`).
  - Linter/Formatter: `ruff check` and `ruff format`.
  - Security scanning: Zero `bandit` high/medium warnings permitted.
  - Docstrings: Google style format detailing parameters, return types, exceptions, and security considerations.
- **Frontend (TypeScript / React):**
  - Strict TypeScript (`noImplicitAny`, `strictNullChecks`).
  - ESLint with security plugins enabled.
  - Component architecture: Feature-sliced design under `frontend/src/features/`.

---

## 4. The Mandatory 12-Point Module Gate

Before any PR merging an engine, probe, or central service into `develop`, verify:
1. Requirements documented in `docs/specifications/`.
2. Architecture reviewed and logged in `docs/architecture/`.
3. Threat model completed (STRIDE / ATT&CK mapping).
4. Code styled cleanly and type-checked.
5. Unit tests passing with $\ge 85\%$ branch coverage.
6. Integration tests passing across service boundaries.
7. Security tests passing (SAST, SCA, ASVS checks).
8. Performance benchmarks evaluated within CPU/memory budget.
9. Error handling and watchdog crash recovery verified.
10. Documentation updated in `docs/`.
11. Known limitations documented in `docs/tracking/MODULE_STATUS.md`.
12. Human-in-the-loop safety confirmed for all high-impact remediations.

---

## 5. Security & Secret Protection

- **NEVER commit secrets, tokens, private keys, or credentials.**
- Pre-commit hooks verify that no `.env` or sensitive pattern enters the Git index.
- If an accidental credential commit occurs, notify the Security Lead immediately and rotate the credential.
