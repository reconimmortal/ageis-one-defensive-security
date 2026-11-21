# AEGIS ONE — Engineering & Development Guidelines

**Document Version:** 1.0.0  
**Status:** Approved  
**Language Standards:** Python 3.11+ / TypeScript 5+

---

## 1. Code Style & Static Analysis Standards

### Python (Backend, Engines, Probes)
- **Formatting & Linting:** Enforced by `ruff` with rules for flake8, isort, pyupgrade, and bugbear.
  ```bash
  ruff check .
  ruff format --check .
  ```
- **Type Checking:** Strict type hints are required on all modules (`mypy --strict`).
  ```bash
  mypy backend/ security_engines/ agents/
  ```
- **Security Scanning:** Automated AST vulnerability scanning using `bandit`:
  ```bash
  bandit -r backend/ security_engines/ agents/ -ll
  ```

### TypeScript (Frontend)
- **Formatting & Linting:** Enforced by ESLint and Prettier.
- **Type Safety:** Zero `any` types permitted in production code; all component props and API responses must have explicit TypeScript interfaces.

---

## 2. Secure Coding Best Practices

1. **Parameterize All Database Queries:** Raw SQL string formatting or concatenation is strictly prohibited. Always use SQLAlchemy Core / ORM parameter binding.
2. **Input Validation:** Every endpoint parameter must be validated through strict Pydantic v2 schemas with explicit regex patterns, bounds, and sanitized lengths.
3. **Defense in Depth:** Catch specific exception types. Never write blanket `except Exception: pass`. Always log the error context with structured metadata.
4. **No Secrets in Output:** Ensure API responses, error messages, and log records automatically redact fields named `password`, `secret`, `token`, `key`, or `authorization`.

---

## 3. Git Commit & PR Discipline

- Commit messages must follow Conventional Commits (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`).
- PRs must be small, focused, and reviewable (target $< 400$ lines of diff).
- No PR can be merged without passing unit tests, static security scans, and peer architectural review.
