# AEGIS ONE — GitHub Release Checklist (Pre-Publish)

**Note:** No `git add`, `git commit`, or `git push` was executed.

- [x] `.env`, database files (`*.db`), backups, sessions, logs, and local secrets excluded via `.gitignore` (verify before staging).
- [x] No hardcoded credentials or tokens in portfolio deliverables (`reports/AEGIS_ONE_PROFESSIONAL_PORTFOLIO.md`, `AEGIS_ONE_RESUME_BULLETS.md`, `AEGIS_ONE_DEMO_WALKTHROUGH.md`, `AEGIS_ONE_CYBERSECURITY_INTERVIEW_PREP.md`).
- [x] Automated quality gates verified passing:
  - `pytest tests/unit`: **519 passed, 2 skipped** (exit `0`)
  - `pytest tests/integration`: **137 passed, 3 skipped** (exit `0`)
  - `ruff check . --statistics`: **0 findings** (exit `0`)
  - `mypy backend`: **0 errors** (exit `0`)
  - `bandit -r backend -ll -q`: **0 medium/high issues** (exit `0`)
  - Frontend `eslint --max-warnings 0`, `tsc`, `vite build`: **PASS** (exit `0`)
  - Playwright E2E (`chromium-1255`, `--workers=1`): **5/5 passed** (exit `0`)
  - Responsive UI sweep (`24` routes × 3 viewports): **72/72 passed, 0 overflows, 0 console errors**
- [x] Native Windows PostgreSQL 16 startup verified via `.\start-aegis.ps1 -Detached` (exit `0`).
- [ ] User review of `git status` before staging/committing/pushing.
