# AEGIS ONE — Public Release Checklist

**Date:** 2026-12-27

## Completed
- [x] `README.md` converted to relative repository links.
- [x] Windows & Linux Quick Start instructions added.
- [x] Environment variable names documented without secret values.
- [x] Test commands and verified module counts documented (`18/19` target `PASS`, `29/30` total `PASS`).
- [x] Honest Integration Status table added (`VERIFIED` / `PARTIAL` / `DISCONNECTED` / `NOT CONFIGURED`).
- [x] Tracked file hygiene check returned `0` tracked `.env`, `.pem`, `.key`, `.db`, `.sqlite`, `.dump`, `.bak`, or `.pfx` files.

## Pending (Requires User Review / Approval)
- [ ] Run full Git history secret scan (`gitleaks detect --source . --redact`) on host.
- [ ] Visually inspect `reports/screenshots/*.png` to confirm no personal emails, tokens, or local host paths are visible before publishing.
- [ ] Review `.gitignore` to ensure `logs/`, `test-results/`, `frontend/test-results/`, `backups/`, `*.db`, `*.sqlite`, and `.env` remain ignored.
- [ ] Review uncommitted files in `git status` and selectively stage only intended source/docs changes.
- [ ] Explicit user approval required before `git add`, `commit`, `push`, or changing repository visibility to public.
