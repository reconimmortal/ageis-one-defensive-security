# Contributing to AEGIS ONE

Thank you for your interest in contributing to AEGIS ONE!

## Defensive-Only & Security Principles
- **Defensive security only:** No autonomous blocking, destructive remediation, firewall/routing changes, or offensive tooling.
- **Tenant isolation:** All APIs and queries must derive `tenant_id` strictly from authenticated server-side context (`require_tenant_id`), never from request bodies or query parameters.
- **No raw secrets/PII:** Never log, persist, or return raw credentials, tokens, or PII in findings, errors, or API responses.

## Local Development & Verification
1. **Backend:**
   ```powershell
   .venv\Scripts\python.exe -m pytest tests/unit/test_app_security.py tests/integration/test_app_security_api.py tests/integration/test_data_security_api.py -v
   .venv\Scripts\python.exe -m ruff check backend/ tests/
   .venv\Scripts\python.exe -m mypy backend/
   .venv\Scripts\python.exe -m bandit -r backend/
   ```
2. **Frontend:**
   ```powershell
   cd frontend
   npm run build
   ```

## Pull Request Checklist
- [ ] Unit and integration tests pass using disposable/in-memory databases.
- [ ] `ruff`, `mypy`, and `bandit` pass with no unjustified suppressions.
- [ ] Frontend `npm run build` (`tsc && vite build`) passes.
- [ ] Documentation and status files accurately reflect implemented behavior.
