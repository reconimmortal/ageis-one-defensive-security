# AEGIS ONE — FINAL SECURITY AUDIT REPORT

**Date:** 2026-12-05  
**Repository:** `C:\Users\acer\OneDrive\Attachments\AGEIS_ONE` (`master` @ `559932e`)

## 1. Security Controls Verified
- **Unauthenticated Route Protection (DOM-D):** Fixed [AppSecurityDashboard.tsx](file:///C:/Users/acer/OneDrive/Attachments/AGEIS_ONE/frontend/src/components/app_security/AppSecurityDashboard.tsx#L225) (`if (!user || authRequired)`) so unauthenticated users cannot view DOM-D findings or assessment controls. Verified via Playwright E2E (`unauthenticated protected domain prompts for authentication` **PASSED**).
- **Connector SSRF & Secret Redaction:** `HttpJsonConnector` enforces `SSRFGuard.validate_url`, TLS verification by default, bounded timeouts/retries, and `redact_secrets`. Verified via `test_stage6_connector_architecture.py` (**2 passed**).
- **Static Type Safety & Linting:** `mypy backend --ignore-missing-imports` (**0 errors in 122 files**); `ruff check backend tests` (**All checks passed**).
- **Defensive-Only Posture:** No autonomous destructive remediation introduced; all security response actions remain human-approved.

## 2. Unresolved Security Gates
- **PostgreSQL 16 Row-Level Security (Stage 5):** **BLOCKED** — `test_pg_rls_enforcement.py` has not been executed against a live PostgreSQL 16 instance (Docker Engine stopped; port `5432` closed).
- **Live Security Engine TLS/Auth Verification (Stage 7):** All 7 adapters (Wazuh, Suricata, MISP, Zeek, YARA, ClamAV, OpenCTI) are verified against local HTTP simulators/parsers only.

- **Bandit SAST (`backend/`):** **BLOCKED / STALLED** — `.venv\Scripts\bandit.exe -r backend -ll -q -f txt` hung without output. Diagnosis isolated the stall to `import bandit` itself hanging inside `.venv` (`.venv\Scripts\python.exe -c "print('ok')"` succeeds in ~3s, whereas `.venv\Scripts\python.exe -m bandit --version` and `.venv\Scripts\python.exe -c "import bandit"` both hang indefinitely, likely due to OneDrive-synced `.venv` files or a blocked package import).
- **Bandit Safe Isolation Test (`%TEMP%\bandit_iso_venv`):** **BLOCKED / STALLED** — Created a clean temporary venv outside OneDrive (`Python 3.12.8`, `bandit==1.7.10` installed cleanly). `python -c "import bandit; print('IMPORT_OK')"` hung (>10s) and `python -m bandit --version` hung (>15s). This proves the stall is **not** specific to the original `.venv` or OneDrive; it reproduces in a fresh Python 3.12.8 environment on this host.
- **Bandit Deep Root-Cause Investigation:** **CONFIRMED ROOT CAUSE** — Both `.venv` (OneDrive) and `%TEMP%\bandit_iso_venv` (outside OneDrive) have `Python 3.12.8`, `bandit 1.7.10`, and `stevedore 5.10.0`. In both environments, `importlib.metadata.distributions()`, `importlib.metadata.entry_points()`, and `bandit.plugins` entry-point enumeration succeed in `0.31s–0.41s`, whereas `stevedore.extension.ExtensionManager(..., invoke_on_load=False)` times out (`>6s`). Because `bandit/core/extension_loader.py` runs `MANAGER = Manager()` at import time, `import bandit` hangs inside `stevedore 5.10.0` `ExtensionManager` initialization.
- **Bandit SAST (`backend/`) via `%TEMP%\bandit_iso_venv` (`stevedore==5.4.0`):** **COMPLETED** (exit code `1`, `21,057` lines scanned, `0` files skipped).
  - **Findings:** `0` High, `1` Medium (`[B310:blacklist]` at `backend/app/connectors/adapters/http_base.py:96` — `urllib.request.urlopen`, already annotated `# noqa: S310` and guarded by `SSRFGuard.validate_url`).
  - **Repo `.venv` Status:** Untouched (`stevedore==5.10.0` remains in `.venv` pending user approval to pin `stevedore==5.4.0`).
- **Stevedore Compatibility Fix & Repo `.venv` Bandit Scan:** **COMPLETED (1 MEDIUM FINDING — NOT PASS)**
  - **Dependency Change:** Pinned `stevedore==5.4.0` in `.venv` (replacing `5.10.0`; `bandit 1.7.10` requires `stevedore>=1.20.0`, no other package requires `stevedore>=5.10.0`).
  - **Compatibility Evidence:** `python -m pip check` → `No broken requirements found.`; `import bandit` → `IMPORT_OK`; `python -m bandit --version` → `1.7.10`.
  - **Bandit Scan (`backend/`):** `.venv\Scripts\python.exe -m bandit -r backend -ll -q -f txt` exited with code `1` (`21,057` lines scanned, `0` skipped, `0` High, `1` Medium).
  - **B310 Manual Review ([http_base.py](file:///C:/Users/acer/OneDrive/Attachments/AGEIS_ONE/backend/app/connectors/adapters/http_base.py#L96)):** `_validate_endpoint()` calls `SSRFGuard.validate_url(url)` before `urllib.request.urlopen(...)`, but `urlopen` uses the default redirect handler and does not re-validate redirect targets (nor `https://` URLs when `allow_private_loopback_for_local_engine=True`). **Proposed Fix (Awaiting Approval):** Use a custom `urllib.request.HTTPRedirectHandler` that re-validates redirect targets via `_validate_endpoint(newurl)` (or disable redirects).
- **B310 SSRF Redirect Validation Fix & Bandit Gate:** **PASS**
  - **Implementation ([http_base.py](file:///C:/Users/acer/OneDrive/Attachments/AGEIS_ONE/backend/app/connectors/adapters/http_base.py)):** Added `_SSRFSafeRedirectHandler(urllib.request.HTTPRedirectHandler)` with `max_redirects=5` and per-hop `_validate_endpoint(newurl)` validation, and replaced `urllib.request.urlopen` with `urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), redirect_handler).open(req, timeout=self.timeout_seconds)`.
  - **Tests:** `pytest tests/integration/test_stage6_connector_architecture.py tests/unit/test_phase9/test_connector_ssrf_and_itsm_hardening.py tests/unit/test_phase9/test_http_base_ssrf_redirects.py -q` → **16 passed in 1.48s** (exit code `0`).
  - **Ruff Security Rules:** `.venv\Scripts\ruff.exe check backend --select S --statistics` → **exit code `0`** (0 findings).
  - **Bandit Scan:** `.venv\Scripts\python.exe -m bandit -r backend -ll -q -f txt` → **exit code `0`** (0 High/Medium findings).
  - **Remaining Limitation:** `SSRFGuard.validate_url` validates DNS/IP before connection, but `urllib.request` resolves DNS again at socket connect time (TOCTOU DNS rebinding is not pinned at the socket layer).
- **Advanced SSRF DNS Rebinding Audit (Read-Only):**
  - **Verified Protections:** `SSRFGuard.validate_url` checks schemes (`http`/`https`), IPv4/IPv6 literals (including IPv4-mapped IPv6), and all `socket.getaddrinfo` A/AAAA records against `BLOCKED_NETWORKS` and `ipaddress` flags; `_SSRFSafeRedirectHandler` re-validates every redirect hop (`max_redirects=5`).
  - **DNS TOCTOU & Proxy Risk:** `SSRFGuard.validate_url` resolves DNS before `opener.open(req)`, and `http.client` resolves DNS a second time at `socket.create_connection`, leaving a TOCTOU DNS rebinding window. Additionally, `build_opener` includes default `ProxyHandler` (env proxy bypass risk).
  - **Proposed Mitigation (Awaiting Approval):** Pin the validated IP from `SSRFGuard` into custom `HTTPHandler`/`HTTPSHandler` connection classes (connecting to `pinned_ip` while preserving `server_hostname=host` for TLS SNI/cert verification and `Host` header), and pass `ProxyHandler({})` to disable env proxies.
- **DNS Rebinding & Proxy Bypass Mitigation:** **IMPLEMENTED & VERIFIED**
  - **IP-Pinned Transport ([base.py](file:///C:/Users/acer/OneDrive/Attachments/AGEIS_ONE/backend/app/connectors/base.py), [http_base.py](file:///C:/Users/acer/OneDrive/Attachments/AGEIS_ONE/backend/app/connectors/adapters/http_base.py)):** Added `SSRFGuard.resolve_and_validate(url)` (resolves DNS once, validates all A/AAAA records, fails closed on DNS error) and `_PinnedHTTPConnection`/`_PinnedHTTPSConnection` + `_PinnedHTTPHandler`/`_PinnedHTTPSHandler` so sockets connect directly to the validated `pinned_ip` while preserving `Host` header and `server_hostname` for TLS SNI/certificate verification. Disabled env proxy inheritance via `urllib.request.ProxyHandler({})`.
  - **Tests:** `pytest tests/integration/test_stage6_connector_architecture.py tests/unit/test_phase9/test_connector_ssrf_and_itsm_hardening.py tests/unit/test_phase9/test_http_base_ssrf_redirects.py tests/unit/test_phase9/test_http_base_ssrf_pinning.py -q` → **30 passed in 2.44s** (exit code `0`).
  - **Ruff & Bandit:** `ruff check backend --select S --statistics` → **exit code `0`**; `python -m bandit -r backend -ll -q -f txt` → **exit code `0`** (0 High/Medium findings).
- **Independent SSRF Verification Matrix:**
  - **A. Socket-level IP Pinning:** **PASS** (`SSRFGuard.resolve_and_validate` in `base.py:36-73`; `_PinnedHTTPConnection`/`_PinnedHTTPSConnection` in `http_base.py:29-62`; verified via `test_pinned_http_connection_connects_to_pinned_ip_without_second_dns_lookup` and `test_dns_rebinding_between_requests_cannot_reach_private_ip_on_connect`).
  - **B. TLS Verification & SNI:** **PASS** (`_PinnedHTTPSConnection.connect` passes `server_hostname=self.host` with `ssl.create_default_context()` (`check_hostname=True`, `CERT_REQUIRED`); verified via `test_pinned_https_connection_preserves_tls_sni_and_cert_verification`). *Note:* `verify_tls=False` is an explicit opt-out on `HttpJsonConnector`; invalid-cert rejection against a live local TLS server was not separately executed (`NOT VERIFIED` live).
  - **C. Proxy Protection:** **PASS** (`urllib.request.ProxyHandler({})` in `http_base.py:182`; verified via `test_env_proxy_variables_do_not_bypass_destination_validation`). Lowercase `http_proxy`/`https_proxy`/`all_proxy` were not separately tested (`NOT VERIFIED` lowercase, though `ProxyHandler({})` clears all proxy schemes).
  - **D. IPv4 / IPv6 & DNS Failure:** **PASS** (`test_resolve_and_validate_rejects_mixed_public_and_private_a_aaaa`, `test_resolve_and_validate_blocks_ipv4_ipv6_and_mapped_ranges`, `test_resolve_and_validate_fails_closed_on_dns_error`).
  - **E. Regression, Ruff & Bandit:** **PASS** (`pytest tests/unit/test_phase9/ tests/integration/test_stage6_connector_architecture.py -q` → **56 passed in 5.26s**; `ruff check backend --select S --statistics` → exit code `0`; `python -m bandit -r backend -ll -q -f txt` → exit code `0`).
- **Stage 6 Final Verification Gap Closure:** **VERIFIED COMPLETE**
  - **Live Local TLS & SNI ([test_http_base_tls_and_proxy_verification.py](file:///C:/Users/acer/OneDrive/Attachments/AGEIS_ONE/tests/unit/test_phase9/test_http_base_tls_and_proxy_verification.py)):** **PASS** (`5 passed in 1.72s`) — verified valid cert + SNI against pinned IP `127.0.0.1`, rejection of self-signed cert without CA (`SSLCertVerificationError`), and rejection of wrong-hostname cert (`SSLCertVerificationError`).
  - **Lowercase & Conflicting Proxy Env Vars:** **PASS** — verified `http_proxy`, `https_proxy`, `all_proxy`, and conflicting uppercase/lowercase combinations cannot bypass `SSRFGuard` (`ProxyHandler({})`).
  - **Full Backend Pytest Suite:** `.venv\Scripts\python.exe -m pytest tests/ -q` → **633 passed, 4 skipped in 114.11s** (exit code `0`).
- **PostgreSQL 16 RLS Live Verification:** **BLOCKED** — Launched Docker Desktop with user approval, but `dockerDesktopLinuxEngine` did not become available (`open //./pipe/dockerDesktopLinuxEngine: The system cannot find the file specified`), port `5432` is closed, and no local PostgreSQL installation was found. `tests/integration/test_pg_rls_enforcement.py` cannot run without a live PostgreSQL 16 instance.

## Final Master Reconciliation (2026-12-05)
- **Backend Regression:** `pytest tests/ -q` → **633 passed, 4 skipped in 123.66s** (exit code `0`).
- **Static Analysis & SAST:** `ruff check backend tests` → exit code `0`; `mypy backend --ignore-missing-imports` → **0 errors in 122 files** (exit code `0`); `bandit -r backend -ll -q -f txt` → **exit code `0`** (0 High/Medium findings).
- **Frontend Build & E2E:** `tsc && vite build` → **built in 13.51s** (exit code `0`); `npx playwright test` → **2 passed, 1 skipped in 2.9s** (exit code `0`).
- **Remaining Blockers:**
  1. **PostgreSQL 16 RLS Live Verification:** **BLOCKED** (`dockerDesktopLinuxEngine` unavailable; port `5432` closed).
  2. **External Security-Engine Live TLS/Auth:** **PENDING** (7 adapters verified against local simulators/parsers only).

## Live PostgreSQL 16 RLS Verification (2026-12-05)
- **PostgreSQL Server:** `PostgreSQL 16.16` (`aegis-pg16-test` on `127.0.0.1:5432`, Docker Engine `29.10.1`).
- **RLS Test Role:** `aegis_rls_tester` (`rolsuper=f`, `rolbypassrls=f`, non-table-owner across 49 tables).
- **Test Result:** `pytest tests/integration/test_pg_rls_enforcement.py -v -rs` → **2 passed in 0.63s** (exit code `0`: `test_pg_rls_cross_tenant_isolation_enforced` PASSED, `test_pg_rls_missing_tenant_context_fails_closed` PASSED).
- **Remaining Blocker:** External security-engine live TLS/auth verification (Wazuh, Suricata, MISP, Zeek, YARA, ClamAV, OpenCTI) remains **BLOCKED** (no live endpoints/credentials).

## Live PostgreSQL 16 Full-Suite Regression Repair (2026-12-05)
- **Full Backend Pytest (`tests/` against `PostgreSQL 16.16`):** **635 passed, 2 skipped in 107.09s** (exit code `0`, `0` failed, `0` errors).
- **Fixes:** Disposed `engine` / `engine.sync_engine` per test in `tests/conftest.py`, isolated `Settings(_env_file=None)` in `test_config.py`, `test_security_hardening.py`, and `test_cross_module_integration.py`, and scoped `with TestClient(app) as client:` across all requests in `test_dom_d_api_posture.py`.
