# AEGIS ONE — Known Limitations & External Blockers

**Date:** 2026-12-26

1. **External Security Engines (Not Installed on Host — `BLOCKED`):**
   - `Docker`, `Redis`, `Suricata`, `Zeek`, `Wazuh`, `MISP`, `OpenCTI`, `ClamAV`, `YARA`.
   - `C:` drive has **`3.11 GB` free**; installing Docker Desktop + WSL2 + security images requires **15–30+ GB free**.
2. **Production Operations (Pending Deployment Environment):**
   - Live PostgreSQL 16 backup/restore drill (`scripts/backup_pg.ps1` / `scripts/restore_pg.ps1`) not yet executed on a separate production cluster.
   - Distributed rate limiting uses in-process fallback until live Redis is provisioned.
   - Production TLS termination, reverse proxy, and secret-manager integration remain deployment-time tasks.
3. **Preserved Skipped Pytest Tests (5 skipped):**
   - Expected environment-gated skips (PostgreSQL-specific tests skipped when running the default SQLite isolated test runner).
