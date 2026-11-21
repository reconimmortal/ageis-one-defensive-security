# AEGIS ONE — Automation & DevSecOps Scripts (`scripts/`)

## Responsibility
The `scripts/` directory provides automated tooling for local development, security verification, artifact signing, and CI/CD operations.

## Submodules
- `dev/`:
  - `bootstrap.py`: Verifies host toolchain, checks virtualenv, and configures `.env`.
  - `check_health.py`: Validates connectivity to local PostgreSQL and Redis services.
- `security/`:
  - `generate_sbom.py`: Generates Software Bill of Materials (SBOM) in CycloneDX / SPDX formats.
  - `sign_release.py`: Cryptographically signs release artifacts using minisign / cosign.
  - `audit_dependencies.py`: Executes automated SCA scans (`pip-audit`, `npm audit`).
- `ci/`: Scripts invoked by continuous integration runners to enforce coverage and security gates.
