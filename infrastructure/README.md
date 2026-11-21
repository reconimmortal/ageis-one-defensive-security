# AEGIS ONE — Infrastructure as Code (`infrastructure/`)

## Responsibility
The `infrastructure/` directory contains containerization, orchestration, and environment configuration manifests for hosting the platform components.

## Submodules
- `docker/`: Hardened, non-root multi-stage Dockerfiles for `backend`, `frontend`, `engines`, and mock probes.
- `compose/`:
  - `docker-compose.yml`: Core service topology (PostgreSQL, Redis, Central Gateway).
  - `docker-compose.dev.yml`: Local developer overrides with hot-reloading enabled.
  - `docker-compose.test.yml`: Ephemeral container configuration for automated integration test suites.
- `k8s/`: Production-grade Kubernetes manifests, Helm charts, and ingress TLS configurations.
