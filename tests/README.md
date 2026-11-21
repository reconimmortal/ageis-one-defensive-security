# AEGIS ONE — Automated Testing Suites (`tests/`)

## Responsibility
The `tests/` directory contains all automated test suites across the five testing tiers defined in [`docs/testing/TESTING_STRATEGY.md`](file:///C:/Users/acer/OneDrive/Attachments/AGEIS_ONE/docs/testing/TESTING_STRATEGY.md).

## Submodules
- `unit/`: Fast, isolated tests for backend services, schemas, cryptographic utilities, and engine algorithms.
- `integration/`: Multi-service tests verifying API endpoints with PostgreSQL transactions and Redis stream pub/sub.
- `security/`: Automated SAST checks (`bandit`, `semgrep`), secret leak verification, and ASVS Level 2 validation tests.
- `performance/`: Locust / custom benchmark scripts evaluating CPU, memory, latency, and event ingestion throughput under load.
- `chaos/`: Fault injection tests verifying watchdog service restarts, database failover, and agent network disconnect recovery.
- `fixtures/`: Shared test data, mock telemetry payloads, and synthetic Sigma rules.
