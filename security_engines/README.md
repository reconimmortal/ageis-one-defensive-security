# AEGIS ONE — Defensive Security Engines (`security_engines/`)

## Responsibility
The `security_engines/` directory houses independent, decoupled defensive security analysis engines covering the core cybersecurity domains.

## Architecture & Submodules
- `common/`: Base engine interfaces (`BaseEngine`), lifecycle hooks, and shared telemetry event schemas.
- `endpoint_engine/` (Domain A): Aggregates host telemetry, evaluates File Integrity Monitoring (FIM) events, and analyzes process lineage.
- `network_engine/` (Domain B): Ingests network flow logs, DNS queries, and normalizes IDS/IPS alerts.
- `identity_engine/` (Domain C): Analyzes authentication logs, detects brute-force patterns, and monitors privilege escalation.
- `appsec_engine/` (Domain D): Ingests WAF events, API anomaly metrics, and evaluates OWASP Top 10 rule matches.
- `cloud_engine/` (Domain E): Evaluates Cloud Security Posture Management (CSPM) and Kubernetes audit logs.
- `data_engine/` (Domain F): Manages sensitive data discovery rules, encryption monitoring, and DLP patterns.

## Boundary Rules
- Engines communicate with each other and the central gateway strictly via the Redis event stream bus.
- Direct peer-to-peer code imports between engines are strictly prohibited.
- Engines do NOT connect directly to the relational database; they publish analysis results to the event bus.
