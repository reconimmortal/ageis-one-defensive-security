# AEGIS ONE — Sensor & Agent Probes (`agents/`)

## Responsibility
The `agents/` directory contains cross-platform host sensor daemons responsible for collecting endpoint telemetry and executing authorized remediation commands.

## Submodules
- `common/`:
  - `protocol/`: Lightweight telemetry DTOs and command schemas.
  - `transport/`: mTLS HTTPS/gRPC client with certificate pinning.
  - `cache/`: Local SQLite circular buffer for offline event storage during network outages.
- `windows_probe/`: Windows-specific telemetry sensor leveraging Event Tracing for Windows (ETW), Win32 API, and service monitors.
- `linux_probe/`: Linux sensor leveraging `auditd` netlink socket and eBPF probes for process and file tracking.
- `macos_probe/`: macOS sensor interfacing with the EndpointSecurity framework.

## Constraints & Budgets
- Probes run as lightweight, low-privilege system daemons with strict resource limits:
  - Memory: $< 75\text{ MB}$ RSS.
  - CPU: $< 2\%$ average during background monitoring.
- Probes have ZERO dependency on backend application logic.
