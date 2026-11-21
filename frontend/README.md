# AEGIS ONE — Enterprise Web Management Console (`frontend/`)

## Responsibility
The `frontend/` directory contains the modern, responsive enterprise web dashboard for security operators, SOC analysts, and system administrators.

## Technology Stack
- React 18+ with TypeScript
- Vite build tooling for fast HMR
- TailwindCSS for responsive security console styling
- React Query & Axios for resilient API communication with token refresh interceptors

## Architecture & Submodules
- `src/components/`: Shared UI design system components (buttons, tables, modals, alert banners, metric cards).
- `src/features/`: Domain-specific feature modules:
  - `auth/`: Login, MFA setup, session timeout.
  - `dashboard/`: Executive posture overview, threat map, alert timeline.
  - `endpoints/`: Fleet asset inventory, probe status, host telemetry.
  - `alerts/`: Incident triage, Sigma match inspector, MITRE ATT&CK matrix view.
  - `remediation/`: Human-in-the-loop authorization approval portal.
- `src/services/`: Central API client and WebSocket handlers.
- `src/store/`: Client-side state management.
