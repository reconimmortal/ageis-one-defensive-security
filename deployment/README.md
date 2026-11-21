# AEGIS ONE — Production Packaging & Deployment (`deployment/`)

## Responsibility
The `deployment/` directory contains packaging configurations, release manifests, and installation installers for deploying AEGIS ONE in enterprise environments.

## Submodules
- `packages/`: Packaging definitions for host endpoint probes:
  - `windows/`: MSI / executable installer definitions with quiet deployment flags for GPO / Intune.
  - `linux/`: Debian (`.deb`) and Red Hat (`.rpm`) package build scripts and systemd service units.
  - `macos/`: macOS `.pkg` installer and launchd daemon plist configurations.
- `helm/`: Kubernetes Helm charts for distributed enterprise Central Management deployments.
- `ansible/`: Automation playbooks for fleet agent deployment and policy distribution.
