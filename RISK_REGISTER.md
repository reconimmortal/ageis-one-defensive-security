# AEGIS ONE — Risk Register

> **Canonical Risk Register.** Mirrored with [`docs/tracking/RISK_REGISTER.md`](file:///C:/Users/acer/OneDrive/Attachments/AGEIS_ONE/docs/tracking/RISK_REGISTER.md).

---

## Active Risk Register

| Risk ID | Category | Description | Severity | Mitigation Strategy | Owner | Status |
| :---: | :--- | :--- | :---: | :--- | :--- | :---: |
| **RSK-001** | Environment | **OneDrive Filesystem Synchronization Conflicts:** Developing in `OneDrive\Attachments\AGEIS_ONE` risks file locking during builds and virtualenv creation. | **16 (High)** | Exclude `.venv`, `node_modules`, `data/`, and build caches via `.gitignore`. If locking persists, migrate repo to dedicated local partition (e.g. `C:\dev\aegis-one`). | DevSecOps | Active |
| **RSK-002** | Supply Chain | **Cutting-Edge Python Version Compatibility:** Host has Python 3.14.6; certain C-extensions (YARA, Cryptography, Scapy, ML wheels) may lack pre-built wheels on Windows. | **16 (High)** | Pin virtual environment to Python 3.11/3.12 compatibility standard; verify pure-python or modern wheel availability. | Principal Eng | Active |
| **RSK-003** | Architecture | **Monolithic Bloat & Premature Implementation:** Attempting to build all 14 domains simultaneously risks incomplete, untested spaghetti architecture. | **20 (Critical)** | Enforce strict 10-phase development lifecycle. Only develop one verified module at a time adhering to the 12-point completion criteria. | Product Architect | Active |
| **RSK-004** | Security | **Agent Compromise / Platform Self-Protection:** Compromise of an endpoint agent could expose central API credentials or allow false telemetry injection. | **15 (High)** | Implement mutual TLS (mTLS), unique per-agent token credentials, tamper detection, and zero direct database access. | Defensive Eng | Active |
| **RSK-005** | Safety | **Destructive Automated Response / False Positives:** Automated quarantine or process termination of critical business assets can cause operational denial-of-service. | **15 (High)** | Mandatory human-in-the-loop approval requirement for high-impact actions. Explainable AI outputs detailing confidence scores. | QA / AI Lead | Active |
| **RSK-006** | Platform | **OS-Level Capability Disparities:** Endpoint features (e.g. kernel drivers, eBPF, ETW) vary drastically between Windows, Linux, macOS, and iOS/Android. | **15 (High)** | Design modular capability negotiation. Never claim cross-platform feature parity where OS kernel boundaries forbid it. | Systems Eng | Active |
