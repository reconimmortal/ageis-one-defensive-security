# AEGIS ONE — Risk Register

**Risk Management Framework:** Aligned with NIST AI RMF, ISO/IEC 27005, and OWASP ASVS.  
**Severity Calculation:** $\text{Risk Score} = \text{Likelihood (1-5)} \times \text{Impact (1-5)}$  
- Low: 1–5 | Medium: 6–11 | High: 12–19 | Critical: 20–25

---

## Active Risk Register

| Risk ID | Category | Description | Likelihood (1-5) | Impact (1-5) | Score | Mitigation Strategy | Owner | Status |
| :---: | :--- | :--- | :---: | :---: | :---: | :--- | :--- | :---: |
| **RSK-001** | Environment | **OneDrive Filesystem Synchronization Conflicts:** Developing in `OneDrive\Attachments\AGEIS_ONE` risks file locking and database/git index corruption during builds. | 4 | 4 | **16 (High)** | Strictly exclude `.venv`, `node_modules`, `data/`, and build caches via `.gitignore`. If locking persists, recommend migrating repo to dedicated local partition (e.g. `C:\dev\aegis-one`). | DevSecOps | Active |
| **RSK-002** | Supply Chain | **Cutting-Edge Python Version Compatibility:** Host has Python 3.14.6; certain C-extensions (YARA, Cryptography, Scapy, ML wheels) may lack pre-built wheels on Windows. | 4 | 4 | **16 (High)** | Pin development virtual environment to Python 3.11/3.12 compatibility standard; verify wheel availability prior to adding dependencies. | Principal Eng | Active |
| **RSK-003** | Architecture | **Monolithic Bloat & Premature Implementation:** Attempting to build all 14 domains simultaneously risks incomplete, untested spaghetti architecture. | 4 | 5 | **20 (Critical)** | Enforce strict 10-phase development lifecycle. Only develop one verified module at a time adhering to the 12-point completion criteria. | Product Architect | Active |
| **RSK-004** | Security | **Agent Compromise / Platform Self-Protection:** Compromise of an endpoint agent could expose central API credentials or allow false telemetry injection. | 3 | 5 | **15 (High)** | Implement mutual TLS (mTLS), unique per-agent token credentials, tamper detection, and zero direct database access. | Defensive Eng | Active |
| **RSK-005** | Safety | **Destructive Automated Response / False Positives:** Automated quarantine or process termination of critical business assets can cause operational denial-of-service. | 3 | 5 | **15 (High)** | Mandatory human-in-the-loop approval requirement for high-impact actions. Explainable AI outputs detailing confidence scores. | QA / AI Lead | Active |
| **RSK-006** | Platform | **OS-Level Capability Disparities:** Endpoint features (e.g. kernel drivers, eBPF, ETW) vary drastically between Windows, Linux, macOS, and iOS/Android. | 5 | 3 | **15 (High)** | Design modular capability negotiation. Never claim cross-platform feature parity where OS kernel boundaries forbid it. | Systems Eng | Active |
