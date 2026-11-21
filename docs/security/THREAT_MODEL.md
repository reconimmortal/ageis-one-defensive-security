# AEGIS ONE — Platform Threat Model (STRIDE & MITRE ATT&CK)

**Document Version:** 1.0.0  
**Status:** Approved  
**Methodology:** Microsoft STRIDE & MITRE ATT&CK Framework

---

## 1. Threat Modeling Overview

As a defensive cybersecurity platform, AEGIS ONE itself is a high-value target for adversaries. Compromising an endpoint probe, spoofing telemetry, or altering audit logs could blind SOC analysts or allow privilege escalation across enterprise nodes.

---

## 2. STRIDE Threat Analysis & Platform Countermeasures

| STRIDE Category | Threat Description | Attack Vector | Countermeasure / Security Control |
| :--- | :--- | :--- | :--- |
| **Spoofing Identity** | Adversary impersonates a legitimate sensor probe to inject fraudulent telemetry. | Unauthenticated API endpoint or stolen agent identifier. | Mutual TLS (mTLS) with pinned client certificates and rotating ephemeral session tokens. |
| **Tampering with Data**| Malware on endpoint attempts to modify probe binaries or local cached logs. | Local administrative privilege or memory injection. | OS-level service protection (ACLs), binary self-hashing, and append-only SQLite buffers. |
| **Repudiation** | Rogue administrator performs unauthorized actions (e.g., disabling firewall rules) and denies it. | Deleting database log records. | Cryptographically chained, append-only audit trail with remote syslog mirroring. |
| **Information Disclosure** | Sensitive customer data or encryption keys intercepted in transit. | Network eavesdropping or packet sniffing. | Strict TLS 1.3 encryption on all connections; envelope encryption for database secrets. |
| **Denial of Service** | Flood of bogus telemetry events designed to exhaust central gateway memory/CPU. | Telemetry API endpoint flooding. | Token bucket rate-limiting at API Gateway; Redis buffering with backpressure drops. |
| **Elevation of Privilege**| Low-privileged user escalates to SuperAdmin to execute remote remediations. | IDOR or broken object-level authorization on API routes. | Strict server-side RBAC validation with OAuth2 scopes and mandatory MFA for privileged roles. |

---

## 3. Human-in-the-Loop (HITL) Safety Gate

To eliminate the catastrophic threat of rogue automated actions (e.g. automated ransomware containment erroneously isolating an entire domain controller farm), AEGIS ONE enforces a mandatory Human-in-the-Loop approval gate:

1. High-impact remediation actions (file quarantine, process termination, network isolation) generate an authorization ticket.
2. An authorized human analyst must review the alert explanation, confidence score, and affected assets.
3. The analyst cryptographically authorizes the action via the Web Console using MFA.
4. The Central Gateway issues an Ed25519-signed Action Token. The probe executes the action only if the signature is valid.
