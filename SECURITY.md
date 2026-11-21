# AEGIS ONE — Security Policy & Vulnerability Disclosure

AEGIS ONE is a defensive cybersecurity platform. We hold the security of our platform, agents, communication protocols, and dependency supply chain to the highest possible standard.

---

## 1. Supported Versions

Security updates and patches are actively provided for:

| Version | Status | Supported |
| :--- | :--- | :---: |
| `0.1.x` (Alpha / Foundation) | Active Development | Yes |
| `< 0.1.0` | Deprecated | No |

---

## 2. Reporting a Vulnerability

If you discover a security vulnerability or potential threat in AEGIS ONE:

1. **Do NOT open a public GitHub issue.**
2. Email your findings directly to the Security Team:  
   **`security@aegis-one.local`** (or designated security contact).
3. Encrypt your advisory using our Security PGP Key (available in `configs/security/security-pgp.asc` once initialized).

### What to Include in Your Advisory
- Vulnerability classification (e.g. CWE / OWASP ASVS category).
- Component affected (`backend`, `agents`, `security_engines`, `ai_security`, etc.).
- Step-by-step reproduction instructions or safe proof-of-concept.
- Potential impact assessment on confidentiality, integrity, or availability.
- Suggested remediation or patch, if known.

---

## 3. Response Commitments & SLA

- **Initial Acknowledgment:** Within 24 hours of receipt.
- **Triage & Severity Assessment:** Within 72 hours.
- **Remediation & Patch Target:**
  - Critical Severity (CVSS 9.0–10.0): Target patch within 7 days.
  - High Severity (CVSS 7.0–8.9): Target patch within 14 days.
  - Medium / Low Severity: Included in next planned sprint release.

---

## 4. Platform Security Architecture Standards

AEGIS ONE is engineered against the following defensive security benchmarks:

- **NIST Secure Software Development Framework (SSDF) SP 800-218**
- **NIST Cybersecurity Framework (CSF) 2.0**
- **OWASP Application Security Verification Standard (ASVS) v4.0.3 Level 2**
- **OWASP Mobile Application Security Verification Standard (MASVS)**
- **NIST AI Risk Management Framework (AI RMF 1.0)**
- **CIS Benchmarks for Endpoint and Infrastructure Hardening**

### Core Security Controls
- **Anti-Tampering:** Probes detect unauthorized process modification, file tampering, and memory injection.
- **Zero Direct Database Exposure:** Agents communicate strictly over mutual TLS (mTLS) with authenticated API gateways.
- **Tamper-Evident Audit Logging:** Cryptographically chained log records for all security events.
- **Mandatory Human-in-the-Loop:** Automated actions never execute destructive remediations (quarantine, kill, isolate) without human operator authorization.
