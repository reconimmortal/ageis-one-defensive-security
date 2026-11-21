# AEGIS ONE — Module Dependencies & Decoupling Specifications

**Document Version:** 1.0.0  
**Status:** Approved  
**Governing Rule:** Downstream components must never directly depend on upstream components.

---

## 1. Inter-Module Dependency Matrix

| Component | Depends On (Direct Import) | Communicates Via (Network/IPC) | Direct DB Access? |
| :--- | :--- | :--- | :---: |
| **API Gateway** | `backend/app/core/`, `schemas/`, `models/` | HTTPS, WebSocket | Yes (ORM) |
| **Auth & RBAC** | `backend/app/core/`, `models/` | Internal function call | Yes (ORM) |
| **Audit Logger** | `backend/app/core/` | Internal function call / Async Queue | Yes (Append-only) |
| **Correlation Engine** | `security_engines/common/` | Redis Stream Bus | No |
| **Endpoint Engine** | `security_engines/common/` | Redis Stream Bus, mTLS socket | No |
| **Network Engine** | `security_engines/common/` | Redis Stream Bus, Unix socket | No |
| **Sensor Probes** | `agents/common/` | mTLS HTTPS / gRPC | **NEVER** |
| **External Adapters**| `integrations/common/` | REST / Socket to external tool | No |

---

## 2. Decoupling Rules & Architectural Constraints

1. **Agent Independence:**
   - Probes located in `agents/` have **zero** code dependency on `backend/` or `security_engines/`.
   - Probes use only shared DTO schemas located in `agents/common/protocol/`.
2. **Database Isolation:**
   - Probes and external adapters are strictly forbidden from establishing direct database connections.
   - All state mutations must be validated and executed through the Central API Gateway.
3. **Engine Pluggability:**
   - Security engines must inherit from `security_engines.common.BaseEngine`.
   - Engines must not import or invoke methods from peer engines directly. Inter-engine collaboration is orchestrated exclusively through the Redis event stream bus.
4. **Third-Party Adapter Containment:**
   - External dependencies (e.g. Wazuh client libraries, Suricata parsers) must remain completely encapsulated inside `integrations/`.
   - No core platform engine may import third-party SDKs directly.
