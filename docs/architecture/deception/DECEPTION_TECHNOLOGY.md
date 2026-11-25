# AEGIS ONE — Phase 8.7: Deception Technology Engine
## Architectural Reference & Safety Guide

### 1. Purpose & Design Philosophy
The **AEGIS ONE Deception Technology Engine** is an active defense subsystem designed to detect malicious reconnaissance, credential theft, and unauthorized network traversal with maximum confidence and zero false positives. Because legitimate users, services, and automation have zero operational rationale for interacting with decoy network interfaces or querying synthetic canary tokens, all interactions are categorized as:
- **Epistemic Badge:** `[OBSERVED FACT]`
- **Detection Rule:** `RULE-015: Deception Decoy Interaction / Honeytoken Access`
- **Default Confidence:** `0.99` (99% baseline confidence)

---

### 2. Safety Invariants & Boundary Enforcements

1. **Strict Egress-Denial (Outbound Connection Prohibition):**
   - Decoys run with mandatory egress-blocking rules (`egress_deny: True`). Under no circumstance can an AEGIS ONE decoy initiate an outbound connection, eliminating the risk of being abused as a reflection proxy, pivot relay, or scanning node.
2. **Purely Synthetic Credentials & Data:**
   - All honeytokens (AWS Keys, Database URIs, API Bearer Tokens, Canary DNS records) are generated using cryptographic random seeds mixed with tenant HMAC hashes.
   - Decoy files and databases contain 100% synthetic mock tables with zero real customer data, real keys, or production infrastructure secrets.
3. **Strict Resource Bounds & DoS Protection:**
   - Captured incoming interaction payloads are strictly truncated at **64 KB** (`[TRUNCATED_AT_64KB]`) to prevent memory exhaustion and buffer overflows.
   - Per-tenant in-memory interaction ring buffers are bounded to **5,000 entries** with FIFO eviction.
4. **Zero Autonomous Response Actions:**
   - Consistent with AEGIS ONE core principles, the Deception Engine never automatically blocks ports, resets switches, terminates connections, or isolates hosts.
   - All generated `RULE-015` incidents require **Human-in-the-Loop (HITL)** analyst triage and explicit authorization.
5. **No Public Listeners Exposed:**
   - Management interfaces are strictly internal, authenticated via JWT `TokenPayload`, and protected by RBAC permissions (`assets:manage`, `policies:manage`, `alerts:read`).

---

### 3. Cryptographic Audit Seal Architecture
To guarantee evidence integrity for forensic analysis and legal proceedings:
1. Every captured interaction generates a SHA-256 hash of the received payload.
2. An HMAC-SHA256 signature is derived over `record_id:tenant_id:payload_hash` using the system salt.
3. The resulting 64-character hex signature is stored in `hmac_sha256_audit_seal` and dispatched to the Phase 4 append-only HMAC audit ledger.

---

### 4. REST Endpoints Summary
All endpoints are mounted under `/api/v1/deception`:

| Method | Endpoint | Permission | Description |
| :--- | :--- | :--- | :--- |
| `POST` | `/decoys` | `assets:manage` | Register an isolated low-interaction decoy |
| `GET` | `/decoys` | `assets:read` | List active decoys for tenant |
| `GET` | `/decoys/{id}` | `assets:read` | Get specific decoy details |
| `POST` | `/honeytokens` | `policies:manage` | Generate synthetic canary token (AWS, DB, API, DNS) |
| `GET` | `/honeytokens` | `policies:read` | List active honeytokens |
| `GET` | `/honeytokens/{id}` | `policies:read` | Get specific honeytoken details |
| `POST` | `/events` | `assets:manage` | Ingest decoy probe or token trigger event |
| `GET` | `/events` | `alerts:read` | List historical interaction records & evidence |
| `GET` | `/overview` | `alerts:read` | Aggregate metrics for SIEM / Network Dashboard |
