# AEGIS ONE — Phase 8.1: Network Security & Passive NDR Technical Architecture

**Document Version:** 1.0.0  
**Phase:** 8.1 (Domain B: Network Security & Passive NDR — Telemetry Ingestion Foundation)  
**Status:** Implemented & Verified  
**Date:** 2026-11-24  

---

## 1. Executive Summary & Scope

Milestone 8.1 delivers the foundational passive network telemetry ingestion, network asset discovery, and adapter credential security framework for AEGIS ONE.

### Milestone 8.1 Capabilities:
1. **Authenticated Adapter Ingestion:** Secure ingestion via `X-Adapter-Key` / Bearer token hashes. High-entropy API keys (256-bit CSPRNG) stored strictly as SHA-256 digests.
2. **Server-Side Tenant Derivation & Spoof Defense:** Tenant context is resolved exclusively server-side. Payloads attempting to supply foreign tenant IDs are strictly rejected with HTTP 403 Forbidden.
3. **Passive Asset Discovery:** Automatic discovery of network assets from observed Layer 2/3/4/7 traffic with IP and MAC correlation.
4. **Canonical 5-Stage Asset Lifecycle:** `DISCOVERED` → `PARTIALLY_FINGERPRINTED` → `FINGERPRINTED` → `AUTHORIZED` / `FLAGGED_UNAUTHORIZED`. Technical confidence **never** auto-authorizes an asset; administrative authorization strictly requires Human-in-the-Loop (HITL) analyst sign-off.
5. **Technical Confidence Decoupling:** Orthogonal calculation of device confidence (0.0–1.0), OS confidence (strictly capped at ≤ 0.75 without endpoint sensor verification), and service confidence (0.0–1.0).
6. **Telemetry Scope Enforcement:** Local adapters (`TELEMETRY_LOCAL`) cannot claim network-wide visibility (`TELEMETRY_NETWORK_WIDE`).
7. **Resource Limits & Fair-Share Backpressure:** Dual token-bucket rate limiter (600 req/min, sustained 1,500 EPS, burst 2,500 EPS, 5 MB/s) and hard memory ceilings (50 MB adapter / 200 MB tenant). Graceful backpressure event shedding past 90% saturation.
8. **Pruned Relational Schema:** Database schema pruned strictly to `network_adapters` and `network_assets`. Flow rollups (Milestone 8.2) and DNS logs (Milestone 8.3/8.4) are explicitly deferred.
9. **Tamper-Evident Audit Integration:** Sensitive state changes (`NETWORK_ADAPTER_REGISTERED`, `NETWORK_ADAPTER_KEY_ROTATED`, `NETWORK_ADAPTER_DEACTIVATED`, `NETWORK_ASSET_AUTHORIZED`, `NETWORK_ASSET_FLAGGED_UNAUTHORIZED`, `TENANT_SPOOF_ATTEMPT_REJECTED`) append to the HMAC-SHA256 audit ledger.

---

## 2. Defensive Security Guardrails

AEGIS ONE Milestone 8.1 operates under strict defensive boundaries:
- **Zero Active Network Scanning:** Passive observation of traffic flows only. No active SYN scanning, ARP probing, or banner grabbing.
- **Zero Packet Injection:** No packet spoofing, TCP RST injection, or ARP cache poisoning.
- **Zero Firewall Modifications:** No automated firewall reconfiguration, iptables modification, or network interface changes.
- **Zero Automated Blocking / Quarantine:** `FLAGGED_UNAUTHORIZED` is purely an advisory metadata state. Destructive response actions strictly require human authorization.
- **Zero Packet Payload Persistence:** Raw packet payloads are strictly discarded at the ingestion boundary (`raw_payload_discarded=True` enforced).

---

## 3. Data Model & Database Schema

### 3.1 Relational Tables (Milestone 8.1 Pruned Scope)

```mermaid
erDiagram
    NETWORK_ADAPTERS ||--o{ NETWORK_ASSETS : "observes (implicit)"

    NETWORK_ADAPTERS {
        varchar adapter_id PK
        varchar tenant_id
        varchar adapter_name
        varchar adapter_type
        varchar telemetry_scope
        varchar api_key_hash
        boolean is_active
        timestamp expires_at
        timestamp last_heartbeat
        timestamp created_at
    }

    NETWORK_ASSETS {
        varchar asset_id PK
        varchar tenant_id
        varchar ip_address
        varchar mac_address
        varchar hostname
        varchar asset_type
        varchar vendor
        varchar os_fingerprint
        float confidence_device
        float confidence_os
        float confidence_service
        varchar lifecycle_status
        varchar authorized_by
        timestamp authorized_at
        timestamp first_seen_at
        timestamp last_seen_at
        json open_ports
        json metadata
    }
```

- **Deferred Tables:** `network_flow_rollups` (deferred to Milestone 8.2); `dns_security_logs` (deferred to Milestone 8.3/8.4).
- **Database Constraints:**
  - `network_adapters`: Primary key on `adapter_id`; compound unique index on `(tenant_id, adapter_name)` (`uq_adapters_tenant_name`); index on `api_key_hash` (`idx_adapters_key_hash`); index on `(tenant_id, is_active)` (`idx_adapters_tenant`).
  - `network_assets`: Primary key on `asset_id`; check constraint `chk_net_lifecycle` enforcing valid 5-stage status strings; partial unique index on `(tenant_id, ip_address, mac_address)` where `mac_address IS NOT NULL` (`uq_net_assets_tenant_ip_mac`); partial unique index on `(tenant_id, ip_address)` where `mac_address IS NULL` (`uq_net_assets_tenant_ip_only`); index on `(tenant_id, lifecycle_status)` (`idx_net_assets_tenant_status`).

---

## 4. REST API Specification

| Endpoint | Method | Permission | Description |
| :--- | :---: | :--- | :--- |
| `/api/v1/network/telemetry/ingest` | `POST` | Adapter API Key | Ingest passive telemetry batch. Derives tenant server-side. |
| `/api/v1/network/assets` | `GET` | `assets:read` | List discovered assets within caller's tenant. Supports pagination. |
| `/api/v1/network/assets/{asset_id}` | `GET` | `assets:read` | Retrieve single asset record (404 if foreign tenant). |
| `/api/v1/network/assets/{asset_id}/authorize` | `POST` | `assets:manage` | Manually authorize an asset (HITL). Records HMAC audit entry. |
| `/api/v1/network/assets/{asset_id}/flag-unauthorized` | `POST` | `assets:manage` | Advisarily flag asset as unauthorized. Zero blocking. |
| `/api/v1/network/adapters` | `GET` | `assets:read` | List registered adapters in tenant (excludes secrets). |
| `/api/v1/network/adapters/register` | `POST` | `policies:manage` | Register adapter and mint 256-bit API key. Returns raw key once. |
| `/api/v1/network/adapters/{adapter_id}/rotate-key` | `POST` | `policies:manage` | Rotate adapter key. Old key immediately fails with 401. |
| `/api/v1/network/adapters/{adapter_id}/deactivate` | `POST` | `policies:manage` | Deactivate adapter. Subsequent ingestion fails with 401. |

---

## 5. Verification Results & Limitations

- **Milestone 8.1 Focused Functional Suite:** 29 tests passed (100% pass rate) across models, service, and API integration.
- **In-Memory Migration & Dialect Suite:** 4 tests passed (100% pass rate) verifying forward UP migration, backward DOWN rollback, constraint enforcement, failure handling, and PostgreSQL/SQLite cross-engine dialect syntax.
- **Total Phase 8 Test Suite:** 33 tests passed in 0.77s.
- **Phase 3–7 Full Regression Suite:** 197 passed, 2 skipped (Windows FIM symlink/permission checks).
- **Development Database Safety:** Zero migrations executed against `aegis_one_dev.db` (file preserved in clean baseline state).
- **PostgreSQL Compatibility & Limitations:** All DDL statements follow standard PostgreSQL syntax (`TIMESTAMP WITH TIME ZONE`, `JSON`, `BOOLEAN`, partial unique indexes with `WHERE`, `DROP TABLE ... CASCADE;`). Live PostgreSQL execution testing was skipped because no running PostgreSQL instance was provisioned on local port 5432.
