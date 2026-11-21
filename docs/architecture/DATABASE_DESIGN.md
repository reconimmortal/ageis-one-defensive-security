# AEGIS ONE — Database Architecture & Relational Schema Design

**Document Version:** 1.0.0  
**Phase:** Phase 2 (Technical Design)  
**Status:** In Review / Design Baseline  
**Target Engine:** PostgreSQL 16+ with Row-Level Security (RLS)

---

## 1. Executive Summary & Evaluation of PostgreSQL

AEGIS ONE selects **PostgreSQL 16+** as its primary relational store due to its proven ACID reliability, enterprise multi-tenancy capabilities, high-performance JSONB semi-structured storage, and declarative table partitioning.

### Evaluation of Database Candidates
| Criteria | PostgreSQL 16+ | MongoDB | MySQL 8.0 | Rationale for Selection |
| :--- | :--- | :--- | :--- | :--- |
| **Multi-Tenant Security** | **Native Row-Level Security (RLS):** Policies enforced in database kernel; prevents cross-tenant leaks even if application code fails. | Application-level filtering only. High risk of cross-tenant data leaks. | Limited RLS support; requires complex view abstractions. | PostgreSQL RLS guarantees strict cryptographic isolation for enterprise and MSSP tenants. |
| **Semi-Structured Events**| **JSONB with GIN Indexing:** High-speed queries on variable security telemetry, Sigma matches, and device attributes. | Native document storage, but lacks strict relational constraints for audit trails. | JSON support exists, but indexing and optimization are less mature than PostgreSQL. | Provides the flexibility of a document store combined with strict relational integrity for assets and users. |
| **High-Volume Partitioning**| **Declarative Partitioning:** Native table partitioning by range (timestamp) for multi-million row security event tables. | Sharding required; high operational overhead. | Partitioning exists, but has limitations on foreign keys. | Allows seamless rolling data retention and instant dropping of expired event partitions without table locks. |
| **Audit & Integrity** | Append-only tables, trigger-based change data capture, WAL archiving for point-in-time recovery. | Lacks native cryptographic audit verification. | Relational integrity exists, but fewer extension options for cryptographics. | Critical for tamper-evident audit logs and regulatory compliance (ISO 27001, SOC 2). |

---

## 2. Database Entity-Relationship (ER) Diagram

```mermaid
erDiagram
    ORGANIZATIONS ||--o{ USERS : "has"
    ORGANIZATIONS ||--o{ ASSETS : "owns"
    ORGANIZATIONS ||--o{ SECURITY_POLICIES : "defines"
    ORGANIZATIONS ||--o{ SECURITY_EVENTS : "records"
    ORGANIZATIONS ||--o{ ALERTS : "generates"
    ORGANIZATIONS ||--o{ INCIDENTS : "manages"
    ORGANIZATIONS ||--o{ AUDIT_RECORDS : "tracks"

    USERS ||--o{ USER_ROLES : "assigned"
    ROLES ||--o{ USER_ROLES : "contains"
    ROLES ||--o{ ROLE_PERMISSIONS : "grants"
    PERMISSIONS ||--o{ ROLE_PERMISSIONS : "defined_in"

    ASSETS ||--o{ ASSET_TAGS : "tagged_with"
    ASSETS ||--o{ SECURITY_EVENTS : "produces"
    ASSETS ||--o{ PROBE_HEARTBEATS : "reports"

    SECURITY_EVENTS ||--o{ ALERTS : "triggers"
    ALERTS ||--o{ INCIDENT_ALERTS : "linked_to"
    INCIDENTS ||--o{ INCIDENT_ALERTS : "aggregates"
    INCIDENTS ||--o{ REMEDIATION_ACTIONS : "authorizes"

    USERS ||--o{ REMEDIATION_ACTIONS : "signs_approval"
    USERS ||--o{ AUDIT_RECORDS : "initiates"

    ORGANIZATIONS {
        uuid id PK
        string name
        string domain
        string subscription_tier
        boolean is_active
        timestamp created_at
    }

    USERS {
        uuid id PK
        uuid organization_id FK
        string email
        string password_hash
        boolean mfa_enabled
        string mfa_secret
        boolean is_active
        integer failed_logins
        timestamp locked_until
        timestamp created_at
    }

    ROLES {
        uuid id PK
        string name
        string description
        boolean is_system_role
    }

    ASSETS {
        uuid id PK
        uuid organization_id FK
        string hostname
        string os_type
        string os_version
        string ip_address
        string mac_address
        string probe_version
        string agent_status
        timestamp last_seen_at
        integer risk_score
    }

    SECURITY_EVENTS {
        uuid id PK
        uuid organization_id FK
        uuid asset_id FK
        string event_type
        string severity
        timestamp event_timestamp
        jsonb raw_payload
        jsonb normalized_ecs
    }

    ALERTS {
        uuid id PK
        uuid organization_id FK
        uuid asset_id FK
        string title
        string description
        string severity
        string mitre_technique_id
        integer confidence_score
        string status
        timestamp triggered_at
    }

    INCIDENTS {
        uuid id PK
        uuid organization_id FK
        string title
        string severity
        string status
        uuid assigned_to_user_id FK
        timestamp created_at
        timestamp resolved_at
    }

    REMEDIATION_ACTIONS {
        uuid id PK
        uuid incident_id FK
        uuid authorized_by_user_id FK
        string action_type
        string target_entity
        string cryptographic_signature
        string status
        timestamp authorized_at
        timestamp executed_at
    }

    AUDIT_RECORDS {
        uuid id PK
        uuid organization_id FK
        uuid user_id FK
        string action_name
        string entity_type
        uuid entity_id
        string ip_address
        string hmac_chain_hash
        timestamp created_at
    }
```

---

## 3. Table Partitioning, Indexing & Data Retention

### 3.1 Declarative Partitioning on High-Volume Tables
- **`security_events` Table:** Partitioned by `RANGE (event_timestamp)` into monthly tables (e.g. `security_events_2026_11`, `security_events_2026_12`).
- **Retention Strategy:**
  - **Hot Tier (0–30 Days):** High-speed SSD storage, fully indexed with GIN for instant correlation.
  - **Warm Tier (31–90 Days):** Consolidated partitions, secondary indices pruned, read-only analytics.
  - **Cold Tier (91–365 Days):** Automated export to compressed Parquet files in cold object storage; dropped from PostgreSQL via `DROP TABLE` without locking.

### 3.2 Indexing Strategy
- **B-tree Indexes:** On `organization_id`, `asset_id`, `event_timestamp`, `status`, and `severity`.
- **GIN Indexes:** On `security_events.raw_payload` and `security_events.normalized_ecs` using `jsonb_path_ops` for lightning-fast sub-property searches.
- **BRIN (Block Range Index):** On `event_timestamp` for multi-billion row historical logs to minimize index memory footprint.

---

## 4. Multi-Tenant Row-Level Security (RLS) Implementation

Every tenant query is guarded at the PostgreSQL engine level:

```sql
-- Enable RLS on core entities
ALTER TABLE assets ENABLE ROW LEVEL SECURITY;
ALTER TABLE security_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE alerts ENABLE ROW LEVEL SECURITY;

-- Enforce strict tenant isolation policy
CREATE POLICY tenant_isolation_policy ON assets
    FOR ALL
    USING (organization_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
```
*Application Rule:* Every database session acquires a connection from the pool and immediately executes:  
`SET LOCAL app.current_tenant_id = 'tenant-uuid';`  
Any attempt to query across tenant boundaries results in zero rows returned, eliminating SQL-injection cross-tenant leakage.

---

## 5. Backup & Disaster Recovery Architecture (RTO / RPO)

- **Write-Ahead Log (WAL) Archiving:** Continuous streaming replication with WAL-G / pgBackRest to offsite encrypted storage.
- **Recovery Point Objective (RPO):** $< 5\text{ seconds}$ via continuous WAL streaming.
- **Recovery Time Objective (RTO):** $< 30\text{ seconds}$ via standby replica automated failover (Patroni / PgBouncer).
- **Automated Verification:** Nightly test restore jobs verify cryptographic consistency of database backups.
