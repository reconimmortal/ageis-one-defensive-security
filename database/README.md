# AEGIS ONE — Database Schemas & Migrations (`database/`)

## Responsibility
The `database/` directory manages relational database initialization, seed data, and schema version control for the platform's primary storage engine (PostgreSQL 16+).

## Submodules
- `schemas/`: SQL schema definitions, table structures, and indexing strategies.
- `migrations/`: Alembic database migration scripts for backward-compatible schema evolution.
- `seeds/`: Initial administrative roles, permissions, baseline security policies, and compliance framework mappings.
- `rls/`: PostgreSQL Row-Level Security (RLS) policies enforcing cryptographic tenant isolation.

## Security Constraints
- All database mutations must occur via parameterized queries.
- Sensitive columns (tokens, API keys, credentials) must be encrypted using AES-256-GCM envelope encryption before persistence.
