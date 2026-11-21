# AEGIS ONE — Central Management Service (`backend/`)

## Responsibility
The `backend/` directory contains the Layer 1 Central Management Service, implementing the core REST and WebSocket API Gateway, authentication, RBAC, tenant isolation, and the tamper-evident audit logger.

## Architecture & Submodules
- `app/api/`: Versioned API endpoints (`v1/auth`, `v1/assets`, `v1/telemetry`, `v1/policies`, `v1/remediation`).
- `app/core/`: Application settings, security configurations, envelope encryption secrets loader.
- `app/db/`: PostgreSQL database connection pooling, async session management, and Base models.
- `app/models/`: SQLAlchemy ORM database models.
- `app/schemas/`: Pydantic validation schemas and Data Transfer Objects (DTOs).
- `app/services/`: Core business logic services (AuthService, RBACService, AssetService).
- `app/audit/`: Append-only, cryptographically chained audit logging engine.
- `migrations/`: Alembic database schema migrations.

## Boundary Rules
- Sensor probes and external tools interact with this service strictly via public/internal API routes over TLS/mTLS.
- Sensor probes must never import `backend/` code or access the database directly.
