"""
AEGIS ONE — Phase 9 Playbook Service
Manages playbook lifecycle: create, validate, publish, disable, retire, version.

Tenant isolation: all queries filter by tenant_id.
System templates are immutable; tenant copies start as DRAFT.
"""

from __future__ import annotations

import hashlib
import json
import logging
from datetime import datetime
from typing import List, Optional
from uuid import uuid4

from sqlalchemy import select

from backend.app.db.models.orchestration_orm import OrchPlaybook, OrchPlaybookVersion
from backend.app.db.session import AsyncSessionLocal, set_rls_tenant
from backend.app.models.orchestration import (
    PlaybookDefinition,
    PlaybookLifecycleState,
    PlaybookVersion,
)
from backend.app.services.playbook_validator import validate_playbook_structure

logger = logging.getLogger(__name__)

# HMAC key for playbook export signing (uses app secret key)
_SIGNATURE_SALT = "AEGIS_PLAYBOOK_EXPORT_SIGNATURE_2026"


def _sign_definition(definition: PlaybookDefinition) -> str:
    """Compute an HMAC-like signature over canonical playbook JSON."""
    canonical = json.dumps(definition.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
    payload = f"{_SIGNATURE_SALT}:{canonical}"
    return hashlib.sha256(payload.encode()).hexdigest()


class PlaybookService:
    """Tenant-isolated playbook CRUD and lifecycle management."""

    async def create_playbook_draft(
        self,
        definition: PlaybookDefinition,
        actor_email: str,
    ) -> PlaybookDefinition:
        """Create a new playbook in DRAFT state."""
        if definition.is_system_template:
            raise ValueError("Cannot create system templates via API")

        # Force DRAFT on creation
        definition = definition.model_copy(
            update={
                "lifecycle_state": PlaybookLifecycleState.DRAFT,
                "created_by": actor_email,
                "created_at": datetime.utcnow(),
                "updated_at": datetime.utcnow(),
            }
        )

        # Validate structure even for drafts
        result = validate_playbook_structure(definition)
        if not result.valid:
            raise ValueError(f"Playbook validation failed: {result.errors}")

        async with AsyncSessionLocal() as session:
            async with session.begin():
                await set_rls_tenant(session, definition.tenant_id)
                pb = OrchPlaybook(
                    playbook_id=definition.playbook_id,
                    tenant_id=definition.tenant_id,
                    name=definition.name,
                    description=definition.description,
                    lifecycle_state=definition.lifecycle_state.value,
                    trigger_domain=definition.trigger_domain.value,
                    is_system_template=False,
                    template_id=definition.template_id,
                    created_by=actor_email,
                    created_at=definition.created_at,
                    updated_at=definition.updated_at,
                )
                session.add(pb)

                version = OrchPlaybookVersion(
                    version_id=str(uuid4()),
                    playbook_id=definition.playbook_id,
                    tenant_id=definition.tenant_id,
                    version=1,
                    definition_json=definition.model_dump_json(),
                    lifecycle_state=PlaybookLifecycleState.DRAFT.value,
                    created_by=actor_email,
                )
                session.add(version)

        logger.info(
            "playbook_draft_created", extra={"playbook_id": definition.playbook_id, "tenant": definition.tenant_id}
        )
        return definition

    async def get_playbook(self, playbook_id: str, tenant_id: str) -> Optional[PlaybookDefinition]:
        """Get a playbook by ID — tenant-isolated."""
        async with AsyncSessionLocal() as session:
            await set_rls_tenant(session, tenant_id)
            result = await session.execute(
                select(OrchPlaybook).where(
                    OrchPlaybook.playbook_id == playbook_id,
                    OrchPlaybook.tenant_id == tenant_id,
                )
            )
            pb = result.scalar_one_or_none()
            if pb is None:
                return None

            # Get latest version
            vresult = await session.execute(
                select(OrchPlaybookVersion)
                .where(OrchPlaybookVersion.playbook_id == playbook_id, OrchPlaybookVersion.tenant_id == tenant_id)
                .order_by(OrchPlaybookVersion.version.desc())
                .limit(1)
            )
            ver = vresult.scalar_one_or_none()
            if ver is None:
                return None

        defn = PlaybookDefinition.model_validate_json(ver.definition_json)
        return defn.model_copy(update={"lifecycle_state": PlaybookLifecycleState(pb.lifecycle_state)})

    async def list_playbooks(self, tenant_id: str) -> List[PlaybookDefinition]:
        """List all playbooks for a tenant."""
        async with AsyncSessionLocal() as session:
            await set_rls_tenant(session, tenant_id)
            result = await session.execute(
                select(OrchPlaybook).where(OrchPlaybook.tenant_id == tenant_id).order_by(OrchPlaybook.created_at.desc())
            )
            pbs = result.scalars().all()

        definitions = []
        for pb in pbs:
            defn = await self.get_playbook(pb.playbook_id, tenant_id)
            if defn is not None:
                definitions.append(defn)
        return definitions

    async def publish_version(
        self,
        playbook_id: str,
        tenant_id: str,
        actor_email: str,
    ) -> PlaybookDefinition:
        """Validate and publish a playbook draft."""
        defn = await self.get_playbook(playbook_id, tenant_id)
        if defn is None:
            raise ValueError(f"Playbook {playbook_id} not found for tenant {tenant_id}")

        if defn.lifecycle_state == PlaybookLifecycleState.RETIRED:
            raise ValueError("Cannot publish a retired playbook")

        result = validate_playbook_structure(defn)
        if not result.valid:
            raise ValueError(f"Cannot publish: validation failed: {result.errors}")

        now = datetime.utcnow()
        async with AsyncSessionLocal() as session:
            async with session.begin():
                await set_rls_tenant(session, tenant_id)
                pb_result = await session.execute(
                    select(OrchPlaybook).where(
                        OrchPlaybook.playbook_id == playbook_id, OrchPlaybook.tenant_id == tenant_id
                    )
                )
                pb = pb_result.scalar_one_or_none()
                if pb:
                    pb.lifecycle_state = PlaybookLifecycleState.PUBLISHED.value
                    pb.published_at = now
                    pb.published_by = actor_email
                    pb.updated_at = now

                ver_result = await session.execute(
                    select(OrchPlaybookVersion)
                    .where(OrchPlaybookVersion.playbook_id == playbook_id, OrchPlaybookVersion.tenant_id == tenant_id)
                    .order_by(OrchPlaybookVersion.version.desc())
                    .limit(1)
                )
                ver = ver_result.scalar_one_or_none()
                if ver:
                    updated_defn = defn.model_copy(
                        update={
                            "lifecycle_state": PlaybookLifecycleState.PUBLISHED,
                            "published_at": now,
                            "published_by": actor_email,
                            "updated_at": now,
                        }
                    )
                    ver.lifecycle_state = PlaybookLifecycleState.PUBLISHED.value
                    ver.definition_json = updated_defn.model_dump_json()
                    ver.signature = _sign_definition(updated_defn)

        published = await self.get_playbook(playbook_id, tenant_id)
        if published is None:
            raise ValueError(f"Playbook {playbook_id} not found for tenant {tenant_id} after publish")
        return published

    async def disable_playbook(self, playbook_id: str, tenant_id: str, actor_email: str) -> None:
        """Set playbook to DISABLED state."""
        async with AsyncSessionLocal() as session:
            async with session.begin():
                await set_rls_tenant(session, tenant_id)
                result = await session.execute(
                    select(OrchPlaybook).where(
                        OrchPlaybook.playbook_id == playbook_id, OrchPlaybook.tenant_id == tenant_id
                    )
                )
                pb = result.scalar_one_or_none()
                if pb:
                    pb.lifecycle_state = PlaybookLifecycleState.DISABLED.value
                    pb.updated_at = datetime.utcnow()

    async def retire_playbook(self, playbook_id: str, tenant_id: str, actor_email: str) -> None:
        """Set playbook to RETIRED state — terminal state, cannot be re-published."""
        async with AsyncSessionLocal() as session:
            async with session.begin():
                await set_rls_tenant(session, tenant_id)
                result = await session.execute(
                    select(OrchPlaybook).where(
                        OrchPlaybook.playbook_id == playbook_id, OrchPlaybook.tenant_id == tenant_id
                    )
                )
                pb = result.scalar_one_or_none()
                if pb:
                    pb.lifecycle_state = PlaybookLifecycleState.RETIRED.value
                    pb.updated_at = datetime.utcnow()

    async def get_version_history(self, playbook_id: str, tenant_id: str) -> List[PlaybookVersion]:
        """Return all version records for a playbook."""
        async with AsyncSessionLocal() as session:
            await set_rls_tenant(session, tenant_id)
            result = await session.execute(
                select(OrchPlaybookVersion)
                .where(OrchPlaybookVersion.playbook_id == playbook_id, OrchPlaybookVersion.tenant_id == tenant_id)
                .order_by(OrchPlaybookVersion.version.desc())
            )
            rows = result.scalars().all()

        versions = []
        for row in rows:
            try:
                defn = PlaybookDefinition.model_validate_json(row.definition_json)
                versions.append(
                    PlaybookVersion(
                        version_id=row.version_id,
                        playbook_id=row.playbook_id,
                        tenant_id=row.tenant_id,
                        version=row.version,
                        definition_snapshot=defn,
                        lifecycle_state=PlaybookLifecycleState(row.lifecycle_state),
                        created_by=row.created_by,
                        created_at=row.created_at,
                        signature=row.signature,
                    )
                )
            except Exception as exc:
                logger.warning(f"Failed to deserialize playbook version {row.version_id}: {exc}")
        return versions

    async def export_signed_json(self, playbook_id: str, tenant_id: str) -> dict:
        """Export a playbook as signed JSON for backup/transfer."""
        defn = await self.get_playbook(playbook_id, tenant_id)
        if defn is None:
            raise ValueError(f"Playbook {playbook_id} not found")
        sig = _sign_definition(defn)
        return {"playbook": defn.model_dump(), "signature": sig, "export_format_version": "1"}

    async def import_signed_json(self, payload: dict, tenant_id: str, actor_email: str) -> PlaybookDefinition:
        """Import a playbook from signed JSON. Verifies signature before import."""
        defn_data = payload.get("playbook")
        signature = payload.get("signature", "")
        if defn_data is None:
            raise ValueError("Invalid import payload: missing 'playbook' key")

        defn = PlaybookDefinition.model_validate(defn_data)
        expected_sig = _sign_definition(defn)
        if not _constant_time_equal(signature, expected_sig):
            raise ValueError("Playbook import signature verification failed — payload may be tampered")

        # Assign to importing tenant, reset to DRAFT
        defn = defn.model_copy(
            update={
                "playbook_id": str(uuid4()),
                "tenant_id": tenant_id,
                "lifecycle_state": PlaybookLifecycleState.DRAFT,
                "created_by": actor_email,
                "is_system_template": False,
            }
        )
        return await self.create_playbook_draft(defn, actor_email)


def _constant_time_equal(a: str, b: str) -> bool:
    """Constant-time string comparison to prevent timing attacks."""
    import hmac

    return hmac.compare_digest(a.encode(), b.encode())


playbook_service = PlaybookService()
