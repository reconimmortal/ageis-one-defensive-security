"""Unit tests for Phase 6 (SIEM) and Phase 7 (Threat Intel & Graph) SQLite persistence."""

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from backend.app.db.migrations.manager import migration_manager
from backend.app.models.graph import GraphEdgeType, GraphNodeType
from backend.app.services.security_graph_service import SecurityGraphService
from backend.app.services.siem_service import SiemService
from backend.app.services.threat_intel_service import ThreatIntelligenceService


@pytest.mark.asyncio
async def test_phase6_siem_and_phase7_intel_graph_persist_across_restart(tmp_path):
    """Verify SIEM events, Threat Intel sources/IoCs, and Security Graph persist via 0006/0007."""
    db_file = tmp_path / "phase6_7_persist.db"
    db_url = f"sqlite+aiosqlite:///{db_file.as_posix()}"

    engine = create_async_engine(db_url, future=True)
    try:
        await migration_manager.apply_phase6_migration(engine)
        await migration_manager.apply_phase7_migration(engine)

        siem1 = SiemService(db_url=db_url)
        ok, dedup, ev_id, _, errs = siem1.ingest_single_event(
            {
                "event_id": "evt-persist-001",
                "source": "unit_test",
                "category": "AUTHENTICATION",
                "event_type": "LOGIN_FAILED",
                "severity": "HIGH",
                "ip_address": "198.51.100.42",
                "details": {"reason": "bad_password"},
            },
            tenant_id="tenant-persist",
        )
        assert ok is True and dedup is False and ev_id == "evt-persist-001" and errs == []

        intel1 = ThreatIntelligenceService(db_url=db_url)
        src = intel1.register_source(
            name="Local Test STIX Feed",
            source_type="STIX_2.1",
            confidence_weight=0.9,
            tenant_id="tenant-persist",
        )
        ing = intel1.ingest_indicators(
            [
                {
                    "indicator_type": "IP",
                    "value": "203.0.113.77",
                    "confidence": 0.95,
                    "description": "Test C2 IP",
                }
            ],
            source_id=src.source_id,
            tenant_id="tenant-persist",
        )
        assert ing["accepted"] == 1

        graph1 = SecurityGraphService(db_url=db_url)
        graph1.upsert_node(
            node_id="host-edge-01",
            node_type=GraphNodeType.ASSET,
            label="Edge Gateway",
            tenant_id="tenant-persist",
        )
        graph1.upsert_node(
            node_id="db-crown-01",
            node_type=GraphNodeType.ASSET,
            label="Core Vault",
            tenant_id="tenant-persist",
            is_crown_jewel=True,
        )
        edge = graph1.add_edge(
            source_id="host-edge-01",
            target_id="db-crown-01",
            relationship=GraphEdgeType.COMMUNICATES_WITH,
            tenant_id="tenant-persist",
        )

        # Simulate process restart with fresh service instances
        siem2 = SiemService()
        assert await siem2.aload_from_db(engine) == 1
        total_ev, loaded_ev = siem2.get_events(tenant_id="tenant-persist")
        assert total_ev == 1
        assert loaded_ev[0].event_id == "evt-persist-001"

        intel2 = ThreatIntelligenceService()
        assert await intel2.aload_from_db(engine) >= 2
        assert any(s.source_id == src.source_id for s in intel2.list_sources(tenant_id="tenant-persist"))
        assert len(intel2.get_indicators(tenant_id="tenant-persist")) == 1

        graph2 = SecurityGraphService()
        assert await graph2.aload_from_db(engine) == 3
        assert graph2.get_node("db-crown-01", tenant_id="tenant-persist").is_crown_jewel is True
        assert any(e.edge_id == edge.edge_id for e in graph2.list_edges(tenant_id="tenant-persist"))
    finally:
        await engine.dispose()
