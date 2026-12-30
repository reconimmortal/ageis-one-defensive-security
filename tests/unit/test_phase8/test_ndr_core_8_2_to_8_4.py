"""Unit and persistence tests for Phase 8.2-8.4 NDR Core (flows, protocol anomalies, DNS/TLS)."""

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from backend.app.db.migrations.manager import migration_manager
from backend.app.services.network_ndr_service import (
    DnsQueryObservation,
    FlowObservation,
    NetworkNDRService,
    TlsHandshakeObservation,
    compute_shannon_entropy,
)


@pytest.mark.asyncio
async def test_phase8_ndr_core_migration_0012_and_persistence(tmp_path):
    """Verify migration 0012 UP/DOWN and persistence of flow rollups and DNS logs across restart."""
    db_file = tmp_path / "ndr_core.db"
    db_url = f"sqlite+aiosqlite:///{db_file.as_posix()}"
    engine = create_async_engine(db_url, future=True)
    try:
        await migration_manager.apply_phase8_ndr_core_migration(engine)

        svc1 = NetworkNDRService(db_url=db_url)
        rollups = svc1.aggregate_flows(
            "tenant-ndr",
            [
                FlowObservation(src_ip="10.0.0.5", dst_ip="10.0.0.20", dst_port=445, protocol="TCP", bytes_in=200, bytes_out=1500),
                FlowObservation(src_ip="10.0.0.5", dst_ip="10.0.0.20", dst_port=445, protocol="TCP", bytes_in=100, bytes_out=500),
            ],
        )
        assert len(rollups) == 2
        assert rollups[-1].flow_count == 2
        assert rollups[-1].bytes_out == 2000
        assert rollups[-1].is_lateral_candidate is True

        dns_rec = svc1.analyze_dns_query(
            "tenant-ndr",
            DnsQueryObservation(
                src_ip="10.0.0.5",
                query_name="a9f8c7d6e5b4a3928170f1e2d3c4b5a6.tunnel.example.com",
                record_type="TXT",
            ),
        )
        assert dns_rec.is_tunneling_suspect is True
        assert dns_rec.shannon_entropy >= 3.8

        # Simulate restart
        svc2 = NetworkNDRService()
        loaded = await svc2.aload_from_db(engine)
        assert loaded == 2
        assert len(svc2.list_flow_rollups("tenant-ndr")) == 1
        assert svc2.list_flow_rollups("tenant-ndr")[0].flow_count == 2
        assert len(svc2.list_dns_logs("tenant-ndr", suspects_only=True)) == 1

        # Verify rollback
        await migration_manager.rollback_phase8_ndr_core_migration(engine)
    finally:
        await engine.dispose()


def test_phase8_3_protocol_anomaly_detection():
    """Verify cleartext protocol, port sweep fanout, and asymmetric egress detection."""
    svc = NetworkNDRService()
    flows = [
        FlowObservation(src_ip="10.1.0.10", dst_ip="192.0.2.50", dst_port=23, protocol="TCP", bytes_in=100, bytes_out=200),
        FlowObservation(src_ip="10.1.0.10", dst_ip="192.0.2.50", dst_port=443, protocol="TCP", bytes_in=1000, bytes_out=5_000_000),
    ] + [
        FlowObservation(src_ip="10.1.0.99", dst_ip="10.1.0.20", dst_port=1000 + p, protocol="TCP")
        for p in range(12)
    ]

    findings = svc.evaluate_protocol_anomalies("tenant-ndr", flows=flows, port_scan_threshold=10)
    rule_ids = {f.rule_id for f in findings}
    assert "NDR-PROTO-001" in rule_ids
    assert "NDR-PROTO-002" in rule_ids
    assert "NDR-PROTO-003" in rule_ids
    assert all(f.advisory_only is True for f in findings)


def test_phase8_4_dns_entropy_and_tls_profiling():
    """Verify benign DNS vs tunneling suspect and deprecated/self-signed TLS profiling."""
    svc = NetworkNDRService()
    benign = svc.analyze_dns_query(
        "tenant-ndr",
        DnsQueryObservation(src_ip="10.0.0.2", query_name="www.example.com", record_type="A"),
    )
    assert benign.is_tunneling_suspect is False
    assert compute_shannon_entropy("www") < 3.8

    tls_weak = svc.profile_tls_handshake(
        "tenant-ndr",
        TlsHandshakeObservation(
            src_ip="10.0.0.2",
            dst_ip="198.51.100.10",
            dst_port=443,
            tls_version="TLSv1.0",
            is_self_signed=True,
        ),
    )
    assert tls_weak.severity == "HIGH"
    assert "DEPRECATED_TLS_TLSv1.0" in tls_weak.risk_flags
    assert "SELF_SIGNED_CERT" in tls_weak.risk_flags
    assert tls_weak.advisory_only is True
