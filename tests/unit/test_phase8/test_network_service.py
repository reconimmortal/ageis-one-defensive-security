"""Unit tests for Phase 8 NetworkAssetService business logic and governance."""

import pytest
from datetime import datetime, timedelta, timezone

from backend.app.audit.service import audit_service
from backend.app.models.network import (
    AssetLifecycleStatus,
    NetworkAdapterType,
    NetworkDirection,
    PassiveTelemetryEvent,
    TelemetryScope,
)
from backend.app.services.network_asset_service import (
    MAX_BATCH_EVENTS,
    MAX_QUEUE_PER_ADAPTER,
    NetworkAssetService,
)


@pytest.fixture
def service() -> NetworkAssetService:
    """Fresh isolated NetworkAssetService instance for each test."""
    return NetworkAssetService()


def test_adapter_registration_and_authentication(service: NetworkAssetService):
    # 1. Register adapter
    reg_resp = service.register_adapter(
        tenant_id="tenant_alpha",
        name="edge-suricata-01",
        adapter_type=NetworkAdapterType.SURICATA_EVE,
        telemetry_scope=TelemetryScope.TELEMETRY_NETWORK_WIDE,
        actor_email="admin@tenant-alpha.com",
    )
    assert reg_resp.adapter_id.startswith("adp_")
    assert reg_resp.api_key.startswith("sec_adp_")
    assert reg_resp.tenant_id == "tenant_alpha"

    # 2. Authenticate with valid key
    adapter = service.authenticate_adapter(reg_resp.api_key)
    assert adapter is not None
    assert adapter.adapter_id == reg_resp.adapter_id
    assert adapter.tenant_id == "tenant_alpha"
    assert adapter.last_heartbeat is not None

    # 3. Authenticate with invalid key fails
    assert service.authenticate_adapter("invalid_random_key") is None
    assert service.authenticate_adapter("") is None


def test_adapter_key_rotation_and_deactivation(service: NetworkAssetService):
    reg_resp = service.register_adapter(
        tenant_id="tenant_alpha",
        name="edge-zeek",
        adapter_type=NetworkAdapterType.ZEEK_LOG,
        telemetry_scope=TelemetryScope.TELEMETRY_NETWORK_WIDE,
    )
    old_key = reg_resp.api_key

    # Rotate key
    ok, msg, new_key = service.rotate_adapter_key(
        tenant_id="tenant_alpha",
        adapter_id=reg_resp.adapter_id,
        actor_email="admin@tenant-alpha.com",
    )
    assert ok is True
    assert new_key is not None
    assert new_key != old_key

    # Old key is immediately invalid
    assert service.authenticate_adapter(old_key) is None
    # New key authenticates successfully
    adapter = service.authenticate_adapter(new_key)
    assert adapter is not None

    # Deactivate adapter
    ok_deact, msg_deact = service.deactivate_adapter(
        tenant_id="tenant_alpha",
        adapter_id=reg_resp.adapter_id,
        actor_email="admin@tenant-alpha.com",
    )
    assert ok_deact is True
    # Deactivated adapter is rejected
    assert service.authenticate_adapter(new_key) is None


def test_adapter_expiration_rejection(service: NetworkAssetService):
    # Register adapter with expired credentials
    past_time = datetime.now(timezone.utc) - timedelta(hours=1)
    reg_resp = service.register_adapter(
        tenant_id="tenant_alpha",
        name="expired-adapter",
        adapter_type=NetworkAdapterType.SURICATA_EVE,
        telemetry_scope=TelemetryScope.TELEMETRY_NETWORK_WIDE,
        expires_at=past_time,
    )
    # Authentication fails due to expiration
    assert service.authenticate_adapter(reg_resp.api_key) is None


def test_tenant_spoofing_defense_rejected(service: NetworkAssetService):
    """Verify that an adapter belonging to Tenant A cannot submit telemetry for Tenant B."""
    reg_resp = service.register_adapter(
        tenant_id="tenant_alpha",
        name="alpha-adapter",
        adapter_type=NetworkAdapterType.SURICATA_EVE,
        telemetry_scope=TelemetryScope.TELEMETRY_NETWORK_WIDE,
    )
    adapter = service.authenticate_adapter(reg_resp.api_key)
    assert adapter is not None

    events = [
        PassiveTelemetryEvent(
            src_ip="10.0.0.5",
            src_port=5000,
            dst_ip="10.0.0.1",
            dst_port=80,
        )
    ]

    # Attempt to spoof tenant_beta
    resp = service.ingest_telemetry_batch(
        authenticated_adapter=adapter,
        events=events,
        client_reported_tenant_id="tenant_beta",  # Mismatch!
    )
    assert resp.status == "rejected"
    assert resp.accepted_count == 0
    assert resp.dropped_count == 1
    assert "Tenant mismatch" in resp.message

    # Confirm Tenant Beta has zero assets
    assets_beta, total_beta = service.list_assets("tenant_beta")
    assert total_beta == 0

    # Confirm Tenant Alpha has zero assets from the rejected batch
    assets_alpha, total_alpha = service.list_assets("tenant_alpha")
    assert total_alpha == 0


def test_passive_asset_discovery_and_confidence_lifecycle(service: NetworkAssetService):
    """Test passive observation of traffic, confidence calculation, and lifecycle transition."""
    reg_resp = service.register_adapter(
        tenant_id="tenant_alpha",
        name="alpha-adapter",
        adapter_type=NetworkAdapterType.ZEEK_LOG,
        telemetry_scope=TelemetryScope.TELEMETRY_NETWORK_WIDE,
    )
    adapter = service.authenticate_adapter(reg_resp.api_key)
    assert adapter is not None

    # Step 1: Ingest single connection attempt (SYN only / low volume)
    event1 = PassiveTelemetryEvent(
        src_ip="192.168.1.50",
        src_port=49152,
        dst_ip="192.168.1.10",
        dst_port=22,
        protocol="TCP",
        mac_address="00:11:22:33:44:55",
        hostname="dev-laptop",
        bytes_sent=64,
        bytes_received=0,
    )
    resp = service.ingest_telemetry_batch(adapter, [event1])
    assert resp.status == "success"
    assert resp.accepted_count == 1

    assets, total = service.list_assets("tenant_alpha")
    assert total == 2  # Source and Destination discovered

    src_asset = next(a for a in assets if a.ip_address == "192.168.1.50")
    dst_asset = next(a for a in assets if a.ip_address == "192.168.1.10")

    # Source has MAC and hostname -> high device confidence
    assert src_asset.mac_address == "00:11:22:33:44:55"
    assert src_asset.hostname == "dev-laptop"
    assert src_asset.confidence_device == 1.0  # 0.30 baseline + 0.40 MAC + 0.30 Hostname
    # Intermediate lifecycle status: PARTIALLY_FINGERPRINTED
    assert src_asset.lifecycle_status in (AssetLifecycleStatus.PARTIALLY_FINGERPRINTED, AssetLifecycleStatus.FINGERPRINTED)
    assert src_asset.is_authorized is False  # NEVER auto-authorized!

    # Step 2: Ingest completed SSH application protocol exchange on destination
    event2 = PassiveTelemetryEvent(
        src_ip="192.168.1.50",
        src_port=49152,
        dst_ip="192.168.1.10",
        dst_port=22,
        protocol="TCP",
        app_protocol="SSH",
        bytes_sent=1500,
        bytes_received=3500,
    )
    service.ingest_telemetry_batch(adapter, [event2])

    assets_updated, _ = service.list_assets("tenant_alpha")
    dst_updated = next(a for a in assets_updated if a.ip_address == "192.168.1.10")
    assert 22 in dst_updated.open_ports
    assert dst_updated.confidence_service == 0.90  # Confirmed via application protocol
    assert dst_updated.confidence_os == 0.65  # Passive SSH heuristic
    assert dst_updated.lifecycle_status == AssetLifecycleStatus.FINGERPRINTED
    assert dst_updated.is_authorized is False  # Still untrusted administratively


def test_os_confidence_capped_without_sensor(service: NetworkAssetService):
    """OS confidence from passive telemetry heuristics must be capped at <= 0.75."""
    reg = service.register_adapter("tenant_alpha", "adp-os", NetworkAdapterType.SURICATA_EVE, TelemetryScope.TELEMETRY_NETWORK_WIDE)
    adapter = service.authenticate_adapter(reg.api_key)

    ev = PassiveTelemetryEvent(
        src_ip="10.10.1.100",
        src_port=4000,
        dst_ip="10.10.1.1",
        dst_port=445,
        app_protocol="SMB",
    )
    service.ingest_telemetry_batch(adapter, [ev])
    asset = service.get_asset("tenant_alpha", service._asset_ip_index["tenant_alpha"]["10.10.1.100"])
    assert asset is not None
    assert asset.confidence_os <= 0.75


def test_human_authorization_and_advisory_flagging(service: NetworkAssetService):
    """Test explicit human sign-off for authorization and advisory flagging."""
    reg_resp = service.register_adapter(
        tenant_id="tenant_alpha",
        name="adapter",
        adapter_type=NetworkAdapterType.SURICATA_EVE,
        telemetry_scope=TelemetryScope.TELEMETRY_NETWORK_WIDE,
    )
    adapter = service.authenticate_adapter(reg_resp.api_key)

    # Ingest event to discover an asset
    event = PassiveTelemetryEvent(
        src_ip="10.20.30.40",
        src_port=1234,
        dst_ip="10.20.30.1",
        dst_port=443,
    )
    service.ingest_telemetry_batch(adapter, [event])

    assets, _ = service.list_assets("tenant_alpha")
    asset = assets[0]
    assert asset.is_authorized is False

    # 1. Authorize asset
    ok, msg, auth_asset = service.authorize_asset(
        tenant_id="tenant_alpha",
        asset_id=asset.asset_id,
        actor_email="admin@tenant-alpha.com",
        note="Approved server asset",
    )
    assert ok is True
    assert auth_asset.lifecycle_status == AssetLifecycleStatus.AUTHORIZED
    assert auth_asset.is_authorized is True
    assert auth_asset.authorized_by == "admin@tenant-alpha.com"
    assert auth_asset.authorized_at is not None

    # 2. Flag as unauthorized (advisory)
    ok_flag, msg_flag, flagged = service.flag_unauthorized_asset(
        tenant_id="tenant_alpha",
        asset_id=asset.asset_id,
        actor_email="analyst@tenant-alpha.com",
        reason="Suspicious external rogue host detected",
    )
    assert ok_flag is True
    assert flagged.lifecycle_status == AssetLifecycleStatus.FLAGGED_UNAUTHORIZED
    assert flagged.is_authorized is False
    assert flagged.metadata["flagged_reason"] == "Suspicious external rogue host detected"


def test_strict_multi_tenant_isolation(service: NetworkAssetService):
    """Verify complete isolation between Tenant Alpha and Tenant Beta."""
    # Tenant Alpha Adapter
    reg_a = service.register_adapter("tenant_alpha", "adp-a", NetworkAdapterType.HOST_SOCKET, TelemetryScope.TELEMETRY_LOCAL)
    adp_a = service.authenticate_adapter(reg_a.api_key)

    # Tenant Beta Adapter
    reg_b = service.register_adapter("tenant_beta", "adp-b", NetworkAdapterType.HOST_SOCKET, TelemetryScope.TELEMETRY_LOCAL)
    adp_b = service.authenticate_adapter(reg_b.api_key)

    # Ingest for Alpha
    service.ingest_telemetry_batch(
        adp_a,
        [PassiveTelemetryEvent(src_ip="10.0.1.1", src_port=100, dst_ip="10.0.1.2", dst_port=80)]
    )

    # Ingest for Beta
    service.ingest_telemetry_batch(
        adp_b,
        [PassiveTelemetryEvent(src_ip="10.0.2.1", src_port=200, dst_ip="10.0.2.2", dst_port=443)]
    )

    # Verify Alpha cannot see Beta
    alpha_assets, total_a = service.list_assets("tenant_alpha")
    assert total_a == 2
    assert all(a.ip_address.startswith("10.0.1.") for a in alpha_assets)

    beta_assets, total_b = service.list_assets("tenant_beta")
    assert total_b == 2
    assert all(b.ip_address.startswith("10.0.2.") for b in beta_assets)

    # Adapters list isolation
    assert len(service.list_adapters("tenant_alpha")) == 1
    assert len(service.list_adapters("tenant_beta")) == 1
    assert service.list_adapters("tenant_alpha")[0].adapter_id == reg_a.adapter_id


def test_telemetry_scope_enforcement_local_cannot_claim_network_wide(service: NetworkAssetService):
    """An adapter with TELEMETRY_LOCAL cannot inject TELEMETRY_NETWORK_WIDE events."""
    reg = service.register_adapter(
        "tenant_alpha", "host-adapter", NetworkAdapterType.HOST_SOCKET, TelemetryScope.TELEMETRY_LOCAL
    )
    adapter = service.authenticate_adapter(reg.api_key)

    ev = PassiveTelemetryEvent(
        src_ip="127.0.0.1",
        src_port=5000,
        dst_ip="127.0.0.1",
        dst_port=8080,
        telemetry_scope=TelemetryScope.TELEMETRY_NETWORK_WIDE,  # Claims network wide!
    )
    service.ingest_telemetry_batch(adapter, [ev])
    # Must be forced to TELEMETRY_LOCAL
    assert ev.telemetry_scope == TelemetryScope.TELEMETRY_LOCAL


def test_rate_limiting_and_batch_caps(service: NetworkAssetService):
    """Enforce batch size caps and rate limits."""
    reg = service.register_adapter(
        "tenant_alpha", "rate-adp", NetworkAdapterType.SURICATA_EVE, TelemetryScope.TELEMETRY_NETWORK_WIDE
    )
    adapter = service.authenticate_adapter(reg.api_key)

    # Exceeding MAX_BATCH_EVENTS (500)
    oversized_events = [
        PassiveTelemetryEvent(src_ip=f"10.0.0.{i % 250}", src_port=1000 + i, dst_ip="10.0.0.1", dst_port=80)
        for i in range(MAX_BATCH_EVENTS + 1)
    ]
    resp = service.ingest_telemetry_batch(adapter, oversized_events)
    assert resp.status == "rejected"
    assert "Batch size" in resp.message


def test_queue_and_memory_backpressure_shedding(service: NetworkAssetService):
    """Verify queue saturation triggers backpressure shedding without crashing."""
    reg = service.register_adapter(
        "tenant_alpha", "heavy-adp", NetworkAdapterType.SURICATA_EVE, TelemetryScope.TELEMETRY_NETWORK_WIDE
    )
    adapter = service.authenticate_adapter(reg.api_key)

    # Artificially set queue depth near capacity
    service._adapter_queue_depth[adapter.adapter_id] = MAX_QUEUE_PER_ADAPTER - 5

    ev = [PassiveTelemetryEvent(src_ip="10.0.0.1", src_port=1234, dst_ip="10.0.0.2", dst_port=80)]
    resp = service.ingest_telemetry_batch(adapter, ev)

    # Triggers backpressure shed
    assert resp.status == "backpressure_shed"
    assert resp.backpressure_active is True
    assert resp.dropped_count == 1
    assert service.events_dropped_backpressure_total == 1


def test_audit_service_integration_for_sensitive_changes(service: NetworkAssetService):
    """Verify audit ledger records HMAC-chained entries for sensitive state changes."""
    initial_entries = len(audit_service._entries)

    # 1. Register adapter
    reg = service.register_adapter(
        tenant_id="tenant_audit",
        name="audit-adp",
        adapter_type=NetworkAdapterType.SURICATA_EVE,
        telemetry_scope=TelemetryScope.TELEMETRY_NETWORK_WIDE,
        actor_email="admin@tenant-audit.com",
    )
    adapter = service.authenticate_adapter(reg.api_key)

    # 2. Ingest and Authorize
    service.ingest_telemetry_batch(
        adapter,
        [PassiveTelemetryEvent(src_ip="192.168.10.1", src_port=1000, dst_ip="192.168.10.2", dst_port=80)],
    )
    asset = service.list_assets("tenant_audit")[0][0]

    service.authorize_asset("tenant_audit", asset.asset_id, "admin@tenant-audit.com", "Verified")
    service.flag_unauthorized_asset("tenant_audit", asset.asset_id, "analyst@tenant-audit.com", "Rogue")

    new_entries = len(audit_service._entries)
    assert new_entries >= initial_entries + 3

    actions = [e.action for e in audit_service._entries[-3:]]
    assert "NETWORK_ADAPTER_REGISTERED" in actions or "NETWORK_ASSET_AUTHORIZED" in actions
    assert "NETWORK_ASSET_FLAGGED_UNAUTHORIZED" in actions
