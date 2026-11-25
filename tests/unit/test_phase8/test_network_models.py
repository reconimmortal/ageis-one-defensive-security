"""Unit tests for Phase 8 Network Security and Passive Telemetry Data Models."""

import math
from datetime import datetime, timezone
import pytest
from pydantic import ValidationError

from backend.app.models.network import (
    AssetLifecycleStatus,
    NetworkAdapterRecord,
    NetworkAdapterType,
    NetworkAssetRecord,
    NetworkDirection,
    PassiveTelemetryEvent,
    TelemetryIngestPayload,
    TelemetryScope,
)


def test_network_asset_record_initialization_defaults():
    asset = NetworkAssetRecord(
        tenant_id="tenant_alpha",
        ip_address="192.168.1.50",
    )
    assert asset.asset_id.startswith("net_ast_")
    assert asset.tenant_id == "tenant_alpha"
    assert asset.ip_address == "192.168.1.50"
    assert asset.mac_address is None
    assert asset.lifecycle_status == AssetLifecycleStatus.DISCOVERED
    assert asset.is_authorized is False
    assert asset.confidence_device == 0.0
    assert asset.confidence_os == 0.0
    assert asset.confidence_service == 0.0
    assert asset.first_seen_at.tzinfo is not None
    assert asset.last_seen_at.tzinfo is not None


def test_network_asset_record_finite_confidence_validation():
    # Test NaN and Infinity normalization/rejection
    asset = NetworkAssetRecord(
        tenant_id="tenant_alpha",
        ip_address="10.0.0.1",
        confidence_device=float("nan"),
        confidence_os=float("inf"),
        confidence_service=0.85,
    )
    assert asset.confidence_device == 0.0
    assert asset.confidence_os == 1.0  # Clamped to finite 1.0
    assert asset.confidence_service == 0.85

    # Negative infinity clamped to 0.0
    asset_neg = NetworkAssetRecord(
        tenant_id="tenant_alpha",
        ip_address="10.0.0.1",
        confidence_device=float("-inf"),
    )
    assert asset_neg.confidence_device == 0.0


def test_network_asset_derived_is_authorized_property():
    asset = NetworkAssetRecord(
        tenant_id="tenant_alpha",
        ip_address="10.0.0.5",
        lifecycle_status=AssetLifecycleStatus.DISCOVERED,
    )
    assert asset.is_authorized is False

    asset.lifecycle_status = AssetLifecycleStatus.PARTIALLY_FINGERPRINTED
    assert asset.is_authorized is False

    asset.lifecycle_status = AssetLifecycleStatus.FINGERPRINTED
    assert asset.is_authorized is False

    asset.lifecycle_status = AssetLifecycleStatus.AUTHORIZED
    assert asset.is_authorized is True

    asset.lifecycle_status = AssetLifecycleStatus.FLAGGED_UNAUTHORIZED
    assert asset.is_authorized is False


def test_passive_telemetry_event_zero_payload_enforcement():
    event = PassiveTelemetryEvent(
        src_ip="192.168.1.100",
        src_port=54321,
        dst_ip="192.168.1.1",
        dst_port=443,
        protocol="TCP",
        direction=NetworkDirection.OUTBOUND,
        bytes_sent=1500,
        bytes_received=4500,
        duration_seconds=0.125,
        app_protocol="TLS",
    )
    assert event.event_id.startswith("nev_")
    assert event.raw_payload_discarded is True
    assert event.telemetry_scope == TelemetryScope.TELEMETRY_NETWORK_WIDE
    assert event.src_port == 54321
    assert event.dst_port == 443

    # Attempting to persist payload (raw_payload_discarded=False) raises ValidationError
    with pytest.raises(ValidationError):
        PassiveTelemetryEvent(
            src_ip="10.0.0.1",
            src_port=1234,
            dst_ip="10.0.0.2",
            dst_port=80,
            raw_payload_discarded=False,
        )


def test_passive_telemetry_event_port_validation():
    # Valid port boundaries
    ev_ok = PassiveTelemetryEvent(
        src_ip="10.0.0.1",
        src_port=0,
        dst_ip="10.0.0.2",
        dst_port=65535,
    )
    assert ev_ok.src_port == 0
    assert ev_ok.dst_port == 65535

    # Out-of-bounds ports raise ValidationError
    with pytest.raises(ValidationError):
        PassiveTelemetryEvent(
            src_ip="10.0.0.1",
            src_port=70000,
            dst_ip="10.0.0.2",
            dst_port=80,
        )
    with pytest.raises(ValidationError):
        PassiveTelemetryEvent(
            src_ip="10.0.0.1",
            src_port=80,
            dst_ip="10.0.0.2",
            dst_port=-1,
        )


def test_passive_telemetry_event_oversized_metadata_rejection():
    # Oversized metadata (> 64KB) is rejected
    huge_metadata = {"dump": "A" * 70000}
    with pytest.raises(ValidationError):
        PassiveTelemetryEvent(
            src_ip="10.0.0.1",
            src_port=1234,
            dst_ip="10.0.0.2",
            dst_port=80,
            metadata=huge_metadata,
        )


def test_network_adapter_record_validation():
    adapter = NetworkAdapterRecord(
        tenant_id="tenant_alpha",
        adapter_name="core-switch-eve",
        adapter_type=NetworkAdapterType.SURICATA_EVE,
        telemetry_scope=TelemetryScope.TELEMETRY_NETWORK_WIDE,
        api_key_hash="abc123hash",
    )
    assert adapter.adapter_id.startswith("adp_")
    assert adapter.is_active is True
    assert adapter.telemetry_scope == TelemetryScope.TELEMETRY_NETWORK_WIDE
    assert adapter.created_at.tzinfo is not None
