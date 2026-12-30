"""Unit tests for the FIM-to-SIEM bridge."""

from datetime import datetime, timezone

import pytest

from backend.app.models.siem import EventCategory, EventSeverity
from backend.app.services.fim_siem_bridge import (
    deterministic_alert_id,
    evaluate_bridged_events,
    is_eligible_fim_event,
    to_normalized_event,
)


def _sample_fim_event(**overrides):
    base = {
        "event_id": "fim-unit-0001",
        "event_type": "INTEGRITY_VIOLATION",
        "severity": "HIGH",
        "timestamp": "2026-12-27T13:00:00+00:00",
        "device_id": "dev-win-01",
        "hostname": "WIN-LAB-01",
        "path": r"C:\Users\acer\AppData\Local\Temp\aegis_fim_lab\probe.txt",
        "sha256_before": "a" * 64,
        "sha256_after": "b" * 64,
        "sha256_baseline": "a" * 64,
        "file_size_bytes": 128,
        "details": {"reason": "hash_mismatch"},
    }
    base.update(overrides)
    return base


def test_eligibility_filtering():
    assert is_eligible_fim_event({"event_type": "FILE_CREATED"}) is True
    assert is_eligible_fim_event({"event_type": "FILE_MODIFIED"}) is True
    assert is_eligible_fim_event({"event_type": "FILE_DELETED"}) is True
    assert is_eligible_fim_event({"event_type": "INTEGRITY_VIOLATION"}) is True
    assert is_eligible_fim_event({"event_type": "BASELINE_TAMPERED"}) is True
    assert is_eligible_fim_event({"event_type": "SENSOR_HEALTH"}) is False
    assert is_eligible_fim_event({"event_type": "SENSOR_STARTED"}) is False
    assert is_eligible_fim_event({"event_type": "BASELINE_ESTABLISHED"}) is False


def test_to_normalized_event_preserves_evidence_and_synthetic_label():
    real_ev = to_normalized_event(_sample_fim_event(), tenant_id="tenant-a")
    assert real_ev.event_id == "fim-unit-0001"
    assert real_ev.tenant_id == "tenant-a"
    assert real_ev.asset_id == "dev-win-01"
    assert real_ev.category == EventCategory.ENDPOINT_FIM
    assert real_ev.severity == EventSeverity.HIGH
    assert real_ev.source == "sensor_fim"
    assert real_ev.details["synthetic"] is False
    assert real_ev.details["sha256_after"] == "b" * 64
    assert real_ev.details["sha256_baseline"] == "a" * 64
    assert f"sha256_after:{'b' * 64}" in real_ev.evidence_references
    assert real_ev.timestamp == datetime(2026, 12, 27, 13, 0, 0, tzinfo=timezone.utc)

    synth_ev = to_normalized_event(
        _sample_fim_event(event_id="fim-unit-synth", details={"synthetic": True}),
        tenant_id="tenant-a",
    )
    assert synth_ev.source == "sensor_fim_synthetic"
    assert synth_ev.details["synthetic"] is True


def test_missing_tenant_fails_closed():
    with pytest.raises(ValueError, match="tenant_id"):
        to_normalized_event(_sample_fim_event(), tenant_id="")
    with pytest.raises(ValueError, match="tenant_id"):
        evaluate_bridged_events(newly_persisted_fim=[_sample_fim_event()], tenant_id="   ")


def test_deterministic_alert_id_isolated_across_tenants_and_evidence():
    id_t1 = deterministic_alert_id("tenant-1", "RULE-004", ["evt-1"])
    id_t2 = deterministic_alert_id("tenant-2", "RULE-004", ["evt-1"])
    id_e2 = deterministic_alert_id("tenant-1", "RULE-004", ["evt-2"])
    id_same = deterministic_alert_id("tenant-1", "RULE-004", ["evt-1", "evt-1"])

    assert id_t1 == id_same
    assert id_t1 != id_t2
    assert id_t1 != id_e2
    assert len(id_t1) <= 64


def test_evaluate_bridged_events_triggers_existing_rule_004():
    events, alerts, incidents = evaluate_bridged_events(
        newly_persisted_fim=[
            _sample_fim_event(event_id="fim-r4-01"),
            _sample_fim_event(event_id="fim-health-01", event_type="SENSOR_HEALTH", severity="INFO"),
        ],
        tenant_id="tenant-r4",
    )
    assert len(events) == 1
    assert events[0].event_id == "fim-r4-01"
    assert any(a.rule_id == "RULE-004" and "fim-r4-01" in a.evidence_event_ids for a in alerts)
    assert len(incidents) >= 1
