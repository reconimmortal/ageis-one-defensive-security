"""Unit tests for Modules 17, 18, and 19 (offline, zero DB side effects).

Covers:
- Module 17: Advanced SOC Home Lab (normalization, MITRE mapping, dedup, tenant isolation)
- Module 18: Phishing Investigation Lab (header parsing, SPF/DKIM/DMARC, URL/attachment SHA-256)
- Module 19: Incident Response Lab (lifecycle state machine, HITL enforcement, tenant isolation)
"""

from __future__ import annotations

import hashlib
from email.message import EmailMessage

import pytest

from backend.app.services.ir_lab_service import CreateIRIncidentRequest, IRLabService
from backend.app.services.phishing_lab_service import (
    MAX_RAW_EMAIL_BYTES,
    analyze_raw_email,
    get_sample_phishing_email,
)
from backend.app.services.soc_lab_service import (
    RawSOCEvent,
    SOCLabService,
    get_sample_soc_events,
)


def test_soc_lab_normalization_mitre_and_dedup() -> None:
    svc = SOCLabService()
    sample = get_sample_soc_events()[0]
    ev1, dup1 = svc.ingest_event("tenant-a", sample)
    ev2, dup2 = svc.ingest_event("tenant-a", sample)

    assert dup1 is False
    assert dup2 is True
    assert ev1.event_id == ev2.event_id
    assert ev1.mitre_technique == "T1110"
    assert ev1.severity == "medium"

    # Tenant isolation
    assert len(svc.list_events("tenant-a")) == 1
    assert len(svc.list_events("tenant-b")) == 0

    summary = svc.summary("tenant-a")
    assert summary.total_events == 1
    assert summary.external_engines_status["wazuh"] == "not_configured"


def test_soc_lab_powershell_rule() -> None:
    svc = SOCLabService()
    ev, _ = svc.ingest_event(
        "tenant-a",
        RawSOCEvent(
            source="sysmon",
            asset="win-01",
            event_type="process_create",
            message="Suspicious encoded PowerShell command line",
        ),
    )
    assert ev.mitre_technique == "T1059.001"
    assert ev.severity == "high"


def test_phishing_lab_sample_analysis_offline() -> None:
    report = analyze_raw_email(get_sample_phishing_email())
    assert report.offline_only is True
    assert report.from_reply_to_mismatch is True
    assert report.auth_results["spf"] == "fail"
    assert report.auth_results["dmarc"] == "fail"
    assert report.received_hops == 1
    assert len(report.extracted_urls) == 1
    assert report.extracted_urls[0].hostname == "portal.example.org"
    assert report.verdict == "high_risk"
    assert "authentication only" in report.auth_disclaimer.lower()


def test_phishing_lab_attachment_sha256_and_size_limit() -> None:
    msg = EmailMessage()
    msg["From"] = "sender@example.com"
    msg["To"] = "user@example.com"
    msg["Subject"] = "Harmless attachment test"
    msg.set_content("See attached file.")
    payload = b"harmless-lab-bytes"
    msg.add_attachment(payload, maintype="application", subtype="octet-stream", filename="note.bin")

    report = analyze_raw_email(msg.as_string())
    assert len(report.attachments) == 1
    assert report.attachments[0].filename == "note.bin"
    assert report.attachments[0].size_bytes == len(payload)
    assert report.attachments[0].sha256 == hashlib.sha256(payload).hexdigest()

    with pytest.raises(ValueError, match="maximum size"):
        analyze_raw_email("A" * (MAX_RAW_EMAIL_BYTES + 10))


def test_ir_lab_lifecycle_hitl_and_tenant_isolation() -> None:
    svc = IRLabService()
    inc = svc.create_incident(
        "tenant-a",
        "analyst@example.com",
        CreateIRIncidentRequest(
            title="Suspicious login burst",
            severity="high",
            affected_assets=["win-ws-01"],
            iocs=["198.51.100.14"],
            mitre_techniques=["T1110"],
        ),
    )
    assert inc.state == "NEW"
    assert inc.hitl_approval_required is True

    # Cross-tenant isolation
    assert svc.get_incident("tenant-b", inc.incident_id) is None
    with pytest.raises(KeyError):
        svc.transition("tenant-b", inc.incident_id, "TRIAGED", "other@example.com")

    # Valid progression to CONTAINMENT_PENDING
    svc.transition("tenant-a", inc.incident_id, "TRIAGED", "analyst@example.com")
    svc.transition("tenant-a", inc.incident_id, "INVESTIGATING", "analyst@example.com")
    svc.transition("tenant-a", inc.incident_id, "CONTAINMENT_PENDING", "analyst@example.com")

    # Cannot transition to CONTAINED without HITL approval
    with pytest.raises(PermissionError, match="Human-in-the-Loop"):
        svc.transition("tenant-a", inc.incident_id, "CONTAINED", "analyst@example.com")

    # Succeeds with explicit HITL approval
    svc.transition("tenant-a", inc.incident_id, "CONTAINED", "approver@example.com", hitl_approved=True)
    svc.transition("tenant-a", inc.incident_id, "RECOVERY", "analyst@example.com")
    svc.transition("tenant-a", inc.incident_id, "CLOSED", "analyst@example.com")
    assert inc.state == "CLOSED"
    assert len(inc.timeline) == 7

    # Closed incident cannot transition further
    with pytest.raises(ValueError, match="Invalid transition"):
        svc.transition("tenant-a", inc.incident_id, "INVESTIGATING", "analyst@example.com")
