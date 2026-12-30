"""AEGIS ONE — Module 17: Advanced SOC Home Lab Service.

Independent, defensive-only, tenant-scoped SOC event normalization,
MITRE ATT&CK mapping, correlation, and guided sample investigation service.
Never fabricates live alerts or modifies external network/firewall state.
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timezone
from typing import Dict, List, Literal, Optional

from pydantic import BaseModel, Field

Severity = Literal["low", "medium", "high", "critical"]

MAX_EVENTS_PER_TENANT = 500


class RawSOCEvent(BaseModel):
    source: Literal["windows", "sysmon", "linux", "suricata", "zeek", "wazuh", "sample"]
    asset: str = Field(min_length=1, max_length=128)
    event_type: str = Field(min_length=1, max_length=128)
    message: str = Field(min_length=1, max_length=2000)
    src_ip: Optional[str] = Field(default=None, max_length=64)
    dst_ip: Optional[str] = Field(default=None, max_length=64)
    user: Optional[str] = Field(default=None, max_length=128)
    timestamp: Optional[str] = None
    is_sample: bool = True


class NormalizedSOCEvent(BaseModel):
    event_id: str
    fingerprint: str
    tenant_id: str
    source: str
    asset: str
    event_type: str
    message: str
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    user: Optional[str] = None
    severity: Severity
    mitre_technique: str
    mitre_tactic: str
    recommendation: str
    timestamp: str
    is_sample: bool


class SOCLabSummary(BaseModel):
    tenant_id: str
    total_events: int
    by_severity: Dict[str, int]
    by_source: Dict[str, int]
    mitre_techniques: List[str]
    external_engines_status: Dict[str, str]


_MITRE_RULES: List[tuple[str, str, str, Severity, str]] = [
    ("failed login", "T1110", "Credential Access", "medium", "Review auth source IP and verify MFA/lockout status."),
    ("brute force", "T1110.001", "Credential Access", "high", "Correlate failed logins across accounts and escalate to IR."),
    ("powershell", "T1059.001", "Execution", "high", "Inspect encoded command line and parent process lineage."),
    ("sudo", "T1548.003", "Privilege Escalation", "medium", "Validate whether privilege escalation was authorized."),
    ("fim", "T1565.001", "Impact", "high", "Compare SHA-256 hash against signed baseline and verify change ticket."),
    ("dns", "T1071.004", "Command and Control", "medium", "Check query entropy and correlate with passive NDR logs."),
    ("suspicious", "T1078", "Defense Evasion", "medium", "Collect surrounding timeline events and verify user activity."),
]


def _classify_event(event_type: str, message: str) -> tuple[str, str, Severity, str]:
    haystack = f"{event_type} {message}".lower()
    for keyword, technique, tactic, severity, rec in _MITRE_RULES:
        if keyword in haystack:
            return technique, tactic, severity, rec
    return "T1082", "Discovery", "low", "Record event in investigation timeline for correlation."


def get_sample_soc_events() -> List[RawSOCEvent]:
    """Harmless offline sample telemetry for SOC analyst walkthroughs."""
    now = datetime.now(timezone.utc).isoformat()
    return [
        RawSOCEvent(
            source="sample",
            asset="win-ws-01",
            event_type="failed login",
            message="Multiple failed login attempts observed for lab user account.",
            src_ip="198.51.100.14",
            user="lab-analyst",
            timestamp=now,
            is_sample=True,
        ),
        RawSOCEvent(
            source="sample",
            asset="win-ws-02",
            event_type="powershell",
            message="Encoded PowerShell execution flagged in offline lab sample.",
            src_ip="192.0.2.25",
            user="lab-service",
            timestamp=now,
            is_sample=True,
        ),
        RawSOCEvent(
            source="sample",
            asset="linux-srv-01",
            event_type="fim",
            message="SHA-256 mismatch detected on disposable monitored config file.",
            timestamp=now,
            is_sample=True,
        ),
    ]


class SOCLabService:
    def __init__(self) -> None:
        self._events: Dict[str, List[NormalizedSOCEvent]] = {}
        self._fingerprints: Dict[str, set[str]] = {}

    def ingest_event(self, tenant_id: str, raw: RawSOCEvent) -> tuple[NormalizedSOCEvent, bool]:
        ts = raw.timestamp or datetime.now(timezone.utc).isoformat()
        fp_src = f"{tenant_id}|{raw.source}|{raw.asset}|{raw.event_type}|{raw.message}|{ts}"
        fingerprint = hashlib.sha256(fp_src.encode("utf-8")).hexdigest()

        seen = self._fingerprints.setdefault(tenant_id, set())
        bucket = self._events.setdefault(tenant_id, [])
        if fingerprint in seen:
            for existing in bucket:
                if existing.fingerprint == fingerprint:
                    return existing, True

        technique, tactic, severity, rec = _classify_event(raw.event_type, raw.message)
        norm = NormalizedSOCEvent(
            event_id=str(uuid.uuid4()),
            fingerprint=fingerprint,
            tenant_id=tenant_id,
            source=raw.source,
            asset=raw.asset,
            event_type=raw.event_type,
            message=raw.message,
            src_ip=raw.src_ip,
            dst_ip=raw.dst_ip,
            user=raw.user,
            severity=severity,
            mitre_technique=technique,
            mitre_tactic=tactic,
            recommendation=rec,
            timestamp=ts,
            is_sample=raw.is_sample,
        )
        if len(bucket) >= MAX_EVENTS_PER_TENANT:
            oldest = bucket.pop(0)
            seen.discard(oldest.fingerprint)
        bucket.append(norm)
        seen.add(fingerprint)
        return norm, False

    def list_events(self, tenant_id: str, severity: Optional[Severity] = None) -> List[NormalizedSOCEvent]:
        events = list(self._events.get(tenant_id, []))
        if severity:
            return [e for e in events if e.severity == severity]
        return events

    def summary(self, tenant_id: str) -> SOCLabSummary:
        events = self._events.get(tenant_id, [])
        by_sev: Dict[str, int] = {"low": 0, "medium": 0, "high": 0, "critical": 0}
        by_src: Dict[str, int] = {}
        techniques: set[str] = set()
        for e in events:
            by_sev[e.severity] = by_sev.get(e.severity, 0) + 1
            by_src[e.source] = by_src.get(e.source, 0) + 1
            techniques.add(e.mitre_technique)
        return SOCLabSummary(
            tenant_id=tenant_id,
            total_events=len(events),
            by_severity=by_sev,
            by_source=by_src,
            mitre_techniques=sorted(techniques),
            external_engines_status={
                "suricata": "adapter_implemented_container_offline",
                "wazuh": "not_configured",
                "zeek": "not_configured",
                "sysmon": "sample_ingestion_only",
            },
        )


soc_lab_service = SOCLabService()
