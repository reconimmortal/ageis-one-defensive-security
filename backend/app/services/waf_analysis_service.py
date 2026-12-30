"""AEGIS ONE — DOM-D WAF Event Analysis Service.

Defensive, read-only WAF log event analysis. Parses and classifies
locally provided WAF event data. Does not operate a live WAF, modify
network rules, or block traffic autonomously.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from enum import Enum
from typing import Sequence

from pydantic import BaseModel, Field


class WafAttackCategory(str, Enum):
    SQL_INJECTION = "sql_injection"
    XSS = "xss"
    PATH_TRAVERSAL = "path_traversal"
    COMMAND_INJECTION = "command_injection"
    SSRF = "ssrf"
    UNKNOWN = "unknown"


class WafEventSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


_ATTACK_PATTERNS: dict[WafAttackCategory, list[re.Pattern[str]]] = {
    WafAttackCategory.SQL_INJECTION: [
        re.compile(r"(?:union\s+select|or\s+1\s*=\s*1|drop\s+table|;\s*--)", re.I),
    ],
    WafAttackCategory.XSS: [
        re.compile(r"<script[\s>]|javascript\s*:|on\w+\s*=", re.I),
    ],
    WafAttackCategory.PATH_TRAVERSAL: [
        re.compile(r"\.\./|\.\.\\|%2e%2e", re.I),
    ],
    WafAttackCategory.COMMAND_INJECTION: [
        re.compile(r";\s*(?:cat|ls|wget|curl|rm|nc)\b|\|\s*(?:bash|sh|cmd)", re.I),
    ],
    WafAttackCategory.SSRF: [
        re.compile(r"(?:169\.254\.169\.254|localhost|127\.0\.0\.1|0\.0\.0\.0)", re.I),
    ],
}

_SEVERITY_MAP: dict[WafAttackCategory, WafEventSeverity] = {
    WafAttackCategory.SQL_INJECTION: WafEventSeverity.CRITICAL,
    WafAttackCategory.XSS: WafEventSeverity.HIGH,
    WafAttackCategory.PATH_TRAVERSAL: WafEventSeverity.HIGH,
    WafAttackCategory.COMMAND_INJECTION: WafEventSeverity.CRITICAL,
    WafAttackCategory.SSRF: WafEventSeverity.HIGH,
    WafAttackCategory.UNKNOWN: WafEventSeverity.LOW,
}


class WafEvent(BaseModel):
    """Raw WAF event for analysis."""

    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    source_ip: str
    request_method: str
    request_path: str
    query_string: str = ""
    request_body: str = ""
    user_agent: str = ""
    status_code: int = 0
    tenant_id: str = ""


class WafFinding(BaseModel):
    """Classified WAF attack finding."""

    event_timestamp: datetime
    source_ip: str
    request_path: str
    attack_category: WafAttackCategory
    severity: WafEventSeverity
    matched_pattern: str
    evidence: str
    recommendation: str


class WafAnalysisReport(BaseModel):
    """WAF event analysis report."""

    tenant_id: str
    total_events_analyzed: int
    findings_count: int
    findings_by_category: dict[str, int]
    findings_by_severity: dict[str, int]
    findings: list[WafFinding]
    risk_score: int = Field(ge=0, le=100)


def _classify_payload(payload: str) -> list[tuple[WafAttackCategory, str]]:
    """Classify a payload against known attack patterns."""
    results: list[tuple[WafAttackCategory, str]] = []
    for category, patterns in _ATTACK_PATTERNS.items():
        for pattern in patterns:
            match = pattern.search(payload)
            if match:
                results.append((category, match.group()))
                break
    return results


def analyze_waf_events(
    events: Sequence[WafEvent],
    tenant_id: str,
) -> WafAnalysisReport:
    """Analyze WAF events for attack patterns. Read-only, no blocking actions."""
    findings: list[WafFinding] = []
    category_counts: dict[str, int] = {}
    severity_counts: dict[str, int] = {}

    for event in events:
        combined_payload = " ".join(
            [
                event.request_path,
                event.query_string,
                event.request_body,
                event.user_agent,
            ]
        )
        classifications = _classify_payload(combined_payload)
        for category, matched in classifications:
            severity = _SEVERITY_MAP[category]
            findings.append(
                WafFinding(
                    event_timestamp=event.timestamp,
                    source_ip=event.source_ip,
                    request_path=event.request_path,
                    attack_category=category,
                    severity=severity,
                    matched_pattern=matched,
                    evidence=f"Pattern '{matched}' detected in request payload.",
                    recommendation=f"Review {category.value} attempt from {event.source_ip}. "
                    f"Requires human approval before any blocking action.",
                )
            )
            category_counts[category.value] = category_counts.get(category.value, 0) + 1
            severity_counts[severity.value] = severity_counts.get(severity.value, 0) + 1

    penalty = (
        severity_counts.get("critical", 0) * 20
        + severity_counts.get("high", 0) * 12
        + severity_counts.get("medium", 0) * 5
        + severity_counts.get("low", 0) * 1
    )
    risk_score = max(0, 100 - penalty)

    return WafAnalysisReport(
        tenant_id=tenant_id,
        total_events_analyzed=len(events),
        findings_count=len(findings),
        findings_by_category=category_counts,
        findings_by_severity=severity_counts,
        findings=findings,
        risk_score=risk_score,
    )
