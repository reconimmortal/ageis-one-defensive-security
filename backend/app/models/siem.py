"""AEGIS ONE Phase 6 — Standardized SIEM & Threat Detection Data Models.

Defines canonical enterprise security models for:
- EventSeverity & EventCategory (with full backward-compatibility aliases)
- NormalizedSecurityEvent (RFC-aligned standardized schema with secret redaction)
- DetectionAlert (Rule-generated actionable security alerts)
- SecurityContextGraph, GraphNode, GraphEdge (Entity relationship graph)
- RiskExplanation (Explainable multi-factor risk computation)
- SecurityIncident (Correlated multi-alert/event incident)
"""

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, field_validator

# ==============================================================================
# Canonical Enums & Aliases
# ==============================================================================


class EventSeverity(str, Enum):
    """Canonical severity enum for SIEM events, alerts, and incidents."""

    INFORMATIONAL = "INFORMATIONAL"
    INFO = "INFORMATIONAL"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @classmethod
    def _missing_(cls, value: object):
        if isinstance(value, str):
            val_upper = value.upper()
            if val_upper in ("INFO", "INFORMATIONAL"):
                return cls.INFORMATIONAL
            for member in cls:
                if member.value == val_upper:
                    return member
        return None


# Backward-compatibility alias
SecurityEventSeverity = EventSeverity


class EventCategory(str, Enum):
    """Canonical event categories across Identity, Endpoint, Network, and System."""

    AUTHENTICATION = "AUTHENTICATION"
    IAM_AUTH = "AUTHENTICATION"
    IDENTITY = "IDENTITY"
    PRIVILEGE = "PRIVILEGE"
    IAM_PRIVILEGE = "PRIVILEGE"
    ENDPOINT_FIM = "ENDPOINT_FIM"
    ENDPOINT_PROCESS = "ENDPOINT_PROCESS"
    NETWORK = "NETWORK"
    SYSTEM = "SYSTEM"
    CORRELATION = "CORRELATION"

    @classmethod
    def _missing_(cls, value: object):
        if isinstance(value, str):
            val_upper = value.upper()
            if val_upper in ("IAM_AUTH", "AUTH", "AUTHENTICATION"):
                return cls.AUTHENTICATION
            if val_upper in ("IAM_PRIVILEGE", "PRIVILEGE"):
                return cls.PRIVILEGE
            if val_upper in ("ENDPOINT_FIM", "FIM"):
                return cls.ENDPOINT_FIM
            for member in cls:
                if member.value == val_upper:
                    return member
        return None


# Backward-compatibility alias
SecurityEventCategory = EventCategory


class IncidentStatus(str, Enum):
    """Operational triage statuses for correlated security incidents."""

    OPEN = "OPEN"
    TRIAGED = "TRIAGED"
    INVESTIGATING = "INVESTIGATING"
    CONTAINED = "CONTAINED"
    CLOSED = "CLOSED"


# ==============================================================================
# Normalized Security Event Model
# ==============================================================================


class NormalizedSecurityEvent(BaseModel):
    """Standardized enterprise security event model (RFC-aligned).

    Sanitizes raw payloads to prevent secret leakage in logging or analytics.
    """

    event_id: str = Field(default_factory=lambda: f"evt_{uuid.uuid4().hex[:12]}")
    schema_version: str = "1.0"
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc), description="Normalized ISO-8601 UTC timestamp"
    )
    source: str = Field(description="Telemetry source, e.g. sensor_fim, iam_auth, api_gateway")
    tenant_id: str = Field(default="system", description="Tenant isolation boundary identifier")
    asset_id: Optional[str] = Field(default=None, description="Impacted host, device, or asset identifier")
    user_id: Optional[str] = Field(default=None, description="Primary actor or target user identifier")
    user_email: Optional[str] = Field(default=None, description="Primary user email if known")
    ip_address: Optional[str] = Field(default=None, description="Source or target IP address")
    category: EventCategory
    event_type: str = Field(description="Normalized event name e.g. LOGIN_FAILED, FIM_MODIFIED")
    severity: EventSeverity = EventSeverity.INFORMATIONAL
    details: Dict[str, Any] = Field(default_factory=dict, description="Structured event context (sanitized)")
    raw_event: Optional[Dict[str, Any]] = Field(default=None, description="Original raw event with secrets redacted")
    correlation_id: str = Field(default_factory=lambda: f"corr_{uuid.uuid4().hex[:12]}")
    evidence_references: List[str] = Field(default_factory=list, description="Cryptographic hashes, file paths, IDs")

    @classmethod
    def sanitize_dict(cls, data: Dict[str, Any]) -> Dict[str, Any]:
        """Recursively redact sensitive keys from raw telemetry dictionaries."""
        sanitized = dict(data)
        sensitive_patterns = {"password", "secret", "token", "key", "authorization", "credential", "cookie", "api_key"}
        for k, v in list(sanitized.items()):
            if any(pattern in k.lower() for pattern in sensitive_patterns):
                sanitized[k] = "[REDACTED_SECRET]"
            elif isinstance(v, dict):
                sanitized[k] = cls.sanitize_dict(v)
            elif isinstance(v, list):
                sanitized[k] = [cls.sanitize_dict(item) if isinstance(item, dict) else item for item in v]
        return sanitized

    @field_validator("timestamp", mode="before")
    @classmethod
    def normalize_timestamp(cls, v: Any) -> datetime:
        """Ensure all timestamps are timezone-aware UTC datetime instances."""
        if isinstance(v, str):
            try:
                dt = datetime.fromisoformat(v)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt.astimezone(timezone.utc)
            except Exception:
                return datetime.now(timezone.utc)
        elif isinstance(v, datetime):
            if v.tzinfo is None:
                return v.replace(tzinfo=timezone.utc)
            return v.astimezone(timezone.utc)
        return datetime.now(timezone.utc)

    @field_validator("details", mode="before")
    @classmethod
    def sanitize_details(cls, v: Any) -> Dict[str, Any]:
        if isinstance(v, dict):
            return cls.sanitize_dict(v)
        return {}

    @field_validator("raw_event", mode="before")
    @classmethod
    def sanitize_raw(cls, v: Any) -> Optional[Dict[str, Any]]:
        if isinstance(v, dict):
            return cls.sanitize_dict(v)
        return None

    def model_dump(self, *args, **kwargs) -> Dict[str, Any]:
        d = super().model_dump(*args, **kwargs)
        if isinstance(d.get("timestamp"), datetime):
            d["timestamp"] = d["timestamp"].isoformat()
        return d


# ==============================================================================
# Detection Alert Model
# ==============================================================================


class DetectionAlert(BaseModel):
    """Actionable alert generated by a threat detection rule."""

    alert_id: str = Field(default_factory=lambda: f"alt_{uuid.uuid4().hex[:12]}")
    rule_id: str
    rule_name: str = Field(default="")
    rule_version: str = "1.0.0"
    category: EventCategory = EventCategory.SYSTEM
    severity: EventSeverity = EventSeverity.HIGH
    confidence: float = Field(default=0.80, ge=0.0, le=1.0, description="Confidence coefficient between 0.0 and 1.0")
    title: str = Field(default="")
    description: str = Field(default="")
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    tenant_id: str = "system"
    asset_id: Optional[str] = None
    user_id: Optional[str] = None
    user_email: Optional[str] = None
    ip_address: Optional[str] = None
    mitre_attack_technique: Optional[str] = None
    evidence_event_ids: List[str] = Field(default_factory=list)
    evidence_details: Dict[str, Any] = Field(default_factory=dict)
    recommendations: List[str] = Field(default_factory=list, description="Non-automated investigation advice")
    automated_actions_permitted: bool = Field(default=False, description="Strictly False.")

    @field_validator("timestamp", mode="before")
    @classmethod
    def normalize_timestamp(cls, v: Any) -> datetime:
        if isinstance(v, str):
            try:
                dt = datetime.fromisoformat(v)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt.astimezone(timezone.utc)
            except Exception:
                return datetime.now(timezone.utc)
        elif isinstance(v, datetime):
            if v.tzinfo is None:
                return v.replace(tzinfo=timezone.utc)
            return v.astimezone(timezone.utc)
        return datetime.now(timezone.utc)

    def model_dump(self, *args, **kwargs) -> Dict[str, Any]:
        d = super().model_dump(*args, **kwargs)
        if isinstance(d.get("timestamp"), datetime):
            d["timestamp"] = d["timestamp"].isoformat()
        return d


class DetectionRuleDefinition(BaseModel):
    """Definition and configuration metadata for a registered detection rule."""

    rule_id: str
    name: str
    description: str
    version: str = "1.0.0"
    category: EventCategory
    severity: EventSeverity
    confidence: float
    mitre_attack_technique: Optional[str] = None
    enabled: bool = True


# ==============================================================================
# Security Context Graph Models
# ==============================================================================


class GraphNode(BaseModel):
    id: str
    type: str  # ASSET | USER | IP_ADDRESS | EVENT | ALERT | INCIDENT
    label: str
    properties: Dict[str, Any] = Field(default_factory=dict)


class GraphEdge(BaseModel):
    source: str
    target: str
    relationship: str  # TARGETS | ASSOCIATED_WITH | ORIGINATES_FROM | OCCURRED_ON | TRIGGERED | EVIDENCE_FOR
    properties: Dict[str, Any] = Field(default_factory=dict)


class SecurityContextGraph(BaseModel):
    """Entity graph visualization schema for security analysts."""

    nodes: List[GraphNode] = Field(default_factory=list)
    edges: List[GraphEdge] = Field(default_factory=list)


# ==============================================================================
# Risk Explanation & Incident Models
# ==============================================================================


class RiskExplanation(BaseModel):
    """Detailed transparent breakdown of risk score computation."""

    base_severity: str
    base_severity_score: float
    confidence_multiplier: float
    asset_importance_weight: float
    event_frequency_factor: float
    correlation_boost: float
    final_score: float
    formula_breakdown: str
    rationale: str

    # Backward compatibility properties
    @property
    def base_severity_weight(self) -> float:
        return self.base_severity_score

    @property
    def confidence_factor(self) -> float:
        return self.confidence_multiplier

    @property
    def asset_criticality_factor(self) -> float:
        return self.asset_importance_weight

    @property
    def frequency_factor(self) -> float:
        return self.event_frequency_factor

    @property
    def correlation_bonus(self) -> float:
        return self.correlation_boost

    def model_dump(self, *args, **kwargs) -> Dict[str, Any]:
        d = super().model_dump(*args, **kwargs)
        d["base_severity_weight"] = self.base_severity_score
        d["confidence_factor"] = self.confidence_multiplier
        d["asset_criticality_factor"] = self.asset_importance_weight
        d["frequency_factor"] = self.event_frequency_factor
        d["correlation_bonus"] = self.correlation_boost
        return d


class SecurityIncident(BaseModel):
    """Composite security incident grouping related alerts and events."""

    incident_id: str = Field(default_factory=lambda: f"inc_{uuid.uuid4().hex[:12]}")
    title: str
    status: IncidentStatus = IncidentStatus.OPEN
    severity: EventSeverity
    risk_score: float = Field(ge=0.0, le=100.0)
    risk_explanation: RiskExplanation
    explanation: Optional[RiskExplanation] = None
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    tenant_id: str = "system"
    asset_id: Optional[str] = None
    user_id: Optional[str] = None
    event_count: int = 0
    affected_assets: List[str] = Field(default_factory=list)
    affected_users: List[str] = Field(default_factory=list)
    alert_ids: List[str] = Field(default_factory=list)
    event_ids: List[str] = Field(default_factory=list)
    timeline: List[Dict[str, Any]] = Field(default_factory=list)
    context_graph: SecurityContextGraph = Field(default_factory=SecurityContextGraph)
    summary_findings: List[str] = Field(default_factory=list)
    mitre_attack_techniques: List[str] = Field(default_factory=list)

    def model_post_init(self, __context: Any) -> None:
        if self.explanation is None:
            self.explanation = self.risk_explanation
        if not self.asset_id and self.affected_assets:
            self.asset_id = self.affected_assets[0]
        if not self.user_id and self.affected_users:
            self.user_id = self.affected_users[0]
        if self.event_count == 0:
            self.event_count = len(self.event_ids)
