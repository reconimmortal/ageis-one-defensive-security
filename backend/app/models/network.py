"""AEGIS ONE Phase 8 — Network Security & Passive Telemetry Data Models.

Defines schemas for:
- AssetLifecycleStatus, TelemetryScope, NetworkAdapterType, NetworkDirection
- NetworkAssetRecord (Passive asset inventory with confidence separation)
- NetworkAdapterRecord (Authenticated adapter metadata and API key hash)
- PassiveTelemetryEvent (Normalized raw telemetry event before rollup)
- TelemetryIngestPayload & TelemetryIngestResponse (Ingestion batch contract with spoof defense)
- AssetAuthorizeRequest & AssetFlagRequest (Lifecycle governance contracts)
- AdapterRegisterRequest & AdapterRegisterResponse (Adapter provisioning contracts)
"""

import math
import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, field_validator

# ==============================================================================
# Canonical Enums
# ==============================================================================


class AssetLifecycleStatus(str, Enum):
    """Canonical lifecycle state machine for discovered network assets."""

    DISCOVERED = "DISCOVERED"
    PARTIALLY_FINGERPRINTED = "PARTIALLY_FINGERPRINTED"
    FINGERPRINTED = "FINGERPRINTED"
    AUTHORIZED = "AUTHORIZED"
    FLAGGED_UNAUTHORIZED = "FLAGGED_UNAUTHORIZED"


class TelemetryScope(str, Enum):
    """Scope boundary for telemetry sources."""

    TELEMETRY_LOCAL = "TELEMETRY_LOCAL"
    TELEMETRY_NETWORK_WIDE = "TELEMETRY_NETWORK_WIDE"


class NetworkAdapterType(str, Enum):
    """Supported network telemetry adapters."""

    SURICATA_EVE = "SURICATA_EVE"
    ZEEK_LOG = "ZEEK_LOG"
    NETFLOW_IPFIX = "NETFLOW_IPFIX"
    HOST_SOCKET = "HOST_SOCKET"
    CUSTOM_ADAPTER = "CUSTOM_ADAPTER"


class NetworkDirection(str, Enum):
    """Flow directionality relative to monitored perimeter."""

    INBOUND = "INBOUND"
    OUTBOUND = "OUTBOUND"
    EAST_WEST = "EAST_WEST"
    LOCAL_LOOPBACK = "LOCAL_LOOPBACK"


# ==============================================================================
# Network Asset Records
# ==============================================================================


class NetworkAssetRecord(BaseModel):
    """Persistent network asset inventory record with confidence separation."""

    asset_id: str = Field(default_factory=lambda: f"net_ast_{uuid.uuid4().hex[:12]}")
    tenant_id: str = Field(min_length=1, description="Strict tenant boundary identifier (explicit, no defaults)")
    ip_address: str = Field(min_length=1, max_length=45, description="Observed IPv4 or IPv6 address")
    mac_address: Optional[str] = Field(
        default=None, max_length=17, description="Physical hardware MAC address if observed"
    )
    hostname: Optional[str] = Field(default=None, max_length=255, description="Observed DHCP, DNS or NetBIOS hostname")
    asset_type: str = Field(default="UNKNOWN", max_length=32, description="WORKSTATION, SERVER, ROUTER, IOT, UNKNOWN")
    vendor: Optional[str] = Field(default=None, max_length=128, description="Hardware vendor resolved from MAC OUI")
    os_fingerprint: Optional[str] = Field(default=None, max_length=128, description="Heuristic OS profile")
    confidence_device: float = Field(default=0.0, ge=0.0, le=1.0, description="Device identification confidence")
    confidence_os: float = Field(
        default=0.0, ge=0.0, le=1.0, description="OS fingerprint confidence (capped at 0.75 without sensor)"
    )
    confidence_service: float = Field(default=0.0, ge=0.0, le=1.0, description="Service fingerprint confidence")
    lifecycle_status: AssetLifecycleStatus = Field(default=AssetLifecycleStatus.DISCOVERED)
    authorized_by: Optional[str] = Field(
        default=None, max_length=255, description="Email of analyst granting authorization"
    )
    authorized_at: Optional[datetime] = None
    first_seen_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    last_seen_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    open_ports: List[int] = Field(default_factory=list, description="Passively observed open service ports")
    metadata: Dict[str, Any] = Field(default_factory=dict, description="Structured protocol context")

    @property
    def is_authorized(self) -> bool:
        """Derived property indicating whether the asset is in AUTHORIZED state."""
        return self.lifecycle_status == AssetLifecycleStatus.AUTHORIZED

    @field_validator("confidence_device", "confidence_os", "confidence_service", mode="before")
    @classmethod
    def validate_finite_confidence(cls, v: Any) -> float:
        val = float(v)
        if math.isnan(val):
            return 0.0
        if math.isinf(val):
            return 1.0 if val > 0 else 0.0
        return max(0.0, min(1.0, val))

    @field_validator("first_seen_at", "last_seen_at", "authorized_at", mode="before")
    @classmethod
    def normalize_dt(cls, v: Any) -> Optional[datetime]:
        if v is None:
            return None
        if isinstance(v, str):
            try:
                dt = datetime.fromisoformat(v)
                return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
            except Exception:
                return datetime.now(timezone.utc)
        if isinstance(v, datetime):
            return v if v.tzinfo else v.replace(tzinfo=timezone.utc)
        return datetime.now(timezone.utc)

    @field_validator("open_ports")
    @classmethod
    def validate_open_ports(cls, ports: List[int]) -> List[int]:
        for p in ports:
            if not isinstance(p, int) or p < 0 or p > 65535:
                raise ValueError(f"Invalid port number: {p}. Must be 0-65535.")
        return sorted(list(set(ports)))


class NetworkAdapterRecord(BaseModel):
    """Registered network telemetry adapter with cryptographic key hash."""

    adapter_id: str = Field(default_factory=lambda: f"adp_{uuid.uuid4().hex[:12]}")
    tenant_id: str = Field(min_length=1, description="Strict tenant boundary identifier")
    adapter_name: str = Field(min_length=2, max_length=128)
    adapter_type: NetworkAdapterType
    telemetry_scope: TelemetryScope
    api_key_hash: str = Field(description="SHA-256 hash of adapter API key")
    is_active: bool = True
    expires_at: Optional[datetime] = None
    last_heartbeat: Optional[datetime] = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @field_validator("last_heartbeat", "expires_at", "created_at", mode="before")
    @classmethod
    def normalize_adapter_dt(cls, v: Any) -> Optional[datetime]:
        if v is None:
            return None
        if isinstance(v, str):
            try:
                dt = datetime.fromisoformat(v)
                return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
            except Exception:
                return datetime.now(timezone.utc)
        if isinstance(v, datetime):
            return v if v.tzinfo else v.replace(tzinfo=timezone.utc)
        return datetime.now(timezone.utc)


# ==============================================================================
# Passive Telemetry Ingestion Schemas
# ==============================================================================


class PassiveTelemetryEvent(BaseModel):
    """Normalized raw passive network telemetry event. Zero packet-payload persistence."""

    event_id: str = Field(default_factory=lambda: f"nev_{uuid.uuid4().hex[:12]}")
    source: str = Field(default="network_adapter", max_length=64)
    telemetry_scope: TelemetryScope = TelemetryScope.TELEMETRY_NETWORK_WIDE
    src_ip: str = Field(min_length=1, max_length=45)
    src_port: int = Field(ge=0, le=65535)
    dst_ip: str = Field(min_length=1, max_length=45)
    dst_port: int = Field(ge=0, le=65535)
    protocol: str = Field(default="TCP", max_length=16)
    direction: NetworkDirection = NetworkDirection.OUTBOUND
    bytes_sent: int = Field(default=0, ge=0)
    bytes_received: int = Field(default=0, ge=0)
    packets_sent: int = Field(default=0, ge=0)
    packets_received: int = Field(default=0, ge=0)
    duration_seconds: float = Field(default=0.0, ge=0.0)
    tcp_flags: Optional[List[str]] = Field(default_factory=list)
    app_protocol: Optional[str] = Field(default=None, max_length=32)
    hostname: Optional[str] = Field(default=None, max_length=255)
    mac_address: Optional[str] = Field(default=None, max_length=17)
    metadata: Dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    raw_payload_discarded: bool = Field(default=True, description="Strictly True. Payloads are never stored.")

    @field_validator("raw_payload_discarded")
    @classmethod
    def enforce_zero_payload(cls, v: bool) -> bool:
        if not v:
            raise ValueError("Zero packet-payload persistence policy: raw_payload_discarded must be True.")
        return True

    @field_validator("timestamp", mode="before")
    @classmethod
    def normalize_ts(cls, v: Any) -> datetime:
        if isinstance(v, str):
            try:
                dt = datetime.fromisoformat(v)
                return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
            except Exception:
                return datetime.now(timezone.utc)
        if isinstance(v, datetime):
            return v if v.tzinfo else v.replace(tzinfo=timezone.utc)
        return datetime.now(timezone.utc)

    @field_validator("metadata")
    @classmethod
    def validate_metadata_bounded(cls, v: Dict[str, Any]) -> Dict[str, Any]:
        # Enforce max 64KB on metadata to prevent unbounded memory allocation
        serialized = str(v)
        if len(serialized) > 65536:
            raise ValueError("Telemetry event metadata exceeds 64KB maximum boundary.")
        return v


class TelemetryIngestPayload(BaseModel):
    """Payload for adapter telemetry submission."""

    adapter_id: str = Field(min_length=1, max_length=64)
    events: List[PassiveTelemetryEvent] = Field(default_factory=list)
    client_reported_tenant_id: Optional[str] = Field(
        default=None,
        max_length=64,
        description="If supplied and mismatches authenticated adapter tenant, batch is rejected.",
    )


class TelemetryIngestResponse(BaseModel):
    """Response returned upon batch ingestion."""

    status: str = "success"
    accepted_count: int = 0
    dropped_count: int = 0
    backpressure_active: bool = False
    message: str = ""
    errors: List[str] = Field(default_factory=list)


# ==============================================================================
# Asset Governance Schemas
# ==============================================================================


class AssetAuthorizeRequest(BaseModel):
    """Request payload to manually authorize a network asset."""

    note: Optional[str] = Field(default=None, max_length=500)


class AssetFlagRequest(BaseModel):
    """Request payload to flag a network asset as unauthorized."""

    reason: str = Field(min_length=3, max_length=500)


class AdapterRegisterRequest(BaseModel):
    """Request payload to register a new network telemetry adapter."""

    adapter_name: str = Field(min_length=2, max_length=128)
    adapter_type: NetworkAdapterType
    telemetry_scope: TelemetryScope


class AdapterRegisterResponse(BaseModel):
    """Response containing plaintext API key (shown only once at registration)."""

    adapter_id: str
    adapter_name: str
    adapter_type: NetworkAdapterType
    telemetry_scope: TelemetryScope
    api_key: str
    tenant_id: str


# ==============================================================================
# Phase 8.6 Dashboard, Health & Reporting Schemas
# ==============================================================================


class NetworkTimeSeriesPoint(BaseModel):
    """Binned time-series data point for network traffic charts."""

    timestamp: str
    inbound_bytes: int = 0
    outbound_bytes: int = 0
    internal_bytes: int = 0
    flow_count: int = 0


class NetworkDashboardOverviewResponse(BaseModel):
    """Aggregated executive and operational metrics for Network Overview."""

    tenant_id: str
    window: str = "24h"
    total_assets: int = 0
    authorized_assets: int = 0
    unauthorized_flagged_assets: int = 0
    discovered_assets: int = 0
    active_adapters: int = 0
    total_flow_count: int = 0
    total_bytes_inbound: int = 0
    total_bytes_outbound: int = 0
    total_bytes_internal: int = 0
    protocol_distribution: Dict[str, int] = Field(default_factory=dict)
    telemetry_health: Dict[str, Any] = Field(default_factory=dict)
    time_series: List[NetworkTimeSeriesPoint] = Field(default_factory=list)
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class NetworkRuleDetection(BaseModel):
    """Network-specific threat detection alert schema (RULE-009 to RULE-014)."""

    alert_id: str
    rule_id: str
    title: str
    severity: str
    confidence: float
    timestamp: str
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    description: str = ""
    technique_id: Optional[str] = None


class NetworkThreatMonitoringResponse(BaseModel):
    """Threat monitoring operational feed and top suspicious assets."""

    tenant_id: str
    total_network_alerts: int = 0
    severity_breakdown: Dict[str, int] = Field(default_factory=dict)
    rule_detections: List[NetworkRuleDetection] = Field(default_factory=list)
    top_suspicious_sources: List[Dict[str, Any]] = Field(default_factory=list)
    top_suspicious_destinations: List[Dict[str, Any]] = Field(default_factory=list)
    threat_intel_matches: List[Dict[str, Any]] = Field(default_factory=list)
    dns_security_events: List[Dict[str, Any]] = Field(default_factory=list)
    correlated_network_incidents: List[Dict[str, Any]] = Field(default_factory=list)
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class NetworkInvestigationResponse(BaseModel):
    """Deep forensic drilldown for a single network asset."""

    tenant_id: str
    asset: NetworkAssetRecord
    observed_flows: List[Dict[str, Any]] = Field(default_factory=list)
    dns_correlations: List[Dict[str, Any]] = Field(default_factory=list)
    ioc_matches: List[Dict[str, Any]] = Field(default_factory=list)
    incident_timelines: List[Dict[str, Any]] = Field(default_factory=list)
    ai_summary: Optional[Dict[str, Any]] = None
    analyst_notes: List[Dict[str, Any]] = Field(default_factory=list)
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class NetworkAdapterHealth(BaseModel):
    """Health and queue statistics for a single network adapter."""

    adapter_id: str
    adapter_name: str
    adapter_type: str
    telemetry_scope: str
    is_active: bool
    last_heartbeat: Optional[datetime] = None
    status: str = "ONLINE"
    queue_depth: int = 0
    queue_bytes: int = 0


class NetworkHealthResponse(BaseModel):
    """Diagnostic and performance health metrics for network telemetry pipeline."""

    tenant_id: str
    health_status: str = "HEALTHY"
    active_adapters_count: int = 0
    adapters: List[NetworkAdapterHealth] = Field(default_factory=list)
    total_ingested_events: int = 0
    total_ingested_bytes: int = 0
    current_eps: float = 0.0
    current_mbps: float = 0.0
    queue_utilization_pct: float = 0.0
    dropped_backpressure_events: int = 0
    rejected_spoof_attempts: int = 0
    processing_latency_ms: float = 0.0
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ReportGenerateRequest(BaseModel):
    """Request payload for on-demand security report generation."""

    window_hours: int = Field(default=24, ge=1, le=720)
    title: Optional[str] = Field(default=None, max_length=120)
    include_sections: List[str] = Field(
        default_factory=lambda: ["summary", "assets", "traffic", "threats", "dns", "remediation"]
    )


class ReportGenerateResponse(BaseModel):
    """Structured report schema containing executive findings and provenance."""

    report_id: str
    tenant_id: str
    title: str
    generated_at: datetime
    window_hours: int
    executive_summary: Dict[str, Any] = Field(default_factory=dict)
    data_coverage_limitations: Dict[str, Any] = Field(default_factory=dict)
    asset_inventory: List[Dict[str, Any]] = Field(default_factory=list)
    traffic_statistics: Dict[str, Any] = Field(default_factory=dict)
    detection_findings: List[Dict[str, Any]] = Field(default_factory=list)
    dns_findings: List[Dict[str, Any]] = Field(default_factory=list)
    threat_intel_matches: List[Dict[str, Any]] = Field(default_factory=list)
    remediation_recommendations: List[Dict[str, Any]] = Field(default_factory=list)
    mitre_attack_mappings: List[Dict[str, Any]] = Field(default_factory=list)
    evidence_count: int = 0
    hmac_signature: str = ""
