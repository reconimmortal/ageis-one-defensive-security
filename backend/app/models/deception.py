"""
AEGIS ONE — Deception Technology Models & Schemas
Defines Pydantic models, enums, and validation schemas for:
- Low-interaction decoy assets (HTTP, SSH, SMB, Database lures)
- Synthetic honeytokens (AWS canary keys, DB URIs, API tokens, DNS beacons)
- Deception interaction event ingestion and sanitization
- RULE-015: Deception Decoy Interaction / Honeytoken Access schemas
"""

import html
import time
import uuid
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, field_validator


class DecoyType(str, Enum):
    HTTP_LURE = "HTTP_LURE"
    SSH_BANNER = "SSH_BANNER"
    SMB_SHARE = "SMB_SHARE"
    DATABASE_MOCK = "DATABASE_MOCK"
    DNS_SINKHOLE = "DNS_SINKHOLE"


class DecoyStatus(str, Enum):
    ACTIVE = "ACTIVE"
    INACTIVE = "INACTIVE"
    TRIGGERED = "TRIGGERED"
    MAINTENANCE = "MAINTENANCE"


class HoneytokenType(str, Enum):
    AWS_KEY = "AWS_KEY"
    DATABASE_URI = "DATABASE_URI"
    API_BEARER = "API_BEARER"
    CANARY_DNS = "CANARY_DNS"
    DOCUMENT_CANARY = "DOCUMENT_CANARY"


class HoneytokenStatus(str, Enum):
    ACTIVE = "ACTIVE"
    REVOKED = "REVOKED"
    TRIGGERED = "TRIGGERED"


class DecoyCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=128)
    decoy_type: DecoyType
    target_ip: str = Field(..., description="Simulated decoy IP address")
    simulated_services: List[str] = Field(default_factory=list)
    environment_tag: str = Field(default="PROD-DECOY-DMZ", max_length=64)
    description: Optional[str] = Field(None, max_length=512)

    @field_validator("name", "environment_tag")
    @classmethod
    def sanitize_strings(cls, v: str) -> str:
        return html.escape(v.strip())


class DecoyAssetRecord(BaseModel):
    id: str = Field(default_factory=lambda: f"decoy-{uuid.uuid4().hex[:12]}")
    tenant_id: str
    name: str
    decoy_type: DecoyType
    target_ip: str
    simulated_services: List[str]
    environment_tag: str
    description: Optional[str] = None
    status: DecoyStatus = DecoyStatus.ACTIVE
    egress_deny: bool = True  # Strict boundary: Egress always blocked
    created_at: int = Field(default_factory=lambda: int(time.time()))
    interaction_count: int = 0
    last_interaction_at: Optional[int] = None


class HoneytokenCreateRequest(BaseModel):
    token_type: HoneytokenType
    label: str = Field(..., min_length=2, max_length=128)
    decoy_location_hint: str = Field(
        ..., max_length=256, description="Lure location e.g. /etc/aws/credentials or public-wiki"
    )
    metadata: Dict[str, Any] = Field(default_factory=dict)

    @field_validator("label", "decoy_location_hint")
    @classmethod
    def sanitize_strings(cls, v: str) -> str:
        return html.escape(v.strip())


class HoneytokenRecord(BaseModel):
    id: str = Field(default_factory=lambda: f"htkn-{uuid.uuid4().hex[:12]}")
    tenant_id: str
    token_type: HoneytokenType
    label: str
    decoy_location_hint: str
    synthetic_token_value: str
    canary_signature: str
    status: HoneytokenStatus = HoneytokenStatus.ACTIVE
    created_at: int = Field(default_factory=lambda: int(time.time()))
    trigger_count: int = 0
    last_triggered_at: Optional[int] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)


class DeceptionInteractionEvent(BaseModel):
    decoy_id: Optional[str] = None
    honeytoken_id: Optional[str] = None
    canary_signature: Optional[str] = None
    src_ip: str
    src_port: Optional[int] = 0
    protocol: str = "TCP"
    simulated_service: Optional[str] = None
    captured_payload: Optional[str] = None
    headers: Dict[str, str] = Field(default_factory=dict)
    metadata: Dict[str, Any] = Field(default_factory=dict)

    @field_validator("captured_payload")
    @classmethod
    def truncate_and_sanitize_payload(cls, v: Optional[str]) -> Optional[str]:
        if not v:
            return None
        # Enforce strict 64KB resource limit
        max_bytes = 64 * 1024
        if len(v.encode("utf-8")) > max_bytes:
            v = v[:max_bytes] + "... [TRUNCATED_AT_64KB]"
        return html.escape(v)


class DeceptionInteractionRecord(BaseModel):
    id: str = Field(default_factory=lambda: f"dint-{uuid.uuid4().hex[:12]}")
    tenant_id: str
    decoy_id: Optional[str] = None
    honeytoken_id: Optional[str] = None
    src_ip: str
    src_port: int
    protocol: str
    simulated_service: Optional[str] = None
    captured_payload: Optional[str] = None
    headers: Dict[str, str] = Field(default_factory=dict)
    rule_id: str = "RULE-015"
    severity: str = "HIGH"
    confidence: float = 0.99
    epistemic_badge: str = "OBSERVED FACT"
    timestamp: int = Field(default_factory=lambda: int(time.time()))
    hmac_sha256_audit_seal: str = ""
    metadata: Dict[str, Any] = Field(default_factory=dict)


class DeceptionOverviewMetrics(BaseModel):
    tenant_id: str
    total_active_decoys: int = 0
    total_honeytokens: int = 0
    triggered_honeytokens: int = 0
    total_interactions: int = 0
    rule_015_incident_count: int = 0
    egress_denial_enforced: bool = True
    synthetic_isolation_status: str = "ISOLATED_SYNTHETIC"
