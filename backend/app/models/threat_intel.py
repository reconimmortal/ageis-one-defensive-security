"""AEGIS ONE Phase 7 — Threat Intelligence Data Models.

Defines schemas for:
- IndicatorType (IP, DOMAIN, SHA256, URL, CVE)
- ThreatFeedSource (Feed configuration and provenance)
- IoCIndicator (Normalized threat indicator with confidence decay and validity windows)
- IoCMatchResult (Structured correlation between security telemetry and threat indicators)
"""

import re
import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field, field_validator


class IndicatorType(str, Enum):
    """Canonical IoC indicator types."""
    IP = "IP"
    DOMAIN = "DOMAIN"
    SHA256 = "SHA256"
    URL = "URL"
    CVE = "CVE"

    @classmethod
    def _missing_(cls, value: object):
        if isinstance(value, str):
            val_upper = value.upper()
            for member in cls:
                if member.value == val_upper:
                    return member
        return None


class ThreatFeedSource(BaseModel):
    """Configuration and provenance tracking for external threat intelligence feeds."""
    source_id: str = Field(default_factory=lambda: f"feed_{uuid.uuid4().hex[:10]}")
    name: str = Field(description="Display name of the threat feed")
    source_type: str = Field(default="STIX", description="Feed format: STIX, TAXII, MISP, CUSTOM_FEED")
    url: Optional[str] = Field(default=None, description="Feed URL or endpoint")
    confidence_weight: float = Field(default=1.0, ge=0.0, le=1.0, description="Reputation multiplier")
    is_active: bool = Field(default=True)
    tenant_id: str = Field(default="system", description="Tenant ownership boundary (or 'system' for global)")
    last_synced_at: Optional[datetime] = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @field_validator("last_synced_at", mode="before")
    @classmethod
    def normalize_dt(cls, v: Any) -> Optional[datetime]:
        if isinstance(v, str):
            try:
                dt = datetime.fromisoformat(v)
                return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
            except Exception:
                return None
        return v


class IoCIndicator(BaseModel):
    """Normalized Indicator of Compromise (IoC) with provenance and decay tracking."""
    indicator_id: str = Field(default_factory=lambda: f"ioc_{uuid.uuid4().hex[:12]}")
    indicator_type: IndicatorType
    value: str = Field(description="Normalized IoC value (lowercase, stripped)")
    confidence: float = Field(default=0.80, ge=0.0, le=1.0)
    threat_actor: Optional[str] = None
    malware_family: Optional[str] = None
    mitre_attack_techniques: List[str] = Field(default_factory=list)
    source_id: Optional[str] = None
    source_name: Optional[str] = None
    tenant_id: str = Field(default="system")
    valid_from: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    valid_until: Optional[datetime] = None
    is_revoked: bool = Field(default=False)
    description: Optional[str] = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @field_validator("value", mode="before")
    @classmethod
    def normalize_value(cls, v: Any) -> str:
        """Sanitize and normalize indicator values to prevent injection and format errors."""
        val = str(v).strip()
        # Remove dangerous control chars
        val = re.sub(r"[\r\n\t\x00-\x1f]", "", val)
        return val.lower()

    @property
    def is_currently_valid(self) -> bool:
        """Evaluate temporal freshness of indicator."""
        if self.is_revoked:
            return False
        now = datetime.now(timezone.utc)
        if self.valid_from and now < self.valid_from:
            return False
        if self.valid_until and now > self.valid_until:
            return False
        return True

    def calculate_decayed_confidence(self) -> float:
        """Deterministic confidence decay based on indicator expiration window."""
        if not self.is_currently_valid:
            return 0.0
        if not self.valid_until:
            return self.confidence

        now = datetime.now(timezone.utc)
        total_lifespan = (self.valid_until - self.valid_from).total_seconds()
        if total_lifespan <= 0:
            return self.confidence
        remaining = (self.valid_until - now).total_seconds()
        fraction = max(0.0, min(1.0, remaining / total_lifespan))
        # Confidence decays gracefully towards 50% of original value at end of life
        decay_multiplier = 0.5 + (0.5 * fraction)
        return round(self.confidence * decay_multiplier, 2)


class IoCMatchResult(BaseModel):
    """Structured evidence of a match between telemetry and a known threat indicator."""
    match_id: str = Field(default_factory=lambda: f"match_{uuid.uuid4().hex[:12]}")
    indicator_id: str
    indicator_type: IndicatorType
    indicator_value: str
    matched_event_id: str
    matched_field: str  # ip_address | evidence_references | details.sha256 | domain
    matched_value: str
    confidence: float
    threat_actor: Optional[str] = None
    malware_family: Optional[str] = None
    mitre_attack_technique: Optional[str] = None
    tenant_id: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    is_retroactive: bool = False
