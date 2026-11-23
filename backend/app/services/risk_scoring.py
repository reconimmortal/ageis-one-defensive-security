"""AEGIS ONE Phase 6 — Mathematical Explainable Risk Scoring Engine.

Implements transparent, multi-factor risk scoring:
  Score = Min(100.0, (Base_Severity * Confidence * Asset_Weight * Frequency) + Correlation_Boost)

Avoids arbitrary risk scores by producing a full mathematical RiskExplanation.
"""

from typing import List, Optional
from backend.app.models.siem import (
    DetectionAlert,
    EventCategory,
    EventSeverity,
    NormalizedSecurityEvent,
    RiskExplanation,
)

# Canonical severity base weights (0 - 100 scale)
SEVERITY_BASE_WEIGHTS = {
    EventSeverity.CRITICAL: 100.0,
    EventSeverity.HIGH: 75.0,
    EventSeverity.MEDIUM: 50.0,
    EventSeverity.LOW: 25.0,
    EventSeverity.INFORMATIONAL: 10.0,
}

CRITICAL_ASSET_TAGS = {"domain-controller", "primary-core", "auth-server", "db-primary", "critical", "srv-prod-db"}
HIGH_ASSET_TAGS = {"app-server", "gateway", "production", "prod"}


class RiskScoringEngine:
    """Calculates deterministic, explainable risk scores for security incidents and alerts."""

    @staticmethod
    def get_asset_criticality_factor(asset_id: Optional[str]) -> float:
        """Evaluate asset weight based on identifier or metadata tag."""
        if not asset_id:
            return 1.0
        asset_lower = asset_id.lower()
        if any(tag in asset_lower for tag in CRITICAL_ASSET_TAGS):
            return 1.50
        if any(tag in asset_lower for tag in HIGH_ASSET_TAGS):
            return 1.25
        return 1.00

    @classmethod
    def calculate_risk_score(
        cls,
        alert: DetectionAlert,
        asset_importance: float = 1.0,
        event_frequency: int = 1,
        correlation_evidence_count: int = 0,
    ) -> RiskExplanation:
        """Calculate explainable risk score for an individual alert or entity cluster."""
        base_score = SEVERITY_BASE_WEIGHTS.get(alert.severity, 25.0)
        confidence = alert.confidence if alert.confidence else 0.80
        asset_weight = asset_importance
        freq_factor = round(1.0 + 0.1 * min(10, max(0, event_frequency - 1)), 2)
        correlation_boost = round(correlation_evidence_count * 5.0, 2)

        raw_score = (base_score * confidence * asset_weight * freq_factor) + correlation_boost
        final_score = round(max(0.0, min(100.0, raw_score)), 2)

        formula = (
            f"Risk calculation: Min(100.0, ({base_score} * {confidence} * {asset_weight} * {freq_factor}) + {correlation_boost}) = {final_score}"
        )
        rationale = (
            f"Base severity '{alert.severity.value}' ({base_score}) scaled by confidence ({confidence:.2f}), "
            f"asset weight ({asset_weight:.2f}), frequency factor ({freq_factor:.2f}) across {event_frequency} event(s), "
            f"with correlation boost ({correlation_boost:.1f}) -> final {final_score}/100.0."
        )

        return RiskExplanation(
            base_severity=alert.severity.value,
            base_severity_score=base_score,
            confidence_multiplier=round(confidence, 2),
            asset_importance_weight=round(asset_weight, 2),
            event_frequency_factor=round(freq_factor, 2),
            correlation_boost=round(correlation_boost, 2),
            final_score=final_score,
            formula_breakdown=formula,
            rationale=rationale,
        )

    @classmethod
    def calculate_incident_risk(
        cls,
        severity: EventSeverity,
        alerts: List[DetectionAlert],
        events: List[NormalizedSecurityEvent],
        asset_id: Optional[str] = None,
    ) -> RiskExplanation:
        """Calculate explainable risk score for a composite security incident."""
        base_score = SEVERITY_BASE_WEIGHTS.get(severity, 25.0)

        if alerts:
            confidence = sum(a.confidence for a in alerts) / len(alerts)
        else:
            confidence = 0.80
        confidence = max(0.50, min(1.00, confidence))

        target_asset = asset_id or (alerts[0].asset_id if alerts else None)
        asset_factor = cls.get_asset_criticality_factor(target_asset)

        total_event_count = max(len(events), len(alerts), 1)
        freq_factor = round(1.0 + 0.1 * min(10, total_event_count - 1), 2)

        categories = {e.category for e in events}.union({a.category for a in alerts})
        has_identity = bool(
            EventCategory.AUTHENTICATION in categories
            or EventCategory.IDENTITY in categories
            or EventCategory.PRIVILEGE in categories
        )
        has_endpoint = bool(
            EventCategory.ENDPOINT_FIM in categories
            or EventCategory.ENDPOINT_PROCESS in categories
        )
        has_compound = EventCategory.CORRELATION in categories

        if (has_identity and has_endpoint) or has_compound:
            correlation_boost = 15.0
        elif len(alerts) > 1:
            correlation_boost = 5.0
        else:
            correlation_boost = 0.0

        raw_score = (base_score * confidence * asset_factor * freq_factor) + correlation_boost
        final_score = round(max(0.0, min(100.0, raw_score)), 2)

        formula = (
            f"Risk calculation: Min(100.0, ({base_score} * {confidence:.2f} * {asset_factor:.2f} * {freq_factor:.2f}) + {correlation_boost}) = {final_score}"
        )
        rationale = (
            f"Base severity '{severity.value}' ({base_score}) scaled by average confidence ({confidence:.2f}), "
            f"asset factor ({asset_factor:.2f}), frequency factor ({freq_factor:.2f}) across {total_event_count} event(s), "
            f"with correlation boost ({correlation_boost:.1f}) -> final {final_score}/100.0."
        )

        return RiskExplanation(
            base_severity=severity.value,
            base_severity_score=base_score,
            confidence_multiplier=round(confidence, 2),
            asset_importance_weight=round(asset_factor, 2),
            event_frequency_factor=round(freq_factor, 2),
            correlation_boost=round(correlation_boost, 2),
            final_score=final_score,
            formula_breakdown=formula,
            rationale=rationale,
        )


risk_scoring_engine = RiskScoringEngine()
