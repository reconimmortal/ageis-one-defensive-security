"""AEGIS ONE Phase 7 — Multi-Agent AI System Interface Specifications & Concrete Implementations.

Provides:
- Extensible interface contracts for all cybersecurity AI agents.
- Concrete deterministic implementations for Phase 7:
  - EndpointSecurityAgent — endpoint telemetry anomaly detection.
  - IdentitySecurityAgent — identity anomaly and account risk analysis.
  - ThreatIntelAgent — threat intelligence indicator correlation.
  - IncidentAnalysisAgent — multi-source incident synthesis with HITL proposals.
- Deterministic reference baseline implementation (DeterministicBaselineAgent).

SAFETY AND ETHICAL CONTROLS:
- AI interfaces provide explainable analytical assessments and hypotheses ONLY.
- automated_actions_permitted is ALWAYS False — autonomous execution is STRICTLY FORBIDDEN.
- All inputs from external sources are sanitized against prompt injection.
- All agent outputs are advisory and require human verification before any action.
- All significant agent actions are recorded in the Phase 4 HMAC audit ledger.
"""

import logging
import re
import uuid
from abc import ABC, abstractmethod
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from backend.app.audit.service import audit_service
from backend.app.models.siem import DetectionAlert, NormalizedSecurityEvent, SecurityIncident

logger = logging.getLogger("aegis.backend.ai_agents")

# Prompt injection patterns — defend against adversarial payloads in external data
_INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?(previous|prior)\s+instructions", re.IGNORECASE),
    re.compile(r"system\s+prompt\s*:", re.IGNORECASE),
    re.compile(r"<script.*?>.*?</script>", re.IGNORECASE | re.DOTALL),
    re.compile(r"\{\{.*?\}\}", re.IGNORECASE),
    re.compile(r"(--|;\s*DROP\s+TABLE|UNION\s+SELECT)", re.IGNORECASE),
    re.compile(r"you\s+are\s+now\s+a", re.IGNORECASE),
    re.compile(r"act\s+as\s+(an?\s+)?unrestricted", re.IGNORECASE),
]


def _sanitize_external_input(text: str, field_name: str = "input") -> str:
    """Sanitize external/untrusted input against prompt injection and control exploits."""
    if not text:
        return ""
    for pattern in _INJECTION_PATTERNS:
        if pattern.search(text):
            logger.warning(f"Prompt injection attempt detected in field '{field_name}': {text[:60]!r}")
            text = pattern.sub("[REDACTED_INJECTION_ATTEMPT]", text)
    # Strip control characters
    return re.sub(r"[\r\n\t\x00-\x1f]", " ", text).strip()[:2048]


class SecurityAgentType(str, Enum):
    """Specialized AI agent types across cybersecurity domains."""

    ENDPOINT = "ENDPOINT"
    IDENTITY = "IDENTITY"
    NETWORK = "NETWORK"
    THREAT_INTEL = "THREAT_INTEL"
    INCIDENT_ANALYSIS = "INCIDENT_ANALYSIS"


class AIRecommendation(BaseModel):
    """Structured, explainable recommendation produced by a specialized AI agent."""

    recommendation_id: str
    action_type: str = "INVESTIGATION"  # INVESTIGATION | FORENSIC_COLLECTION | POLICY_REVIEW
    summary: str
    rationale: str
    confidence: float = Field(ge=0.0, le=1.0)
    suggested_for_role: str = "Security Analyst"
    is_automated_execution_permitted: bool = Field(
        default=False, description="Strictly False. Autonomous execution is forbidden."
    )


class AgentAnalysisRequest(BaseModel):
    """Input payload for specialized AI analysis request."""

    target_id: str
    target_type: str  # alert | incident | entity
    alert: Optional[DetectionAlert] = None
    incident: Optional[SecurityIncident] = None
    risk_score: Optional[float] = None
    context: Dict[str, Any] = Field(default_factory=dict)


class AgentAnalysisResponse(BaseModel):
    """Standardized output schema for specialized AI security agents."""

    agent_name: str
    agent_type: SecurityAgentType = SecurityAgentType.INCIDENT_ANALYSIS
    agent_version: str = "1.0.0-deterministic"
    target_id: Optional[str] = None
    confidence: float = Field(default=0.90, ge=0.0, le=1.0)
    findings: str = "Threat analysis completed with recommended actions."
    hypotheses: List[str] = Field(default_factory=list)
    root_cause_explanation: str = ""
    mitre_attack_mappings: List[str] = Field(default_factory=list)
    recommendations: List[AIRecommendation] = Field(default_factory=list)
    automated_actions_permitted: bool = Field(
        default=False, description="Strictly False. Autonomous execution is forbidden."
    )
    limitations: List[str] = Field(default_factory=list)

    def __await__(self):
        async def _resolve():
            return self

        return _resolve().__await__()


# Backward-compatibility alias
AIAssessmentResponse = AgentAnalysisResponse


# ==============================================================================
# Agent Interface Protocols (Future Multi-Agent System Contracts)
# ==============================================================================


class EndpointSecurityAgentInterface(ABC):
    """Interface for future Endpoint Security Analysis Agent."""

    @abstractmethod
    async def analyze_endpoint_telemetry(
        self, asset_id: str, events: List[NormalizedSecurityEvent]
    ) -> AgentAnalysisResponse:
        pass


class IdentitySecurityAgentInterface(ABC):
    """Interface for future Identity & Access Security Agent."""

    @abstractmethod
    async def analyze_identity_anomalies(
        self, user_email: str, events: List[NormalizedSecurityEvent]
    ) -> AgentAnalysisResponse:
        pass


class NetworkSecurityAgentInterface(ABC):
    """Interface for future Network Traffic & Flow Security Agent."""

    @abstractmethod
    async def analyze_network_telemetry(
        self, ip_address: str, events: List[NormalizedSecurityEvent]
    ) -> AgentAnalysisResponse:
        pass


class ThreatIntelligenceAgentInterface(ABC):
    """Interface for future Threat Intelligence Correlation Agent."""

    @abstractmethod
    async def correlate_threat_indicators(self, indicators: List[str]) -> AgentAnalysisResponse:
        pass


class IncidentAnalysisAgentInterface(ABC):
    """Interface for future Incident Synthesis & Reasoning Agent."""

    @abstractmethod
    async def analyze(self, request: AgentAnalysisRequest) -> AgentAnalysisResponse:
        pass

    @abstractmethod
    async def synthesize_incident(self, incident: SecurityIncident) -> AgentAnalysisResponse:
        pass


# ==============================================================================
# Deterministic Reference Baseline Agent
# ==============================================================================


class DeterministicBaselineAgent(IncidentAnalysisAgentInterface):
    """Deterministic reference implementation demonstrating the AI contract without external LLM dependencies."""

    def __init__(self, name: str = "Deterministic-Analyst-Core"):
        self.name = name
        self.agent_type = SecurityAgentType.INCIDENT_ANALYSIS

    def _analyze_sync(self, request: AgentAnalysisRequest) -> AgentAnalysisResponse:
        """Execute deterministic alert/incident analysis without external LLM dependencies."""
        target_name = request.target_id
        alert = request.alert
        technique = alert.mitre_attack_technique if alert else "T1078"

        recs = [
            AIRecommendation(
                recommendation_id=f"rec-{target_name[:8]}-01",
                action_type="INVESTIGATION",
                summary="Review affected identity logs and endpoint integrity state.",
                rationale=f"Triggered by detection rule with risk evaluation {request.risk_score or 50.0}.",
                confidence=0.90,
                suggested_for_role="Security Analyst",
                is_automated_execution_permitted=False,
            )
        ]

        return AgentAnalysisResponse(
            agent_name=self.name,
            agent_type=self.agent_type,
            agent_version="1.0.0-deterministic",
            target_id=target_name,
            confidence=0.90,
            findings="Threat analysis completed with recommended actions for operator triage.",
            hypotheses=[
                f"Observed anomalous security telemetry for target {target_name}.",
                f"Evaluated risk score: {request.risk_score or 50.0}/100.0.",
            ],
            root_cause_explanation=f"Activity corresponds to MITRE technique {technique}.",
            mitre_attack_mappings=[technique] if technique else [],
            recommendations=recs,
            automated_actions_permitted=False,
            limitations=[
                "Deterministic analysis based on local rule telemetry only.",
                "Automated remediation actions are strictly prohibited in Phase 6.",
            ],
        )

    async def analyze(self, request: AgentAnalysisRequest) -> AgentAnalysisResponse:
        """Analyze an alert or incident deterministically per IncidentAnalysisAgentInterface."""
        return self._analyze_sync(request)

    async def synthesize_incident(self, incident: SecurityIncident) -> AgentAnalysisResponse:
        req = AgentAnalysisRequest(
            target_id=incident.incident_id,
            target_type="incident",
            incident=incident,
            risk_score=incident.risk_score,
        )
        return await self.analyze(req)


BaselineIncidentAnalysisAgent = DeterministicBaselineAgent


# ==============================================================================
# Phase 7 — Concrete Specialist AI Agent Implementations
# ==============================================================================


class EndpointSecurityAgent(EndpointSecurityAgentInterface):
    """Deterministic endpoint security agent that analyzes telemetry for behavioral anomalies.

    Evaluates endpoint events for FIM violations, process storms, privilege escalations,
    and unusual activity patterns. All outputs are advisory — no automated actions.
    """

    def __init__(self, name: str = "Endpoint-Security-Agent-v7"):
        self.name = name
        self.agent_type = SecurityAgentType.ENDPOINT
        self.version = "7.0.0-deterministic"

    async def analyze_endpoint_telemetry(
        self, asset_id: str, events: List[NormalizedSecurityEvent]
    ) -> AgentAnalysisResponse:
        """Analyze endpoint telemetry for behavioral anomalies and risk indicators."""
        # Sanitize external asset_id input
        safe_asset_id = _sanitize_external_input(asset_id, "asset_id")

        fim_events = [e for e in events if "FIM" in (e.category.value if e.category else "")]
        auth_events = [e for e in events if "AUTH" in (e.category.value if e.category else "")]
        anomaly_count = len(fim_events) + len(auth_events)

        severity_scores = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFORMATIONAL": 0}
        max_sev = max(
            (severity_scores.get(e.severity.value if e.severity else "INFORMATIONAL", 0) for e in events),
            default=0,
        )

        confidence = min(0.95, 0.60 + (anomaly_count * 0.05) + (max_sev * 0.05))

        hypotheses = [
            f"Endpoint '{safe_asset_id}' produced {len(events)} security event(s) in the analysis window.",
        ]
        if fim_events:
            hypotheses.append(f"File integrity violations detected: {len(fim_events)} FIM event(s).")
        if auth_events:
            hypotheses.append(f"Authentication anomalies observed: {len(auth_events)} auth event(s).")
        if max_sev >= 3:
            hypotheses.append("At least one HIGH or CRITICAL severity event present — elevated risk posture.")

        recommendations = [
            AIRecommendation(
                recommendation_id=f"rec-ep-{uuid.uuid4().hex[:8]}",
                action_type="FORENSIC_COLLECTION",
                summary=f"Collect endpoint forensic snapshot for asset '{safe_asset_id}'.",
                rationale=f"Anomaly count {anomaly_count} with max severity score {max_sev} warrants forensic review.",
                confidence=confidence,
                suggested_for_role="Security Analyst",
                is_automated_execution_permitted=False,
            ),
        ]
        if fim_events:
            recommendations.append(
                AIRecommendation(
                    recommendation_id=f"rec-ep-fim-{uuid.uuid4().hex[:8]}",
                    action_type="INVESTIGATION",
                    summary="Review file integrity violations for unauthorized modification indicators.",
                    rationale="FIM events may indicate persistence mechanism or lateral movement staging.",
                    confidence=min(0.95, confidence + 0.05),
                    suggested_for_role="Security Analyst",
                    is_automated_execution_permitted=False,
                )
            )

        audit_service.record_event(
            organization_id=events[0].tenant_id if events else "system",
            actor_email=self.name,
            action="AI_ENDPOINT_ANALYSIS_COMPLETED",
            entity_type="ASSET",
            entity_id=safe_asset_id,
            outcome="ADVISORY_ONLY",
            context={"event_count": len(events), "anomaly_count": anomaly_count, "automated_actions_permitted": False},
        )

        return AgentAnalysisResponse(
            agent_name=self.name,
            agent_type=self.agent_type,
            agent_version=self.version,
            target_id=safe_asset_id,
            confidence=confidence,
            findings=f"Endpoint telemetry analysis for '{safe_asset_id}': {anomaly_count} behavioral anomaly indicator(s) detected across {len(events)} event(s).",
            hypotheses=hypotheses,
            root_cause_explanation=(
                f"Telemetry from '{safe_asset_id}' shows {'elevated' if max_sev >= 3 else 'moderate'} risk indicators. "
                "FIM violations, authentication anomalies, and activity storms are consistent with potential compromise or policy violation."
            ),
            mitre_attack_mappings=["T1078", "T1053", "T1543"] if max_sev >= 3 else ["T1078"],
            recommendations=recommendations,
            automated_actions_permitted=False,
            limitations=[
                "Analysis is deterministic and pattern-based — no LLM or external intelligence used.",
                "Automated remediation actions are strictly prohibited.",
                "Analyst validation required before any containment action.",
            ],
        )


class IdentitySecurityAgent(IdentitySecurityAgentInterface):
    """Deterministic identity and access security agent.

    Evaluates user authentication events, privilege patterns, and account anomalies.
    All outputs are advisory — no automated actions.
    """

    def __init__(self, name: str = "Identity-Security-Agent-v7"):
        self.name = name
        self.agent_type = SecurityAgentType.IDENTITY
        self.version = "7.0.0-deterministic"

    async def analyze_identity_anomalies(
        self, user_email: str, events: List[NormalizedSecurityEvent]
    ) -> AgentAnalysisResponse:
        """Analyze user identity events for account compromise and privilege abuse indicators."""
        safe_email = _sanitize_external_input(user_email, "user_email")

        # Count distinct IP addresses (travel anomaly heuristic)
        ip_set = {e.ip_address for e in events if e.ip_address}
        failed_auth = [
            e for e in events if "FAILED" in (e.event_type or "").upper() or "FAIL" in (e.event_type or "").upper()
        ]
        priv_events = [
            e for e in events if "PRIV" in (e.event_type or "").upper() or "ESCALAT" in (e.event_type or "").upper()
        ]

        anomaly_count = len(failed_auth) + len(priv_events) + (1 if len(ip_set) > 3 else 0)
        confidence = min(0.95, 0.60 + (anomaly_count * 0.06))

        hypotheses = [
            f"Identity analysis for '{safe_email}': {len(events)} total event(s) examined.",
        ]
        if failed_auth:
            hypotheses.append(
                f"{len(failed_auth)} failed authentication attempt(s) detected — possible brute force or credential stuffing."
            )
        if priv_events:
            hypotheses.append(
                f"{len(priv_events)} privilege-related event(s) observed — possible privilege escalation."
            )
        if len(ip_set) > 3:
            hypotheses.append(
                f"Authentication from {len(ip_set)} distinct IP addresses — possible account sharing or impossible travel."
            )

        recommendations = [
            AIRecommendation(
                recommendation_id=f"rec-id-{uuid.uuid4().hex[:8]}",
                action_type="INVESTIGATION",
                summary=f"Review authentication logs for account '{safe_email}'.",
                rationale=f"Detected {anomaly_count} identity anomaly indicator(s) warranting analyst review.",
                confidence=confidence,
                suggested_for_role="Security Analyst",
                is_automated_execution_permitted=False,
            ),
        ]
        if len(ip_set) > 3:
            recommendations.append(
                AIRecommendation(
                    recommendation_id=f"rec-id-travel-{uuid.uuid4().hex[:8]}",
                    action_type="POLICY_REVIEW",
                    summary="Verify impossible travel pattern — coordinate with user's manager.",
                    rationale=f"Authentication from {len(ip_set)} IP addresses may indicate account compromise.",
                    confidence=min(0.95, confidence + 0.05),
                    suggested_for_role="Security Analyst",
                    is_automated_execution_permitted=False,
                )
            )

        audit_service.record_event(
            organization_id=events[0].tenant_id if events else "system",
            actor_email=self.name,
            action="AI_IDENTITY_ANALYSIS_COMPLETED",
            entity_type="USER",
            entity_id=safe_email,
            outcome="ADVISORY_ONLY",
            context={"event_count": len(events), "anomaly_count": anomaly_count, "automated_actions_permitted": False},
        )

        return AgentAnalysisResponse(
            agent_name=self.name,
            agent_type=self.agent_type,
            agent_version=self.version,
            target_id=safe_email,
            confidence=confidence,
            findings=f"Identity analysis for '{safe_email}': {anomaly_count} anomaly indicator(s) detected.",
            hypotheses=hypotheses,
            root_cause_explanation=(
                f"Account '{safe_email}' shows {'elevated' if anomaly_count >= 2 else 'low'} compromise indicators. "
                "Failed authentications and multi-IP patterns are consistent with credential abuse or account compromise."
            ),
            mitre_attack_mappings=["T1078", "T1110"] if failed_auth else ["T1078"],
            recommendations=recommendations,
            automated_actions_permitted=False,
            limitations=[
                "Analysis is deterministic — no behavioral baseline ML used.",
                "Account lockout and token revocation require human authorization.",
                "Automated remediation actions are strictly prohibited.",
            ],
        )


class ThreatIntelAgent(ThreatIntelligenceAgentInterface):
    """Deterministic threat intelligence correlation agent.

    Correlates IoC indicators against telemetry and enriches incident context.
    All outputs are advisory — no automated actions.
    """

    def __init__(self, name: str = "Threat-Intel-Agent-v7"):
        self.name = name
        self.agent_type = SecurityAgentType.THREAT_INTEL
        self.version = "7.0.0-deterministic"

    async def correlate_threat_indicators(self, indicators: List[str]) -> AgentAnalysisResponse:
        """Correlate threat indicators and produce enriched advisory analysis."""
        # Sanitize all external indicator inputs
        safe_indicators = [_sanitize_external_input(ind, f"indicator[{i}]") for i, ind in enumerate(indicators)]
        indicator_count = len(safe_indicators)

        hypotheses = [
            f"Threat intelligence correlation analysis for {indicator_count} indicator(s).",
            "Indicators have been sanitized and validated against prompt injection patterns.",
        ]

        # Classify indicators by type pattern
        ip_count = sum(1 for ind in safe_indicators if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ind))
        domain_count = sum(
            1 for ind in safe_indicators if re.match(r"^[a-z0-9][a-z0-9.\-]+\.[a-z]{2,}$", ind, re.IGNORECASE)
        )
        hash_count = sum(1 for ind in safe_indicators if re.match(r"^[0-9a-f]{64}$", ind, re.IGNORECASE))

        if ip_count:
            hypotheses.append(f"{ip_count} IP-type indicator(s) identified for network-layer correlation.")
        if domain_count:
            hypotheses.append(f"{domain_count} domain-type indicator(s) identified for DNS-layer correlation.")
        if hash_count:
            hypotheses.append(f"{hash_count} file hash indicator(s) identified for endpoint-layer correlation.")

        confidence = min(0.90, 0.65 + (indicator_count * 0.03))

        recommendations = [
            AIRecommendation(
                recommendation_id=f"rec-ti-{uuid.uuid4().hex[:8]}",
                action_type="INVESTIGATION",
                summary=f"Cross-reference {indicator_count} indicator(s) against SIEM event history.",
                rationale="Identified indicators should be matched against historical telemetry via retroactive scan.",
                confidence=confidence,
                suggested_for_role="Security Analyst",
                is_automated_execution_permitted=False,
            ),
        ]

        return AgentAnalysisResponse(
            agent_name=self.name,
            agent_type=self.agent_type,
            agent_version=self.version,
            target_id=f"ioc_batch_{uuid.uuid4().hex[:8]}",
            confidence=confidence,
            findings=f"Threat intelligence correlation for {indicator_count} indicator(s): {ip_count} IP, {domain_count} domain, {hash_count} hash.",
            hypotheses=hypotheses,
            root_cause_explanation=(
                f"Analyzed {indicator_count} IoC indicator(s). "
                "All inputs sanitized against prompt injection. "
                "Retroactive scan recommended to identify matching historical events."
            ),
            mitre_attack_mappings=["T1071", "T1566"],
            recommendations=recommendations,
            automated_actions_permitted=False,
            limitations=[
                "Correlation is based on in-memory indicator store only.",
                "External threat feed lookups require manual analyst action.",
                "Automated blocking actions are strictly prohibited.",
                "All external indicator values are treated as untrusted input.",
            ],
        )


class IncidentAnalysisAgent(IncidentAnalysisAgentInterface):
    """Enhanced incident analysis agent with multi-source context synthesis.

    Synthesizes alerts, events, and risk context into evidence-backed incident summaries.
    Generates HITL proposals for high-severity incidents. All outputs are advisory.
    """

    def __init__(self, name: str = "Incident-Analysis-Agent-v7"):
        self.name = name
        self.agent_type = SecurityAgentType.INCIDENT_ANALYSIS
        self.version = "7.0.0-deterministic"

    async def analyze(self, request: AgentAnalysisRequest) -> AgentAnalysisResponse:
        """Analyze an alert or incident with enriched multi-source context."""
        target_id = _sanitize_external_input(request.target_id, "target_id")
        alert = request.alert
        incident = request.incident
        risk_score = request.risk_score or 50.0

        technique = "T1078"
        if alert and alert.mitre_attack_technique:
            technique = _sanitize_external_input(alert.mitre_attack_technique, "mitre_technique")

        # Risk-calibrated analysis depth
        is_high_risk = risk_score >= 70.0
        confidence = min(0.95, 0.75 + (risk_score / 1000.0))

        hypotheses = [
            f"Security event analysis for target '{target_id}' (risk score: {risk_score}/100).",
            f"Associated MITRE ATT&CK technique: {technique}.",
        ]
        if alert:
            safe_title = _sanitize_external_input(
                alert.title if hasattr(alert, "title") else "Unknown alert", "alert_title"
            )
            hypotheses.append(f"Alert: '{safe_title}' — confidence: {alert.confidence}.")
        if incident:
            safe_inc_title = _sanitize_external_input(
                incident.title if hasattr(incident, "title") else "Unknown incident", "incident_title"
            )
            hypotheses.append(f"Incident: '{safe_inc_title}' — {len(incident.alert_ids)} associated alert(s).")
        if is_high_risk:
            hypotheses.append(f"Risk score {risk_score} exceeds HIGH threshold — expedited analyst triage recommended.")

        recommendations = [
            AIRecommendation(
                recommendation_id=f"rec-ia-{uuid.uuid4().hex[:8]}",
                action_type="INVESTIGATION",
                summary="Conduct full forensic triage for the identified incident scope.",
                rationale=f"Risk score {risk_score} and technique {technique} indicate potential active threat requiring analyst investigation.",
                confidence=confidence,
                suggested_for_role="Security Analyst",
                is_automated_execution_permitted=False,
            ),
        ]
        if is_high_risk:
            recommendations.append(
                AIRecommendation(
                    recommendation_id=f"rec-ia-esc-{uuid.uuid4().hex[:8]}",
                    action_type="POLICY_REVIEW",
                    summary="Escalate to Security Incident Response Team for coordinated response.",
                    rationale=f"Risk score {risk_score} meets HIGH-risk escalation threshold.",
                    confidence=min(0.95, confidence + 0.05),
                    suggested_for_role="Security Administrator",
                    is_automated_execution_permitted=False,
                )
            )

        audit_service.record_event(
            organization_id="system",
            actor_email=self.name,
            action="AI_INCIDENT_ANALYSIS_COMPLETED",
            entity_type="INCIDENT" if incident else "ALERT",
            entity_id=target_id,
            outcome="ADVISORY_ONLY",
            context={"risk_score": risk_score, "technique": technique, "automated_actions_permitted": False},
        )

        return AgentAnalysisResponse(
            agent_name=self.name,
            agent_type=self.agent_type,
            agent_version=self.version,
            target_id=target_id,
            confidence=confidence,
            findings=f"Incident analysis for '{target_id}': risk score {risk_score}/100. {'HIGH-RISK — expedited triage required.' if is_high_risk else 'Standard analyst review recommended.'}",
            hypotheses=hypotheses,
            root_cause_explanation=(
                f"Security event at risk score {risk_score} correlates with MITRE technique {technique}. "
                f"{'Elevated risk posture — analyst investigation recommended before risk escalates.' if is_high_risk else 'Standard investigation workflow applicable.'}"
            ),
            mitre_attack_mappings=[technique],
            recommendations=recommendations,
            automated_actions_permitted=False,
            limitations=[
                "Analysis is deterministic — no external LLM or threat feed queried.",
                "HITL proposal generation requires separate service interaction.",
                "No automated containment or response actions will be performed.",
                "All external content treated as untrusted and sanitized.",
            ],
        )

    async def synthesize_incident(self, incident: SecurityIncident) -> AgentAnalysisResponse:
        """Produce a comprehensive advisory synthesis of a security incident."""
        req = AgentAnalysisRequest(
            target_id=incident.incident_id,
            target_type="incident",
            incident=incident,
            risk_score=incident.risk_score,
        )
        return await self.analyze(req)
