"""AEGIS ONE Phase 6 — Multi-Agent AI System Interface Specifications.

Prepares extensible, modular interface contracts for future Multi-Agent AI integration:
- EndpointSecurityAgentInterface
- IdentitySecurityAgentInterface
- NetworkSecurityAgentInterface
- ThreatIntelligenceAgentInterface
- IncidentAnalysisAgentInterface

SAFETY AND ETHICAL CONTROLS:
- AI interfaces provide explainable analytical assessments and hypotheses ONLY.
- AI is strictly prohibited from executing defensive, destructive, or remediative actions directly.
- All AI suggestions must be presented with explainable rationale for human verification.
"""

from abc import ABC, abstractmethod
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field

from backend.app.models.siem import DetectionAlert, NormalizedSecurityEvent, SecurityIncident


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
        default=False,
        description="Strictly False. Autonomous execution is forbidden."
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
        default=False,
        description="Strictly False. Autonomous execution is forbidden."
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
    async def correlate_threat_indicators(
        self, indicators: List[str]
    ) -> AgentAnalysisResponse:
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

    def analyze(self, request: AgentAnalysisRequest) -> AgentAnalysisResponse:
        """Analyze an alert or incident deterministically (compatible with sync or async callers)."""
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

    async def synthesize_incident(self, incident: SecurityIncident) -> AgentAnalysisResponse:
        req = AgentAnalysisRequest(
            target_id=incident.incident_id,
            target_type="incident",
            incident=incident,
            risk_score=incident.risk_score,
        )
        return await self.analyze(req)


BaselineIncidentAnalysisAgent = DeterministicBaselineAgent
