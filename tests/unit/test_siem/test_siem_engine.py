"""
Unit tests for AEGIS ONE SIEM & Threat Detection Engine (Phase 6).

Covers:
- NormalizedSecurityEvent creation, secret sanitization, and timestamp normalization.
- Detection Rules RULE-001 through RULE-007 evaluation.
- Explainable Risk Scoring Engine formula, weights, frequency factors, and explanations.
- Event Correlation Engine, Security Context Graph nodes/edges, and Incident grouping.
- AI Multi-Agent interface protocols and baseline deterministic agent.
"""

import pytest
from datetime import datetime, timezone, timedelta
from backend.app.models.siem import (
    NormalizedSecurityEvent,
    EventCategory,
    EventSeverity,
    DetectionRuleDefinition,
    DetectionAlert,
    SecurityIncident,
    SecurityContextGraph,
    RiskExplanation,
)
from backend.app.services.detection_rules import (
    ThreatDetectionEngine,
    Rule001BruteForceLogin,
    Rule002SuspiciousAuthPattern,
    Rule003PrivilegeEscalation,
    Rule004FileIntegrityViolation,
    Rule005UnusualEndpointActivityStorm,
    Rule006CompoundThreatChain,
    Rule007AccountCompromiseIndicator,
)
from backend.app.services.risk_scoring import RiskScoringEngine
from backend.app.services.correlation_engine import EventCorrelationEngine
from backend.app.services.ai_interfaces import (
    AgentAnalysisRequest,
    AgentAnalysisResponse,
    SecurityAgentType,
    DeterministicBaselineAgent,
)


# -----------------------------------------------------------------------------
# 1. NormalizedSecurityEvent & Secret Sanitization Tests
# -----------------------------------------------------------------------------

def test_normalized_event_creation_and_defaults():
    now = datetime.now(timezone.utc)
    event = NormalizedSecurityEvent(
        source="sensor_agent",
        category=EventCategory.ENDPOINT_FIM,
        event_type="file_modified",
        severity=EventSeverity.MEDIUM,
        asset_id="WIN-SRV-01",
        user_id="SYSTEM",
        details={"path": "C:\\Windows\\System32\\drivers\\etc\\hosts"},
    )
    assert event.event_id.startswith("evt_")
    assert event.correlation_id.startswith("corr_")
    assert event.timestamp is not None
    assert event.asset_id == "WIN-SRV-01"
    assert event.user_id == "SYSTEM"
    assert event.details["path"] == "C:\\Windows\\System32\\drivers\\etc\\hosts"


def test_normalized_event_secret_sanitization():
    event = NormalizedSecurityEvent(
        source="auth_service",
        category=EventCategory.IAM_AUTH,
        event_type="user_login_failed",
        severity=EventSeverity.LOW,
        details={
            "username": "admin",
            "password": "SuperSecretPassword123!",
            "api_key": "ak_live_abcdef1234567890",
            "access_token": "eyJhbGciOi...",
            "nested": {
                "secret": "confidential_value",
                "normal": "safe_value"
            }
        }
    )
    assert event.details["password"] == "[REDACTED_SECRET]"
    assert event.details["api_key"] == "[REDACTED_SECRET]"
    assert event.details["access_token"] == "[REDACTED_SECRET]"
    assert event.details["nested"]["secret"] == "[REDACTED_SECRET]"
    assert event.details["nested"]["normal"] == "safe_value"
    assert event.details["username"] == "admin"


def test_normalized_event_naive_timestamp_normalized_to_utc():
    naive_dt = datetime(2026, 11, 22, 12, 0, 0)
    event = NormalizedSecurityEvent(
        source="manual",
        category=EventCategory.SYSTEM,
        event_type="test",
        severity=EventSeverity.INFORMATIONAL,
        timestamp=naive_dt,
    )
    assert event.timestamp.tzinfo is not None
    assert event.timestamp.tzinfo == timezone.utc


# -----------------------------------------------------------------------------
# 2. Threat Detection Engine & Detection Rules (RULE-001 - RULE-007)
# -----------------------------------------------------------------------------

@pytest.fixture
def detection_engine():
    return ThreatDetectionEngine()


def test_rule_001_brute_force_logins(detection_engine):
    rule = Rule001BruteForceLogin()
    now = datetime.now(timezone.utc)
    
    # 4 failed logins -> should not fire
    events = [
        NormalizedSecurityEvent(
            source="iam",
            category=EventCategory.IAM_AUTH,
            event_type="user_login_failed",
            severity=EventSeverity.LOW,
            user_id="victim_user",
            ip_address="192.168.1.50",
            timestamp=now - timedelta(seconds=i * 20),
        )
        for i in range(4)
    ]
    alerts = rule.evaluate(events)
    assert len(alerts) == 0

    # 5th failed login within 5m window -> fires alert
    events.append(
        NormalizedSecurityEvent(
            source="iam",
            category=EventCategory.IAM_AUTH,
            event_type="user_login_failed",
            severity=EventSeverity.LOW,
            user_id="victim_user",
            ip_address="192.168.1.50",
            timestamp=now,
        )
    )
    alerts = rule.evaluate(events)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "RULE-001"
    assert alerts[0].severity == EventSeverity.HIGH
    assert alerts[0].confidence == 0.95
    assert len(alerts[0].evidence_event_ids) == 5
    assert "victim_user" in alerts[0].title


def test_rule_002_suspicious_auth_pattern_post_lockout(detection_engine):
    rule = Rule002SuspiciousAuthPattern()
    now = datetime.now(timezone.utc)
    
    events = [
        NormalizedSecurityEvent(
            source="iam",
            category=EventCategory.IAM_AUTH,
            event_type="user_locked_out",
            severity=EventSeverity.MEDIUM,
            user_id="jdoe",
            ip_address="10.0.0.1",
            timestamp=now - timedelta(minutes=5),
        ),
        NormalizedSecurityEvent(
            source="iam",
            category=EventCategory.IAM_AUTH,
            event_type="user_login_success",
            severity=EventSeverity.INFORMATIONAL,
            user_id="jdoe",
            ip_address="198.51.100.99",
            timestamp=now - timedelta(minutes=2),
        )
    ]
    alerts = rule.evaluate(events)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "RULE-002"
    assert alerts[0].severity == EventSeverity.HIGH
    assert "jdoe" in alerts[0].description


def test_rule_003_privilege_escalation(detection_engine):
    rule = Rule003PrivilegeEscalation()
    now = datetime.now(timezone.utc)
    
    events = [
        NormalizedSecurityEvent(
            source="iam",
            category=EventCategory.IAM_PRIVILEGE,
            event_type="role_assigned",
            severity=EventSeverity.MEDIUM,
            user_id="unprivileged_user",
            details={"role": "PlatformAdmin", "actor_id": "attacker"},
            timestamp=now,
        )
    ]
    alerts = rule.evaluate(events)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "RULE-003"
    assert alerts[0].severity == EventSeverity.CRITICAL
    assert alerts[0].confidence == 0.90


def test_rule_004_file_integrity_violation(detection_engine):
    rule = Rule004FileIntegrityViolation()
    now = datetime.now(timezone.utc)
    
    # Tampering event
    events = [
        NormalizedSecurityEvent(
            source="sensor_agent",
            category=EventCategory.ENDPOINT_FIM,
            event_type="baseline_tampering_detected",
            severity=EventSeverity.CRITICAL,
            asset_id="WIN-SRV-DB01",
            details={"path": "C:\\Program Files\\Aegis\\baseline.json"},
            timestamp=now,
        )
    ]
    alerts = rule.evaluate(events)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "RULE-004"
    assert alerts[0].severity == EventSeverity.CRITICAL
    assert alerts[0].confidence == 0.98

    # System critical binary modification
    events_sys = [
        NormalizedSecurityEvent(
            source="sensor_agent",
            category=EventCategory.ENDPOINT_FIM,
            event_type="file_modified",
            severity=EventSeverity.HIGH,
            asset_id="WIN-SRV-APP01",
            details={"path": "C:\\Windows\\System32\\cmd.exe"},
            timestamp=now,
        )
    ]
    alerts_sys = rule.evaluate(events_sys)
    assert len(alerts_sys) == 1
    assert alerts_sys[0].rule_id == "RULE-004"
    assert alerts_sys[0].severity == EventSeverity.HIGH


def test_rule_005_unusual_endpoint_activity_storm(detection_engine):
    rule = Rule005UnusualEndpointActivityStorm()
    now = datetime.now(timezone.utc)
    
    # 5 file changes on the same asset within 60s
    events = [
        NormalizedSecurityEvent(
            source="sensor_agent",
            category=EventCategory.ENDPOINT_FIM,
            event_type="file_created",
            severity=EventSeverity.LOW,
            asset_id="WS-DESKTOP-99",
            details={"path": f"C:\\Users\\User\\Documents\\file_{i}.docx"},
            timestamp=now - timedelta(seconds=i * 5),
        )
        for i in range(5)
    ]
    alerts = rule.evaluate(events)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "RULE-005"
    assert alerts[0].severity == EventSeverity.HIGH
    assert alerts[0].confidence == 0.85
    assert len(alerts[0].evidence_event_ids) == 5


def test_rule_006_compound_threat_chain(detection_engine):
    rule = Rule006CompoundThreatChain()
    now = datetime.now(timezone.utc)
    
    # Auth failure + FIM file modification on same asset/user
    events = [
        NormalizedSecurityEvent(
            source="iam",
            category=EventCategory.IAM_AUTH,
            event_type="user_login_failed",
            severity=EventSeverity.LOW,
            asset_id="SERVER-ALPHA",
            user_id="target_admin",
            timestamp=now - timedelta(minutes=5),
        ),
        NormalizedSecurityEvent(
            source="sensor_agent",
            category=EventCategory.ENDPOINT_FIM,
            event_type="file_modified",
            severity=EventSeverity.MEDIUM,
            asset_id="SERVER-ALPHA",
            user_id="target_admin",
            details={"path": "C:\\inetpub\\wwwroot\\web.config"},
            timestamp=now - timedelta(minutes=2),
        )
    ]
    alerts = rule.evaluate(events)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "RULE-006"
    assert alerts[0].severity == EventSeverity.CRITICAL
    assert alerts[0].confidence == 0.95
    assert "Compound Multi-Stage Threat Chain" in alerts[0].title


def test_rule_007_account_compromise_token_reuse(detection_engine):
    rule = Rule007AccountCompromiseIndicator()
    now = datetime.now(timezone.utc)
    
    events = [
        NormalizedSecurityEvent(
            source="iam",
            category=EventCategory.IAM_AUTH,
            event_type="refresh_token_reused",
            severity=EventSeverity.CRITICAL,
            user_id="compromised_user@aegis.corp",
            ip_address="203.0.113.42",
            timestamp=now,
        )
    ]
    alerts = rule.evaluate(events)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "RULE-007"
    assert alerts[0].severity == EventSeverity.CRITICAL
    assert alerts[0].confidence == 0.99


def test_threat_detection_engine_dispatch(detection_engine):
    now = datetime.now(timezone.utc)
    event = NormalizedSecurityEvent(
        source="iam",
        category=EventCategory.IAM_PRIVILEGE,
        event_type="role_assigned",
        severity=EventSeverity.MEDIUM,
        user_id="analyst",
        details={"role": "PlatformAdmin"},
        timestamp=now,
    )
    alerts = detection_engine.evaluate_events([event])
    assert len(alerts) == 1
    assert alerts[0].rule_id == "RULE-003"


# -----------------------------------------------------------------------------
# 3. Explainable Risk Scoring Engine Tests
# -----------------------------------------------------------------------------

def test_risk_scoring_engine_calculation():
    engine = RiskScoringEngine()
    
    # Critical alert, 0.95 confidence, asset weight 1.5, 3 occurrences, correlation boost
    alert = DetectionAlert(
        rule_id="RULE-004",
        title="Baseline Tampering",
        description="FIM Baseline modification",
        severity=EventSeverity.CRITICAL,
        confidence=0.95,
        asset_id="SRV-PROD-DB01",
        evidence_event_ids=["evt_1", "evt_2", "evt_3"],
    )
    explanation = engine.calculate_risk_score(
        alert=alert,
        asset_importance=1.5,
        event_frequency=3,
        correlation_evidence_count=2,
    )
    assert isinstance(explanation, RiskExplanation)
    assert explanation.base_severity_score == 100.0
    assert explanation.confidence_multiplier == 0.95
    assert explanation.asset_importance_weight == 1.5
    assert explanation.event_frequency_factor == 1.2
    assert explanation.correlation_boost == 10.0
    # Expected: min(100.0, (100 * 0.95 * 1.5 * 1.2) + 10.0) = min(100.0, 171.0 + 10.0) = 100.0
    assert explanation.final_score == 100.0
    assert "Risk calculation:" in explanation.formula_breakdown


def test_risk_scoring_engine_low_severity():
    engine = RiskScoringEngine()
    alert = DetectionAlert(
        rule_id="RULE-TEST",
        title="Test Low Alert",
        description="Testing low scoring",
        severity=EventSeverity.LOW,
        confidence=0.8,
        asset_id="WS-10",
        evidence_event_ids=["evt_0"],
    )
    explanation = engine.calculate_risk_score(
        alert=alert,
        asset_importance=1.0,
        event_frequency=1,
        correlation_evidence_count=0,
    )
    # Base for LOW is 25.0 * 0.8 * 1.0 * 1.0 + 0 = 20.0
    assert explanation.base_severity_score == 25.0
    assert explanation.final_score == 20.0


# -----------------------------------------------------------------------------
# 4. Correlation Engine & Security Context Graph Tests
# -----------------------------------------------------------------------------

def test_correlation_engine_graph_and_incidents():
    engine = EventCorrelationEngine()
    now = datetime.now(timezone.utc)

    # Create 2 related alerts sharing user_id and asset_id
    alert1 = DetectionAlert(
        rule_id="RULE-001",
        title="Brute Force Attempt",
        description="5 failed logins",
        severity=EventSeverity.HIGH,
        confidence=0.95,
        user_id="victim_user",
        asset_id="SRV-WEB-01",
        evidence_event_ids=["evt_1", "evt_2"],
        timestamp=now - timedelta(minutes=3),
    )
    alert2 = DetectionAlert(
        rule_id="RULE-004",
        title="FIM Integrity Violation",
        description="web.config altered",
        severity=EventSeverity.HIGH,
        confidence=0.90,
        user_id="victim_user",
        asset_id="SRV-WEB-01",
        evidence_event_ids=["evt_3"],
        timestamp=now - timedelta(minutes=1),
    )

    engine.add_alert(alert1)
    engine.add_alert(alert2)

    graph = engine.get_security_context_graph()
    assert len(graph.nodes) > 0
    assert len(graph.edges) > 0

    # Ensure nodes exist for alerts, asset, and user
    node_ids = {n.id for n in graph.nodes}
    assert f"alert_{alert1.alert_id}" in node_ids
    assert f"alert_{alert2.alert_id}" in node_ids
    assert "asset_SRV-WEB-01" in node_ids
    assert "user_victim_user" in node_ids

    # Group into incidents
    incidents = engine.correlate_incidents()
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc.asset_id == "SRV-WEB-01"
    assert inc.user_id == "victim_user"
    assert len(inc.alert_ids) == 2
    assert inc.event_count == 3
    assert inc.risk_score > 0.0
    assert inc.explanation is not None


# -----------------------------------------------------------------------------
# 5. AI Multi-Agent Interfaces Tests (Future Agent Contract)
# -----------------------------------------------------------------------------

def test_deterministic_baseline_agent():
    agent = DeterministicBaselineAgent()
    assert agent.agent_type == SecurityAgentType.INCIDENT_ANALYSIS

    alert = DetectionAlert(
        rule_id="RULE-006",
        title="Compound Multi-Stage Threat Chain",
        description="Auth failure followed by FIM modification",
        severity=EventSeverity.CRITICAL,
        confidence=0.95,
        asset_id="SRV-DB01",
        user_id="admin",
        evidence_event_ids=["evt_10", "evt_11"],
    )

    request = AgentAnalysisRequest(
        target_id=alert.alert_id,
        target_type="alert",
        alert=alert,
        risk_score=95.0,
    )

    response = agent.analyze(request)
    assert isinstance(response, AgentAnalysisResponse)
    assert response.agent_type == SecurityAgentType.INCIDENT_ANALYSIS
    assert response.confidence == 0.90
    assert len(response.recommendations) > 0
    assert "recommended actions" in response.findings.lower() or "threat" in response.findings.lower()
    # Ensure purely advisory / explainable
    assert response.automated_actions_permitted is False
