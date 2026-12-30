"""AEGIS ONE Phase 6 — Modular Threat Detection Rules Engine.

Implements versioned, explainable, testable detection rules across identity and endpoint domains:
- RULE-001: Repeated Failed Logins (Brute-Force / Credential Stuffing)
- RULE-002: Suspicious Authentication Patterns (Post-lockout success / anomalies)
- RULE-003: Unexpected Privilege Escalation (Administrative role assignment)
- RULE-004: Endpoint File Integrity Violation (FIM baseline tampering / mismatch)
- RULE-005: Unusual Endpoint Activity Storm (Rapid mass file alteration burst)
- RULE-006: Compound Multi-Stage Attack Chain (Auth failure linked to FIM violation)
- RULE-007: Account Compromise Indicator (Refresh token family reuse)

Every rule is strictly explainable, deterministic, and maps to MITRE ATT&CK techniques.
"""

from abc import ABC, abstractmethod
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from backend.app.models.siem import (
    DetectionAlert,
    EventCategory,
    EventSeverity,
    NormalizedSecurityEvent,
)


class BaseDetectionRule(ABC):
    """Abstract base class for all AEGIS ONE threat detection rules."""

    def __init__(
        self,
        rule_id: str,
        name: str,
        description: str,
        version: str,
        category: EventCategory,
        severity: EventSeverity,
        confidence: float,
        mitre_attack_technique: Optional[str] = None,
        enabled: bool = True,
    ):
        self.rule_id = rule_id
        self.name = name
        self.description = description
        self.version = version
        self.category = category
        self.severity = severity
        self.confidence = confidence
        self.mitre_attack_technique = mitre_attack_technique
        self.enabled = enabled

    @abstractmethod
    def evaluate(
        self, events: List[NormalizedSecurityEvent], context: Optional[Dict[str, Any]] = None
    ) -> List[DetectionAlert]:
        """Evaluate a window of normalized security events and return triggered alerts."""
        pass

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "description": self.description,
            "version": self.version,
            "category": self.category.value,
            "severity": self.severity.value,
            "confidence": self.confidence,
            "mitre_attack_technique": self.mitre_attack_technique,
            "enabled": self.enabled,
        }


def _get_dt(ts: Any) -> datetime:
    if isinstance(ts, datetime):
        return ts
    dt = datetime.fromisoformat(str(ts))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


# ==============================================================================
# RULE-001: Brute Force Authentication (MITRE T1110)
# ==============================================================================
class Rule001BruteForceLogin(BaseDetectionRule):
    """Detects repeated failed authentication attempts against a user or IP."""

    def __init__(self, threshold: int = 5, window_seconds: int = 300, enabled: bool = True):
        super().__init__(
            rule_id="RULE-001",
            name="Brute Force Authentication Attempt",
            description=f"Detects {threshold} or more failed login attempts within {window_seconds}s.",
            version="1.0.0",
            category=EventCategory.AUTHENTICATION,
            severity=EventSeverity.HIGH,
            confidence=0.95,
            mitre_attack_technique="T1110",
            enabled=enabled,
        )
        self.threshold = threshold
        self.window_seconds = window_seconds

    def evaluate(
        self, events: List[NormalizedSecurityEvent], context: Optional[Dict[str, Any]] = None
    ) -> List[DetectionAlert]:
        if not self.enabled:
            return []

        alerts: List[DetectionAlert] = []
        # Group by (tenant_id, target) to enforce strict tenant isolation
        failed_by_target: Dict[tuple, List[NormalizedSecurityEvent]] = defaultdict(list)

        for event in events:
            if event.category == EventCategory.AUTHENTICATION and "FAIL" in event.event_type.upper():
                target_key = event.user_id or event.user_email or event.ip_address or "unknown"
                failed_by_target[(event.tenant_id, target_key)].append(event)

        for (tenant_id, target), target_events in failed_by_target.items():
            if len(target_events) >= self.threshold:
                target_events.sort(key=lambda e: _get_dt(e.timestamp))
                earliest = _get_dt(target_events[0].timestamp)
                latest = _get_dt(target_events[-1].timestamp)
                duration = (latest - earliest).total_seconds()

                if duration <= self.window_seconds:
                    alerts.append(
                        DetectionAlert(
                            rule_id=self.rule_id,
                            rule_name=self.name,
                            rule_version=self.version,
                            category=self.category,
                            severity=self.severity,
                            confidence=self.confidence,
                            title=f"Brute Force Detected Against {target}",
                            description=(
                                f"Observed {len(target_events)} consecutive failed logins for '{target}' "
                                f"within {int(duration)} seconds (threshold: {self.threshold})."
                            ),
                            tenant_id=tenant_id,
                            asset_id=target_events[-1].asset_id,
                            user_id=target_events[-1].user_id,
                            user_email=target_events[-1].user_email,
                            ip_address=target_events[-1].ip_address,
                            mitre_attack_technique=self.mitre_attack_technique,
                            evidence_event_ids=[e.event_id for e in target_events],
                            evidence_details={
                                "failed_count": len(target_events),
                                "time_window_seconds": duration,
                                "target": target,
                            },
                            recommendations=[
                                "Review account lockout status for target user.",
                                "Examine origin IP address reputation in threat intelligence.",
                                "Verify whether MFA challenge was prompted or bypassed.",
                            ],
                        )
                    )
        return alerts


BruteForceAuthenticationRule = Rule001BruteForceLogin


# ==============================================================================
# RULE-002: Suspicious Authentication Pattern (MITRE T1078)
# ==============================================================================
class Rule002SuspiciousAuthPattern(BaseDetectionRule):
    """Detects suspicious login anomalies, such as logins following lockouts."""

    def __init__(self, enabled: bool = True):
        super().__init__(
            rule_id="RULE-002",
            name="Suspicious Authentication Anomaly",
            description="Detects anomalous authentication patterns including post-lockout activity.",
            version="1.0.0",
            category=EventCategory.AUTHENTICATION,
            severity=EventSeverity.HIGH,
            confidence=0.80,
            mitre_attack_technique="T1078",
            enabled=enabled,
        )

    def evaluate(
        self, events: List[NormalizedSecurityEvent], context: Optional[Dict[str, Any]] = None
    ) -> List[DetectionAlert]:
        if not self.enabled:
            return []

        alerts: List[DetectionAlert] = []
        # Group by tenant_id
        lockouts: Dict[tuple, NormalizedSecurityEvent] = {}
        for event in events:
            if "LOCKED" in event.event_type.upper() or "LOCKOUT" in event.event_type.upper():
                target = event.user_id or event.user_email or "unknown"
                lockouts[(event.tenant_id, target)] = event

        for event in events:
            if event.category == EventCategory.AUTHENTICATION and "SUCCESS" in event.event_type.upper():
                target = event.user_id or event.user_email or "unknown"
                key = (event.tenant_id, target)
                if key in lockouts:
                    lockout_ev = lockouts[key]
                    alerts.append(
                        DetectionAlert(
                            rule_id=self.rule_id,
                            rule_name=self.name,
                            rule_version=self.version,
                            category=self.category,
                            severity=self.severity,
                            confidence=self.confidence,
                            title=f"Suspicious Successful Login Post-Lockout for {target}",
                            description=(
                                f"Account '{target}' successfully authenticated shortly after a lockout event. "
                                f"May indicate credential exhaustion or credential stuffing success."
                            ),
                            tenant_id=event.tenant_id,
                            asset_id=event.asset_id,
                            user_id=event.user_id,
                            user_email=event.user_email,
                            ip_address=event.ip_address,
                            mitre_attack_technique=self.mitre_attack_technique,
                            evidence_event_ids=[lockout_ev.event_id, event.event_id],
                            evidence_details={
                                "lockout_event_id": lockout_ev.event_id,
                                "success_event_id": event.event_id,
                                "user": target,
                            },
                            recommendations=[
                                "Confirm whether the legitimate account owner completed the authentication.",
                                "Inspect user session token activity for abnormal geographic locations.",
                            ],
                        )
                    )
        return alerts


SuspiciousAuthenticationPatternRule = Rule002SuspiciousAuthPattern


# ==============================================================================
# RULE-003: Unexpected Privilege Escalation (MITRE T1098)
# ==============================================================================
class Rule003PrivilegeEscalation(BaseDetectionRule):
    """Detects elevation of user account to high-privileged administrative roles."""

    CRITICAL_ROLES = {"Platform Owner", "Security Administrator", "PlatformAdmin", "Admin"}

    def __init__(self, enabled: bool = True):
        super().__init__(
            rule_id="RULE-003",
            name="Privilege Escalation Detected",
            description="Detects assignment of high-privilege roles to user accounts.",
            version="1.0.0",
            category=EventCategory.PRIVILEGE,
            severity=EventSeverity.CRITICAL,
            confidence=0.90,
            mitre_attack_technique="T1098",
            enabled=enabled,
        )

    def evaluate(
        self, events: List[NormalizedSecurityEvent], context: Optional[Dict[str, Any]] = None
    ) -> List[DetectionAlert]:
        if not self.enabled:
            return []

        alerts: List[DetectionAlert] = []
        for event in events:
            # Check details
            roles = event.details.get("roles", [])
            single_role = event.details.get("role")
            if single_role:
                roles = [single_role] if not roles else roles + [single_role]

            elevated = [r for r in roles if any(crit.lower() in str(r).lower() for crit in self.CRITICAL_ROLES)]
            is_priv_event = (
                event.category == EventCategory.PRIVILEGE
                or "PRIVILEGE" in event.event_type.upper()
                or "ROLE_ASSIGNED" in event.event_type.upper()
            )

            if elevated or is_priv_event:
                target = event.user_id or event.user_email or "unknown"
                role_label = elevated or roles or ["ElevatedPrivilege"]
                alerts.append(
                    DetectionAlert(
                        rule_id=self.rule_id,
                        rule_name=self.name,
                        rule_version=self.version,
                        category=self.category,
                        severity=self.severity,
                        confidence=self.confidence,
                        title=f"Elevated Administrative Role Assigned to {target}",
                        description=(
                            f"Account '{target}' was granted administrative role(s): {role_label}. "
                            f"Requires strict authorization verification."
                        ),
                        tenant_id=event.tenant_id,
                        asset_id=event.asset_id,
                        user_id=event.user_id,
                        user_email=event.user_email,
                        mitre_attack_technique=self.mitre_attack_technique,
                        evidence_event_ids=[event.event_id],
                        evidence_details={"assigned_roles": role_label, "target": target},
                        recommendations=[
                            "Verify change management ticket for administrative privilege grant.",
                            "Confirm approval from designated Platform Owner.",
                        ],
                    )
                )
        return alerts


UnexpectedPrivilegeEscalationRule = Rule003PrivilegeEscalation


# ==============================================================================
# RULE-004: Endpoint File Integrity Violation (MITRE T1565.001)
# ==============================================================================
class Rule004FileIntegrityViolation(BaseDetectionRule):
    """Detects unauthorized file tampering, baseline hash mismatches, and baseline tampering."""

    def __init__(self, enabled: bool = True):
        super().__init__(
            rule_id="RULE-004",
            name="Endpoint File Integrity Violation",
            description="Detects unauthorized modifications of baselined files or baseline file tampering.",
            version="1.0.0",
            category=EventCategory.ENDPOINT_FIM,
            severity=EventSeverity.HIGH,
            confidence=0.98,
            mitre_attack_technique="T1565.001",
            enabled=enabled,
        )

    def evaluate(
        self, events: List[NormalizedSecurityEvent], context: Optional[Dict[str, Any]] = None
    ) -> List[DetectionAlert]:
        if not self.enabled:
            return []

        alerts: List[DetectionAlert] = []
        for event in events:
            ev_type_upper = event.event_type.upper()
            file_path = str(event.details.get("path") or event.details.get("file_path") or "")
            is_tamper = "TAMPER" in ev_type_upper
            is_integrity_violation = "INTEGRITY_VIOLATION" in ev_type_upper
            is_critical_file = any(
                crit in file_path.lower() for crit in ("cmd.exe", "powershell.exe", "baseline.json", "system32")
            )
            is_high_fim = event.category == EventCategory.ENDPOINT_FIM and (
                event.severity in (EventSeverity.HIGH, EventSeverity.CRITICAL) or is_critical_file
            )

            if is_tamper or is_integrity_violation or is_high_fim:
                alert_severity = (
                    EventSeverity.CRITICAL
                    if (is_tamper or event.severity == EventSeverity.CRITICAL)
                    else EventSeverity.HIGH
                )
                path_label = file_path or "unknown_path"
                alerts.append(
                    DetectionAlert(
                        rule_id=self.rule_id,
                        rule_name=self.name,
                        rule_version=self.version,
                        category=self.category,
                        severity=alert_severity,
                        confidence=self.confidence,
                        title=f"File Integrity Violation on {path_label}",
                        description=(
                            f"Cryptographic hash mismatch or baseline integrity violation detected on {path_label} "
                            f"(Asset: {event.asset_id or 'unknown'})."
                        ),
                        tenant_id=event.tenant_id,
                        asset_id=event.asset_id,
                        mitre_attack_technique=self.mitre_attack_technique,
                        evidence_event_ids=[event.event_id],
                        evidence_details={
                            "file_path": path_label,
                            "sha256_after": event.details.get("sha256_after"),
                            "sha256_baseline": event.details.get("sha256_baseline"),
                        },
                        recommendations=[
                            "Inspect the modified file to determine if authorized deployment occurred.",
                            "Compare file hash with software vendor manifest or approved release.",
                            "Collect process execution telemetry corresponding to modification timestamp.",
                        ],
                    )
                )
        return alerts


EndpointFileIntegrityViolationRule = Rule004FileIntegrityViolation


# ==============================================================================
# RULE-005: Unusual Endpoint Activity Storm (MITRE T1485)
# ==============================================================================
class Rule005UnusualEndpointActivityStorm(BaseDetectionRule):
    """Detects rapid mass file modifications/deletions on an endpoint (ransomware/destruction indicator)."""

    def __init__(self, threshold: int = 5, window_seconds: int = 60, enabled: bool = True):
        super().__init__(
            rule_id="RULE-005",
            name="Unusual Endpoint Activity Storm",
            description=f"Detects rapid mass file changes ({threshold}+ in {window_seconds}s) on a single endpoint.",
            version="1.0.0",
            category=EventCategory.ENDPOINT_FIM,
            severity=EventSeverity.HIGH,
            confidence=0.85,
            mitre_attack_technique="T1485",
            enabled=enabled,
        )
        self.threshold = threshold
        self.window_seconds = window_seconds

    def evaluate(
        self, events: List[NormalizedSecurityEvent], context: Optional[Dict[str, Any]] = None
    ) -> List[DetectionAlert]:
        if not self.enabled:
            return []

        alerts: List[DetectionAlert] = []
        events_by_asset: Dict[tuple, List[NormalizedSecurityEvent]] = defaultdict(list)

        for event in events:
            if event.category == EventCategory.ENDPOINT_FIM:
                asset = event.asset_id or "unknown_asset"
                events_by_asset[(event.tenant_id, asset)].append(event)

        for (tenant_id, asset), asset_events in events_by_asset.items():
            if len(asset_events) >= self.threshold:
                asset_events.sort(key=lambda e: _get_dt(e.timestamp))
                earliest = _get_dt(asset_events[0].timestamp)
                latest = _get_dt(asset_events[-1].timestamp)
                duration = (latest - earliest).total_seconds()

                if duration <= self.window_seconds:
                    alerts.append(
                        DetectionAlert(
                            rule_id=self.rule_id,
                            rule_name=self.name,
                            rule_version=self.version,
                            category=self.category,
                            severity=self.severity,
                            confidence=self.confidence,
                            title=f"Mass File Activity Storm on {asset}",
                            description=(
                                f"Detected {len(asset_events)} filesystem modification/deletion events "
                                f"within {int(duration)} seconds on endpoint '{asset}'."
                            ),
                            tenant_id=tenant_id,
                            asset_id=asset,
                            mitre_attack_technique=self.mitre_attack_technique,
                            evidence_event_ids=[e.event_id for e in asset_events],
                            evidence_details={
                                "event_count": len(asset_events),
                                "duration_seconds": duration,
                                "asset_id": asset,
                            },
                            recommendations=[
                                "Investigate active processes on the affected endpoint.",
                                "Check for ransomware extension renames or batch encryption artifacts.",
                                "Audit backup status for affected directory structures.",
                            ],
                        )
                    )
        return alerts


UnusualEndpointActivityStormRule = Rule005UnusualEndpointActivityStorm


# ==============================================================================
# RULE-006: Compound Multi-Stage Attack Chain (MITRE T1078.004)
# ==============================================================================
class Rule006CompoundThreatChain(BaseDetectionRule):
    """Detects multi-stage attack chains combining authentication anomalies and endpoint FIM violations."""

    def __init__(self, window_seconds: int = 900, enabled: bool = True):
        super().__init__(
            rule_id="RULE-006",
            name="Compound Multi-Stage Threat Chain",
            description="Correlates authentication failures with subsequent endpoint integrity tampering.",
            version="1.0.0",
            category=EventCategory.CORRELATION,
            severity=EventSeverity.CRITICAL,
            confidence=0.95,
            mitre_attack_technique="T1078.004",
            enabled=enabled,
        )
        self.window_seconds = window_seconds

    def evaluate(
        self, events: List[NormalizedSecurityEvent], context: Optional[Dict[str, Any]] = None
    ) -> List[DetectionAlert]:
        if not self.enabled:
            return []

        alerts: List[DetectionAlert] = []
        auth_events = [
            e for e in events if e.category == EventCategory.AUTHENTICATION and "FAIL" in e.event_type.upper()
        ]
        fim_events = [
            e
            for e in events
            if e.category == EventCategory.ENDPOINT_FIM
            and (
                "MODIF" in e.event_type.upper()
                or "VIOLATION" in e.event_type.upper()
                or "TAMPER" in e.event_type.upper()
            )
        ]

        for fim in fim_events:
            for auth in auth_events:
                # Must share same tenant
                if fim.tenant_id != auth.tenant_id:
                    continue

                same_user = bool(
                    (auth.user_id and fim.user_id and auth.user_id == fim.user_id)
                    or (auth.user_email and fim.user_email and auth.user_email == fim.user_email)
                )
                same_asset = bool(auth.asset_id and fim.asset_id and auth.asset_id == fim.asset_id)

                if same_user or same_asset:
                    auth_time = _get_dt(auth.timestamp)
                    fim_time = _get_dt(fim.timestamp)
                    delta = abs((fim_time - auth_time).total_seconds())

                    if delta <= self.window_seconds:
                        target_label = fim.user_id or auth.user_id or fim.asset_id or auth.asset_id
                        alerts.append(
                            DetectionAlert(
                                rule_id=self.rule_id,
                                rule_name=self.name,
                                rule_version=self.version,
                                category=self.category,
                                severity=self.severity,
                                confidence=self.confidence,
                                title=f"Compound Multi-Stage Threat Chain on {target_label}",
                                description=(
                                    f"Detected failed authentication event ({auth.event_id}) temporally correlated "
                                    f"({int(delta)}s apart) with endpoint file integrity modification ({fim.event_id})."
                                ),
                                tenant_id=fim.tenant_id,
                                asset_id=fim.asset_id or auth.asset_id,
                                user_id=fim.user_id or auth.user_id,
                                user_email=fim.user_email or auth.user_email,
                                ip_address=auth.ip_address,
                                mitre_attack_technique=self.mitre_attack_technique,
                                evidence_event_ids=[auth.event_id, fim.event_id],
                                evidence_details={
                                    "auth_event_id": auth.event_id,
                                    "fim_event_id": fim.event_id,
                                    "delta_seconds": delta,
                                },
                                recommendations=[
                                    "Initiate priority incident triage for the affected host.",
                                    "Preserve volatile forensic artifacts on the target endpoint.",
                                    "Review identity access logs for subsequent unauthorized sessions.",
                                ],
                            )
                        )
        return alerts


CompoundMultiStageAttackChainRule = Rule006CompoundThreatChain


# ==============================================================================
# RULE-007: Account Compromise Indicator (MITRE T1539)
# ==============================================================================
class Rule007AccountCompromiseIndicator(BaseDetectionRule):
    """Detects refresh token reuse attacks indicating potential session token theft."""

    def __init__(self, enabled: bool = True):
        super().__init__(
            rule_id="RULE-007",
            name="Session Token Compromise Indicator",
            description="Detects refresh token reuse attempts indicating potential token theft.",
            version="1.0.0",
            category=EventCategory.IDENTITY,
            severity=EventSeverity.CRITICAL,
            confidence=0.99,
            mitre_attack_technique="T1539",
            enabled=enabled,
        )

    def evaluate(
        self, events: List[NormalizedSecurityEvent], context: Optional[Dict[str, Any]] = None
    ) -> List[DetectionAlert]:
        if not self.enabled:
            return []

        alerts: List[DetectionAlert] = []
        for event in events:
            if "TOKEN_REUSE" in event.event_type.upper() or "REFRESH_TOKEN_REUSE" in event.event_type.upper():
                target = event.user_id or event.user_email or "unknown"
                alerts.append(
                    DetectionAlert(
                        rule_id=self.rule_id,
                        rule_name=self.name,
                        rule_version=self.version,
                        category=self.category,
                        severity=self.severity,
                        confidence=self.confidence,
                        title=f"Token Hijacking Detected for {target}",
                        description=(
                            f"A revoked refresh token was re-submitted for account '{target}'. "
                            f"This indicates that multiple parties possess the token (potential token theft/hijacking)."
                        ),
                        tenant_id=event.tenant_id,
                        asset_id=event.asset_id,
                        user_id=event.user_id,
                        user_email=event.user_email,
                        ip_address=event.ip_address,
                        mitre_attack_technique=self.mitre_attack_technique,
                        evidence_event_ids=[event.event_id],
                        evidence_details={
                            "event_id": event.event_id,
                            "ip_address": event.ip_address,
                            "user": target,
                        },
                        recommendations=[
                            "Verify that the entire refresh token family was invalidated by IAM.",
                            "Instruct user to reset credentials from a known trusted device.",
                            "Check for suspicious active sessions associated with the compromised account.",
                        ],
                    )
                )
        return alerts


AccountCompromiseIndicatorRule = Rule007AccountCompromiseIndicator


# ==============================================================================
# RULE-008: Known Threat Intelligence IoC Hit (MITRE T1071 / T1588.002)
# ==============================================================================
class Rule008ThreatIntelIoCHit(BaseDetectionRule):
    """Detects events matching active threat intelligence indicators (IP, SHA256, Domain, URL)."""

    def __init__(self, enabled: bool = True):
        super().__init__(
            rule_id="RULE-008",
            name="Known Threat Intelligence Indicator Hit",
            description="Detects telemetry matching known malicious IoC indicators (IP, hash, domain).",
            version="1.0.0",
            category=EventCategory.SYSTEM,
            severity=EventSeverity.CRITICAL,
            confidence=0.90,
            mitre_attack_technique="T1071",
            enabled=enabled,
        )

    def evaluate(
        self, events: List[NormalizedSecurityEvent], context: Optional[Dict[str, Any]] = None
    ) -> List[DetectionAlert]:
        if not self.enabled:
            return []

        from backend.app.services.threat_intel_service import threat_intel_service

        alerts: List[DetectionAlert] = []
        for event in events:
            matches = threat_intel_service.match_event(event)
            if matches:
                top_match = matches[0]
                actor_info = f" (Attributed: {top_match.threat_actor})" if top_match.threat_actor else ""
                alerts.append(
                    DetectionAlert(
                        rule_id=self.rule_id,
                        rule_name=self.name,
                        rule_version=self.version,
                        category=event.category,
                        severity=EventSeverity.CRITICAL if top_match.confidence >= 0.8 else EventSeverity.HIGH,
                        confidence=top_match.confidence,
                        title=f"Threat Intelligence Hit: {top_match.indicator_type.value} '{top_match.indicator_value}'{actor_info}",
                        description=(
                            f"Telemetry matched known malicious indicator '{top_match.indicator_value}' "
                            f"on field '{top_match.matched_field}' with confidence {top_match.confidence}."
                        ),
                        tenant_id=event.tenant_id,
                        asset_id=event.asset_id,
                        user_id=event.user_id,
                        user_email=event.user_email,
                        ip_address=event.ip_address,
                        mitre_attack_technique=top_match.mitre_attack_technique or self.mitre_attack_technique,
                        evidence_event_ids=[event.event_id],
                        evidence_details={
                            "indicator_id": top_match.indicator_id,
                            "indicator_type": top_match.indicator_type.value,
                            "indicator_value": top_match.indicator_value,
                            "threat_actor": top_match.threat_actor,
                            "malware_family": top_match.malware_family,
                        },
                        recommendations=[
                            "Inspect network connections to indicator endpoint.",
                            "Verify endpoint process initiating connection or creating file hash.",
                            "Review threat intelligence provenance dossier.",
                        ],
                    )
                )
        return alerts


ThreatIntelligenceIoCHitRule = Rule008ThreatIntelIoCHit


# ==============================================================================
# Master Threat Detection Engine
# ==============================================================================


class ThreatDetectionEngine:
    """Registry and dispatcher for all AEGIS ONE threat detection rules."""

    def __init__(self):
        self._rules: Dict[str, BaseDetectionRule] = {}
        self._register_default_rules()

    def _register_default_rules(self):
        default_rules = [
            Rule001BruteForceLogin(),
            Rule002SuspiciousAuthPattern(),
            Rule003PrivilegeEscalation(),
            Rule004FileIntegrityViolation(),
            Rule005UnusualEndpointActivityStorm(),
            Rule006CompoundThreatChain(),
            Rule007AccountCompromiseIndicator(),
            # Phase 7: Threat Intelligence IoC Hit rule — registered here as the
            # ThreatIntelligenceService is now a live Phase 7 service.
            Rule008ThreatIntelIoCHit(),
        ]
        for rule in default_rules:
            self._rules[rule.rule_id] = rule

    def get_rule(self, rule_id: str) -> Optional[BaseDetectionRule]:
        return self._rules.get(rule_id)

    def list_rules(self) -> List[Dict[str, Any]]:
        return [r.to_dict() for r in self._rules.values()]

    def set_rule_enabled(self, rule_id: str, enabled: bool) -> bool:
        if rule_id in self._rules:
            self._rules[rule_id].enabled = enabled
            return True
        return False

    def evaluate_events(
        self, events: List[NormalizedSecurityEvent], context: Optional[Dict[str, Any]] = None
    ) -> List[DetectionAlert]:
        """Run all enabled detection rules over the event buffer."""
        all_alerts: List[DetectionAlert] = []
        for rule in self._rules.values():
            if rule.enabled:
                triggered = rule.evaluate(events, context)
                all_alerts.extend(triggered)
        return all_alerts


detection_engine = ThreatDetectionEngine()
