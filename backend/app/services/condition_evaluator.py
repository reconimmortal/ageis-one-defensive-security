"""
AEGIS ONE — Phase 9 Condition Evaluator
Evaluates trigger events against playbook conditions using whitelisted operators.

Safety invariants:
- Only whitelisted operators (eq, neq, gt, gte, lt, lte, in, contains)
- AI output goes into ai_advisory_note ONLY — NEVER affects matched/approval_required/plan_digest
- OBSERVED_FACT epistemic category required for certain high-confidence gates
- No code execution, no dynamic expression evaluation
"""

from __future__ import annotations

import hashlib
import json
import logging
from datetime import datetime
from typing import Any, Dict, Union

from backend.app.models.orchestration import (
    ConditionEvaluationResult,
    ConditionMatchResult,
    ConditionOperator,
    ConditionRule,
    PlaybookDefinition,
    TriggerEnvelope,
)

logger = logging.getLogger(__name__)


class ConditionEvaluator:
    """
    Evaluates a trigger envelope against a playbook's trigger_conditions.
    Uses only whitelisted comparison operators — no dynamic code evaluation.
    """

    WHITELISTED_OPERATORS = {
        ConditionOperator.EQ,
        ConditionOperator.NEQ,
        ConditionOperator.GT,
        ConditionOperator.GTE,
        ConditionOperator.LT,
        ConditionOperator.LTE,
        ConditionOperator.IN,
        ConditionOperator.CONTAINS,
    }

    async def evaluate(
        self,
        trigger: TriggerEnvelope,
        playbook: PlaybookDefinition,
        tenant_id: str,
    ) -> ConditionEvaluationResult:
        """
        Evaluate all trigger_conditions against the trigger envelope.
        Returns a ConditionEvaluationResult with match status.
        """
        if trigger.tenant_id != tenant_id:
            raise ValueError("Cross-tenant condition evaluation attempted")

        # Synthetic/mock signals always fail condition evaluation
        if not trigger.is_authentic:
            return ConditionEvaluationResult(
                trigger_id=trigger.trigger_id,
                playbook_id=playbook.playbook_id,
                tenant_id=tenant_id,
                result=ConditionMatchResult.CONDITION_NOT_MET,
                matched_conditions=[],
                unmet_conditions=["trigger.is_authentic=False — synthetic signal rejected"],
                evidence_digest=self._compute_evidence_digest(trigger),
                evaluated_at=datetime.utcnow(),
            )

        # Gather trigger attributes for evaluation
        trigger_attrs = self._extract_trigger_attributes(trigger)

        matched = []
        unmet = []

        for condition in playbook.trigger_conditions:
            if condition.operator not in self.WHITELISTED_OPERATORS:
                unmet.append(f"{condition.field}.{condition.operator}: operator not whitelisted")
                continue

            field_val = trigger_attrs.get(condition.field)
            cond_result = self._evaluate_condition(condition, field_val)

            label = f"{condition.field} {condition.operator.value} {condition.value}"
            if cond_result:
                matched.append(label)
            else:
                unmet.append(label)

        # Determine overall result
        if len(unmet) > 0:
            # Check if we have insufficient evidence (missing required field)
            has_missing = any("None" in u or "missing" in u.lower() for u in unmet)
            overall = (
                ConditionMatchResult.INSUFFICIENT_EVIDENCE if has_missing else ConditionMatchResult.CONDITION_NOT_MET
            )
        elif len(playbook.trigger_conditions) == 0:
            # No conditions = always match (manual playbooks)
            overall = ConditionMatchResult.MATCHED
        else:
            overall = ConditionMatchResult.MATCHED

        return ConditionEvaluationResult(
            trigger_id=trigger.trigger_id,
            playbook_id=playbook.playbook_id,
            tenant_id=tenant_id,
            result=overall,
            matched_conditions=matched,
            unmet_conditions=unmet,
            evidence_digest=self._compute_evidence_digest(trigger),
            # ai_advisory_note is intentionally NOT set here — it is advisory-only
            # and must be explicitly added by callers who also have AI analysis
            evaluated_at=datetime.utcnow(),
        )

    def _extract_trigger_attributes(self, trigger: TriggerEnvelope) -> Dict[str, Union[str, int, float, bool, None]]:
        """Extract evaluable attributes from a trigger envelope."""
        attrs: Dict[str, Union[str, int, float, bool, None]] = {}
        # First-class trigger fields
        attrs["severity"] = trigger.severity
        attrs["confidence"] = trigger.confidence
        attrs["epistemic_category"] = trigger.epistemic_category.value if trigger.epistemic_category else None
        attrs["is_authentic"] = trigger.is_authentic
        attrs["source_domain"] = trigger.source_domain.value
        # Safe raw payload fields (scalar only)
        for k, v in trigger.raw_payload.items():
            if isinstance(v, (str, int, float, bool, type(None))):
                attrs[f"payload.{k}"] = v
        return attrs

    def _evaluate_condition(self, condition: ConditionRule, field_val: Any) -> bool:
        """Evaluate a single condition. Returns True if satisfied."""
        op = condition.operator
        expected = condition.value

        if field_val is None:
            return False

        try:
            if op == ConditionOperator.EQ:
                return field_val == expected
            elif op == ConditionOperator.NEQ:
                return field_val != expected
            elif op == ConditionOperator.GT:
                return float(field_val) > float(expected)
            elif op == ConditionOperator.GTE:
                return float(field_val) >= float(expected)
            elif op == ConditionOperator.LT:
                return float(field_val) < float(expected)
            elif op == ConditionOperator.LTE:
                return float(field_val) <= float(expected)
            elif op == ConditionOperator.IN:
                if isinstance(expected, list):
                    return field_val in expected
                return str(field_val) in str(expected)
            elif op == ConditionOperator.CONTAINS:
                return str(expected) in str(field_val)
        except (TypeError, ValueError) as exc:
            logger.debug(f"Condition evaluation type error: {exc}")
            return False

        return False

    def _compute_evidence_digest(self, trigger: TriggerEnvelope) -> str:
        """SHA-256 of trigger envelope key fields for cryptographic binding."""
        evidence = {
            "trigger_id": trigger.trigger_id,
            "payload_digest": trigger.payload_digest,
            "source_event_id": trigger.source_event_id,
            "severity": trigger.severity,
            "confidence": trigger.confidence,
        }
        canonical = json.dumps(evidence, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode()).hexdigest()


condition_evaluator = ConditionEvaluator()
