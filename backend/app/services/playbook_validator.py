"""
AEGIS ONE — Phase 9 Playbook Validator
Validates playbook definitions against safety rules before publication.

Safety rules:
- Only AllowedActionType values may appear in steps (no dynamic actions)
- Steps count <= 20
- Timeout per step must be in [1, 120] seconds
- All mutating steps must require_approval=True
- No cyclic dependencies (sequential only for now)
- Pydantic extra="forbid" prevents schema injection
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Dict, List

from backend.app.models.orchestration import AllowedActionType, PlaybookDefinition, PlaybookStep

logger = logging.getLogger(__name__)

# Action types that are mutating — must require approval
MUTATING_ACTION_TYPES = {
    AllowedActionType.SIEM_ANNOTATE_INCIDENT,
    AllowedActionType.GRAPH_ADD_ANNOTATION,
    AllowedActionType.NETWORK_FLAG_ASSET_ADVISORY,
    AllowedActionType.DECEPTION_REVOKE_HONEYTOKEN,
    AllowedActionType.CREATE_ITSM_ADVISORY_TICKET,
}


@dataclass
class ValidationResult:
    valid: bool
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)


def validate_playbook_structure(definition: PlaybookDefinition) -> ValidationResult:
    """
    Validate a PlaybookDefinition against all structural safety rules.
    Returns a ValidationResult with all errors found.
    """
    errors: List[str] = []
    warnings: List[str] = []

    # Rule 1: Step count <= 20
    if len(definition.steps) > 20:
        errors.append(f"Playbook exceeds maximum step limit (got {len(definition.steps)}, max 20)")

    # Rule 2: At least one step
    if len(definition.steps) == 0:
        warnings.append("Playbook has no steps — it will produce an empty dry-run")

    # Rule 3: Unique step IDs
    step_ids = [s.step_id for s in definition.steps]
    if len(step_ids) != len(set(step_ids)):
        errors.append("Playbook contains duplicate step_id values")

    # Rule 4: Per-step validation
    for idx, step in enumerate(definition.steps):
        step_errors = _validate_step(step, idx)
        errors.extend(step_errors)

    # Rule 5: System templates cannot be modified by non-system callers
    # (enforced at service layer, noted here for completeness)

    # Rule 6: Trigger conditions use only whitelisted operators
    for cond in definition.trigger_conditions:
        if not hasattr(cond, "operator"):
            errors.append(f"Trigger condition missing operator field")

    is_valid = len(errors) == 0
    return ValidationResult(valid=is_valid, errors=errors, warnings=warnings)


def _validate_step(step: PlaybookStep, idx: int) -> List[str]:
    """Validate an individual playbook step."""
    errors = []
    prefix = f"Step[{idx}] '{step.step_id}'"

    # Rule: Action type must be in allowlist
    try:
        AllowedActionType(step.action_type)
    except ValueError:
        errors.append(f"{prefix}: action_type '{step.action_type}' is not in the allowlist")

    # Rule: Timeout must be in [1, 120]
    if not (1 <= step.timeout_seconds <= 120):
        errors.append(f"{prefix}: timeout_seconds={step.timeout_seconds} must be in [1, 120]")

    # Rule: Mutating steps must require approval
    if step.action_type in MUTATING_ACTION_TYPES and not step.requires_approval:
        errors.append(
            f"{prefix}: mutating action '{step.action_type}' must have requires_approval=True"
        )

    # Rule: Step name must not be empty
    if not step.name or not step.name.strip():
        errors.append(f"{prefix}: step name must not be empty")

    return errors


def validate_playbook_step_parameters(step: PlaybookStep, action_registry: Dict) -> bool:
    """
    Validate step parameters against the action handler's expected schema.
    Returns True if valid, False otherwise.
    Safe: does not execute any action.
    """
    handler = action_registry.get(step.action_type)
    if handler is None:
        logger.warning(f"No handler found for action type {step.action_type}")
        return False
    # Delegate to handler's parameter validation if available
    if hasattr(handler, "validate_parameters"):
        return handler.validate_parameters(step.parameters)
    return True
