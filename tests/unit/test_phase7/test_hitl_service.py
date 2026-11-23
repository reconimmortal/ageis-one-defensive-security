"""
Unit tests for AEGIS ONE Phase 7 — HITL Action Proposal Service.

Covers:
- Proposal creation with tenant isolation.
- automated_actions_permitted is always False.
- Approve and reject workflow.
- Review of already-resolved proposals (idempotency guard).
- Stale proposal expiry enforcement.
- Tenant isolation: cross-tenant proposals not accessible.
- Capacity eviction of resolved proposals.
"""

import pytest
from datetime import datetime, timezone, timedelta

from backend.app.models.graph import HITLActionStatus
from backend.app.services.hitl_service import HITLService, AUTOMATED_ACTIONS_PERMITTED


# ==============================================================================
# Fixtures
# ==============================================================================

@pytest.fixture
def hs():
    """Fresh HITLService instance for each test."""
    return HITLService()


TENANT = "org_hitl_test"


def make_proposal(
    service: HITLService,
    tenant_id: str = TENANT,
    incident_id: str = "inc_001",
    action_type: str = "ISOLATE_ENDPOINT",
    target_entity: str = "ENDPOINT-99",
    confidence: float = 0.85,
) -> object:
    return service.create_proposal(
        tenant_id=tenant_id,
        incident_id=incident_id,
        agent_name="Endpoint-Security-Agent-v7",
        action_type=action_type,
        target_entity=target_entity,
        rationale="Anomalous lateral movement detected on endpoint.",
        predicted_blast_radius="Single endpoint isolation; no network-wide impact.",
        confidence=confidence,
        actor_email="ai_agent",
    )


# ==============================================================================
# 1. Safety Contract — automated_actions_permitted always False
# ==============================================================================

def test_automated_actions_permitted_constant_is_false():
    """Module-level constant must always be False."""
    assert AUTOMATED_ACTIONS_PERMITTED is False


def test_service_property_automated_actions_permitted_is_false(hs):
    """Service property must always return False."""
    assert hs.automated_actions_permitted is False


def test_created_proposal_has_pending_status(hs):
    proposal = make_proposal(hs)
    assert proposal.status == HITLActionStatus.PENDING_REVIEW


# ==============================================================================
# 2. Proposal Creation
# ==============================================================================

def test_create_proposal_generates_unique_id(hs):
    p1 = make_proposal(hs, incident_id="inc_a")
    p2 = make_proposal(hs, incident_id="inc_b")
    assert p1.proposal_id != p2.proposal_id


def test_create_proposal_stores_all_fields(hs):
    proposal = make_proposal(
        hs,
        tenant_id=TENANT,
        incident_id="inc_xyz",
        action_type="REVOKE_TOKEN",
        target_entity="user_alice@example.com",
        confidence=0.92,
    )
    assert proposal.tenant_id == TENANT
    assert proposal.incident_id == "inc_xyz"
    assert proposal.action_type == "REVOKE_TOKEN"
    assert proposal.target_entity == "user_alice@example.com"
    assert proposal.confidence == 0.92
    assert proposal.agent_name == "Endpoint-Security-Agent-v7"


def test_confidence_clamped_to_valid_range(hs):
    p_high = make_proposal(hs, confidence=1.5)
    p_low = make_proposal(hs, confidence=-0.5)
    assert 0.0 <= p_high.confidence <= 1.0
    assert 0.0 <= p_low.confidence <= 1.0


# ==============================================================================
# 3. Retrieval
# ==============================================================================

def test_get_proposals_returns_created_proposals(hs):
    make_proposal(hs, incident_id="inc_1")
    make_proposal(hs, incident_id="inc_2")
    proposals = hs.get_proposals(tenant_id=TENANT)
    assert len(proposals) == 2


def test_get_proposal_by_id(hs):
    created = make_proposal(hs)
    fetched = hs.get_proposal(created.proposal_id, TENANT)
    assert fetched is not None
    assert fetched.proposal_id == created.proposal_id


def test_get_proposal_returns_none_for_wrong_tenant(hs):
    created = make_proposal(hs, tenant_id="org_a")
    fetched = hs.get_proposal(created.proposal_id, "org_b")
    assert fetched is None


def test_get_proposals_filter_by_pending_status(hs):
    p_pending = make_proposal(hs, incident_id="inc_pending")
    p_approved = make_proposal(hs, incident_id="inc_approved")
    hs.review_proposal(p_approved.proposal_id, TENANT, "analyst@ex.com", approved=True)

    pending_only = hs.get_proposals(TENANT, status=HITLActionStatus.PENDING_REVIEW)
    assert all(p.status == HITLActionStatus.PENDING_REVIEW for p in pending_only)
    pending_ids = [p.proposal_id for p in pending_only]
    assert p_pending.proposal_id in pending_ids
    assert p_approved.proposal_id not in pending_ids


def test_get_proposals_filter_by_incident_id(hs):
    make_proposal(hs, incident_id="inc_target")
    make_proposal(hs, incident_id="inc_other")
    filtered = hs.get_proposals(TENANT, incident_id="inc_target")
    assert all(p.incident_id == "inc_target" for p in filtered)
    assert len(filtered) == 1


# ==============================================================================
# 4. Review Workflow — Approve
# ==============================================================================

def test_approve_proposal_changes_status_to_approved(hs):
    proposal = make_proposal(hs)
    result = hs.review_proposal(
        proposal_id=proposal.proposal_id,
        tenant_id=TENANT,
        reviewer_email="analyst@example.com",
        approved=True,
        review_note="Confirmed suspicious activity — isolate endpoint.",
    )
    assert result is not None
    assert result.status == HITLActionStatus.APPROVED
    assert result.reviewed_by == "analyst@example.com"
    assert result.reviewed_at is not None
    assert result.review_note == "Confirmed suspicious activity — isolate endpoint."


def test_approve_does_not_trigger_automated_action(hs):
    """After approval, automated_actions_permitted must still be False."""
    proposal = make_proposal(hs)
    hs.review_proposal(proposal.proposal_id, TENANT, "analyst@ex.com", approved=True)
    assert hs.automated_actions_permitted is False


# ==============================================================================
# 5. Review Workflow — Reject
# ==============================================================================

def test_reject_proposal_changes_status_to_rejected(hs):
    proposal = make_proposal(hs)
    result = hs.review_proposal(
        proposal_id=proposal.proposal_id,
        tenant_id=TENANT,
        reviewer_email="analyst@example.com",
        approved=False,
        review_note="False positive — endpoint is authorized.",
    )
    assert result.status == HITLActionStatus.REJECTED
    assert result.reviewed_by == "analyst@example.com"


# ==============================================================================
# 6. Already-Resolved Proposal Review (Idempotency Guard)
# ==============================================================================

def test_review_already_approved_proposal_is_ignored(hs):
    proposal = make_proposal(hs)
    hs.review_proposal(proposal.proposal_id, TENANT, "analyst@ex.com", approved=True)
    # Attempt second review (should be ignored)
    result = hs.review_proposal(proposal.proposal_id, TENANT, "other@ex.com", approved=False)
    # Status must still be APPROVED, not changed to REJECTED
    assert result.status == HITLActionStatus.APPROVED
    assert result.reviewed_by == "analyst@ex.com"


def test_review_nonexistent_proposal_returns_none(hs):
    result = hs.review_proposal("prop_nonexistent", TENANT, "analyst@ex.com", approved=True)
    assert result is None


# ==============================================================================
# 7. Expiry Enforcement
# ==============================================================================

def test_expire_stale_proposals_marks_old_pending_as_expired(hs):
    proposal = make_proposal(hs)
    # Manually backdate created_at to simulate staleness
    proposal.created_at = datetime.now(timezone.utc) - timedelta(hours=100)
    expired_count = hs.expire_stale_proposals(TENANT, ttl_hours=72)
    assert expired_count == 1
    assert proposal.status == HITLActionStatus.EXPIRED


def test_expire_stale_proposals_does_not_expire_fresh_proposals(hs):
    make_proposal(hs)  # Fresh proposal, created just now
    expired_count = hs.expire_stale_proposals(TENANT, ttl_hours=72)
    assert expired_count == 0


def test_expire_stale_proposals_does_not_expire_already_reviewed(hs):
    proposal = make_proposal(hs)
    proposal.created_at = datetime.now(timezone.utc) - timedelta(hours=100)
    hs.review_proposal(proposal.proposal_id, TENANT, "analyst@ex.com", approved=True)
    expired_count = hs.expire_stale_proposals(TENANT, ttl_hours=72)
    assert expired_count == 0  # Already APPROVED, not PENDING — not expirable
    assert proposal.status == HITLActionStatus.APPROVED


def test_expire_returns_zero_when_no_proposals(hs):
    count = hs.expire_stale_proposals(TENANT)
    assert count == 0


# ==============================================================================
# 8. Tenant Isolation
# ==============================================================================

def test_proposals_isolated_by_tenant(hs):
    make_proposal(hs, tenant_id="org_a")
    make_proposal(hs, tenant_id="org_b")
    props_a = hs.get_proposals("org_a")
    props_b = hs.get_proposals("org_b")
    assert all(p.tenant_id == "org_a" for p in props_a)
    assert all(p.tenant_id == "org_b" for p in props_b)
    assert len(props_a) == 1
    assert len(props_b) == 1


def test_review_cannot_cross_tenant_boundary(hs):
    proposal = make_proposal(hs, tenant_id="org_a")
    # Try to review org_a's proposal from org_b's context
    result = hs.review_proposal(proposal.proposal_id, "org_b", "attacker@ex.com", approved=True)
    assert result is None
    # Proposal in org_a remains PENDING
    original = hs.get_proposal(proposal.proposal_id, "org_a")
    assert original.status == HITLActionStatus.PENDING_REVIEW
