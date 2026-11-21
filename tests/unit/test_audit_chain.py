"""Unit tests for Tamper-Evident HMAC Cryptographic Audit Ledger."""

from backend.app.audit.service import AuditService


def test_audit_service_appends_and_chains():
    """Verify audit entries compute consecutive SHA-256 HMAC cryptographic chain links."""
    service = AuditService()
    entry1 = service.record_event(
        organization_id="org-test-01",
        actor_email="admin@aegis-one.com",
        action="USER_LOGIN",
        entity_type="USER",
        outcome="SUCCESS",
    )
    assert entry1.prev_hash == AuditService.GENESIS_HASH
    assert len(entry1.hmac_signature) == 64

    entry2 = service.record_event(
        organization_id="org-test-01",
        actor_email="admin@aegis-one.com",
        action="POLICY_UPDATE",
        entity_type="POLICY",
        outcome="SUCCESS",
    )
    assert entry2.prev_hash == entry1.hmac_signature

    is_valid, msg, count = service.verify_chain_integrity()
    assert is_valid is True
    assert count == 2


def test_tampering_with_entry_breaks_audit_chain():
    """Verify modifying any audit record payload breaks cryptographic chain integrity."""
    service = AuditService()
    service.record_event(
        organization_id="org-test-01",
        actor_email="admin@aegis-one.com",
        action="AUTH_SUCCESS",
        entity_type="AUTH",
    )
    service.record_event(
        organization_id="org-test-01",
        actor_email="admin@aegis-one.com",
        action="FIREWALL_DISABLE",
        entity_type="FIREWALL",
    )

    # Malicious actor tampers with second entry action to cover tracks
    service._entries[1].action = "FIREWALL_ENABLE"

    is_valid, msg, count = service.verify_chain_integrity()
    assert is_valid is False
    assert "Tampered entry detected" in msg


def test_tampering_with_prev_hash_breaks_chain():
    """Verify injecting an unauthorized record breaks previous hash linkage."""
    service = AuditService()
    service.record_event(
        organization_id="org-test-01",
        actor_email="admin@aegis-one.com",
        action="ACTION_A",
        entity_type="SYS",
    )
    service.record_event(
        organization_id="org-test-01",
        actor_email="admin@aegis-one.com",
        action="ACTION_B",
        entity_type="SYS",
    )

    # Break chain linkage
    service._entries[1].prev_hash = "deadbeef" * 8

    is_valid, msg, count = service.verify_chain_integrity()
    assert is_valid is False
    assert "Broken chain link" in msg
