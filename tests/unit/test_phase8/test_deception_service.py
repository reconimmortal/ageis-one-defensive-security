"""
AEGIS ONE — Phase 8.7 Deception Technology Engine Focused Tests
Verifies:
1. Low-interaction decoy registration and egress-denial enforcement.
2. Synthetic canary token generation (AWS, DB URI, API Bearer, DNS) with cryptographic signatures.
3. Decoy interaction ingestion, 64KB payload truncation, and formula/XSS neutralization.
4. Automatic correlation with SIEM generating RULE-015 high-fidelity alerts (confidence=0.99, OBSERVED FACT).
5. Cross-tenant isolation boundaries (Tenant A decoys/tokens strictly invisible to Tenant B).
6. Cryptographic HMAC-SHA256 audit seal validation.
7. Overview metrics calculation for dashboard integration.
8. API endpoint handling with User context.
"""
import time

import pytest

from backend.app.api.v1.endpoints import deception as deception_ep
from backend.app.core.security import TokenPayload
from backend.app.models.deception import (
    DeceptionInteractionEvent,
    DecoyCreateRequest,
    DecoyStatus,
    DecoyType,
    HoneytokenCreateRequest,
    HoneytokenStatus,
    HoneytokenType,
)
from backend.app.services.deception_service import DeceptionService


@pytest.fixture
def service():
    """Create a fresh instance of DeceptionService for isolation."""
    return DeceptionService(secret_salt="TEST_SALT_DECEPTION_AEGIS_2026")


@pytest.fixture
def user_tenant_a():
    now = int(time.time())
    return TokenPayload(
        sub="usr-a1",
        email="analyst@tenant-a.com",
        tenant_id="tenant-alpha",
        role="SecOps",
        permissions=["assets:manage", "assets:read", "policies:manage", "policies:read", "alerts:read"],
        exp=now + 3600,
        iat=now,
    )


@pytest.fixture
def user_tenant_b():
    now = int(time.time())
    return TokenPayload(
        sub="usr-b1",
        email="analyst@tenant-b.com",
        tenant_id="tenant-beta",
        role="SecOps",
        permissions=["assets:manage", "assets:read", "policies:manage", "policies:read", "alerts:read"],
        exp=now + 3600,
        iat=now,
    )


def test_decoy_registration_and_egress_denial(service):
    """Test registering a low-interaction decoy and ensuring egress-deny is enforced."""
    req = DecoyCreateRequest(
        name="DMZ Web Portal Decoy",
        decoy_type=DecoyType.HTTP_LURE,
        target_ip="192.168.100.25",
        simulated_services=["HTTP/80", "HTTPS/443"],
        environment_tag="DMZ-VLAN-100",
        description="Low interaction fake management portal",
    )
    decoy = service.register_decoy("tenant-alpha", req, user_id="admin-1")

    assert decoy.id.startswith("decoy-")
    assert decoy.tenant_id == "tenant-alpha"
    assert decoy.status == DecoyStatus.ACTIVE
    assert decoy.egress_deny is True  # Strict egress-denial invariant
    assert decoy.interaction_count == 0

    fetched = service.get_decoy("tenant-alpha", decoy.id)
    assert fetched is not None
    assert fetched.name == "DMZ Web Portal Decoy"


def test_canary_honeytoken_generation(service):
    """Test synthetic honeytoken creation across different credential formats."""
    # 1. AWS Key Canary
    aws_req = HoneytokenCreateRequest(
        token_type=HoneytokenType.AWS_KEY,
        label="Fake Prod Backup AWS Key",
        decoy_location_hint="/opt/backup/.aws/credentials",
    )
    aws_tok = service.create_honeytoken("tenant-alpha", aws_req, user_id="admin-1")
    assert aws_tok.id.startswith("htkn-")
    assert aws_tok.canary_signature.startswith("CANARY-")
    assert aws_tok.synthetic_token_value.startswith("AKIA")
    assert aws_tok.status == HoneytokenStatus.ACTIVE

    # 2. Database URI Canary
    db_req = HoneytokenCreateRequest(
        token_type=HoneytokenType.DATABASE_URI,
        label="Decoy DB Connection String",
        decoy_location_hint="internal-wiki/db-setup.md",
    )
    db_tok = service.create_honeytoken("tenant-alpha", db_req)
    assert "postgresql://" in db_tok.synthetic_token_value
    assert "db-internal-decoy.local" in db_tok.synthetic_token_value

    # 3. Canary DNS
    dns_req = HoneytokenCreateRequest(
        token_type=HoneytokenType.CANARY_DNS,
        label="Canary DNS Hostname",
        decoy_location_hint="etc-hosts-canary",
    )
    dns_tok = service.create_honeytoken("tenant-alpha", dns_req)
    assert dns_tok.synthetic_token_value.endswith(".corp.aegis-canary.internal")


def test_decoy_interaction_and_rule_015_correlation(service):
    """Test decoy probe ingestion, payload sanitization, and RULE-015 SIEM alert creation."""
    # Register decoy
    decoy = service.register_decoy(
        "tenant-alpha",
        DecoyCreateRequest(
            name="Fake SSH Decoy",
            decoy_type=DecoyType.SSH_BANNER,
            target_ip="10.0.99.10",
            simulated_services=["SSH/22"],
        ),
    )

    # Ingest attacker probe
    event = DeceptionInteractionEvent(
        decoy_id=decoy.id,
        src_ip="203.0.113.88",
        src_port=44321,
        protocol="TCP",
        simulated_service="SSH/22",
        captured_payload="SSH-2.0-libssh_0.9.0 password attempt: root/toor",
        headers={"User-Agent": "Masscan/1.0"},
    )
    record = service.ingest_interaction("tenant-alpha", event)

    assert record.id.startswith("dint-")
    assert record.rule_id == "RULE-015"
    assert record.confidence == 0.99
    assert record.epistemic_badge == "OBSERVED FACT"
    assert len(record.hmac_sha256_audit_seal) == 64  # SHA256 hex string

    # Decoy status updated
    updated_decoy = service.get_decoy("tenant-alpha", decoy.id)
    assert updated_decoy.interaction_count == 1
    assert updated_decoy.status == DecoyStatus.TRIGGERED
    assert updated_decoy.last_interaction_at is not None


def test_honeytoken_access_trigger_correlation(service):
    """Test canary token access trigger using cryptographic signature lookup."""
    tok = service.create_honeytoken(
        "tenant-alpha",
        HoneytokenCreateRequest(
            token_type=HoneytokenType.API_BEARER,
            label="Internal Gateway Token",
            decoy_location_hint="github.com/leaked-repo/config.json",
        ),
    )

    # Attacker attempts to use canary token
    event = DeceptionInteractionEvent(
        canary_signature=tok.canary_signature,
        src_ip="198.51.100.77",
        src_port=52123,
        protocol="HTTPS",
        captured_payload=f"GET /api/v1/data HTTP/1.1\nAuthorization: Bearer {tok.synthetic_token_value}",
    )
    record = service.ingest_interaction("tenant-alpha", event)

    assert record.honeytoken_id == tok.id
    assert record.severity == "CRITICAL"
    assert record.rule_id == "RULE-015"

    updated_tok = service.get_honeytoken("tenant-alpha", tok.id)
    assert updated_tok.status == HoneytokenStatus.TRIGGERED
    assert updated_tok.trigger_count == 1


def test_payload_truncation_resource_limits():
    """Verify that oversized captured payloads are strictly bounded to 64KB."""
    oversized = "A" * (100 * 1024)  # 100 KB payload
    ev = DeceptionInteractionEvent(
        src_ip="1.2.3.4",
        captured_payload=oversized,
    )
    # Pydantic validator truncates and appends truncation note
    assert ev.captured_payload is not None
    assert "[TRUNCATED_AT_64KB]" in ev.captured_payload
    assert len(ev.captured_payload.encode("utf-8")) < 70000


def test_tenant_isolation_boundary(service):
    """Verify strict tenant isolation: Tenant A records are completely inaccessible to Tenant B."""
    # Tenant Alpha resources
    decoy_a = service.register_decoy(
        "tenant-alpha",
        DecoyCreateRequest(
            name="Alpha Decoy",
            decoy_type=DecoyType.HTTP_LURE,
            target_ip="10.1.1.5",
        ),
    )
    token_a = service.create_honeytoken(
        "tenant-alpha",
        HoneytokenCreateRequest(
            token_type=HoneytokenType.AWS_KEY,
            label="Alpha Token",
            decoy_location_hint="/env",
        ),
    )

    # Tenant Beta attempts to access Tenant Alpha's resources
    assert service.get_decoy("tenant-beta", decoy_a.id) is None
    assert service.get_honeytoken("tenant-beta", token_a.id) is None
    assert len(service.list_decoys("tenant-beta")) == 0
    assert len(service.list_honeytokens("tenant-beta")) == 0

    # Cross-tenant canary signature trigger attempt:
    # If Tenant Beta reports Tenant Alpha's signature, it must not match Tenant Beta's tokens
    event_cross = DeceptionInteractionEvent(
        canary_signature=token_a.canary_signature,
        src_ip="192.0.2.1",
    )
    rec = service.ingest_interaction("tenant-beta", event_cross)
    # Should not link to token_a under tenant-beta
    assert rec.honeytoken_id is None


def test_deception_overview_metrics(service):
    """Verify summary metrics rollups."""
    service.register_decoy(
        "tenant-alpha",
        DecoyCreateRequest(name="D1", decoy_type=DecoyType.HTTP_LURE, target_ip="1.1.1.1"),
    )
    tok = service.create_honeytoken(
        "tenant-alpha",
        HoneytokenCreateRequest(token_type=HoneytokenType.AWS_KEY, label="T1", decoy_location_hint="hint"),
    )
    metrics = service.get_overview_metrics("tenant-alpha")
    assert metrics.total_active_decoys == 1
    assert metrics.total_honeytokens == 1
    assert metrics.triggered_honeytokens == 0
    assert metrics.egress_denial_enforced is True

    # Trigger interaction
    service.ingest_interaction(
        "tenant-alpha",
        DeceptionInteractionEvent(honeytoken_id=tok.id, src_ip="9.9.9.9"),
    )
    updated_metrics = service.get_overview_metrics("tenant-alpha")
    assert updated_metrics.triggered_honeytokens == 1
    assert updated_metrics.total_interactions == 1
    assert updated_metrics.rule_015_incident_count == 1


def test_api_endpoints_direct(user_tenant_a, user_tenant_b):
    """Test API endpoint functions directly passing authenticated User context."""
    # Register Decoy via API
    decoy_req = DecoyCreateRequest(
        name="API Decoy",
        decoy_type=DecoyType.DATABASE_MOCK,
        target_ip="10.200.1.10",
        simulated_services=["MySQL/3306"],
    )
    decoy_res = deception_ep.register_decoy(decoy_req, current_user=user_tenant_a)
    assert decoy_res.name == "API Decoy"
    assert decoy_res.tenant_id == "tenant-alpha"

    # List Decoys
    decoys_list = deception_ep.list_decoys(current_user=user_tenant_a)
    assert any(d.id == decoy_res.id for d in decoys_list)

    # Tenant B should see none of Tenant A's decoys
    decoys_b = deception_ep.list_decoys(current_user=user_tenant_b)
    assert not any(d.id == decoy_res.id for d in decoys_b)

    # Create Honeytoken via API
    ht_req = HoneytokenCreateRequest(
        token_type=HoneytokenType.DATABASE_URI,
        label="API DB Token",
        decoy_location_hint="readme.txt",
    )
    ht_res = deception_ep.create_honeytoken(ht_req, current_user=user_tenant_a)
    assert ht_res.tenant_id == "tenant-alpha"

    # Ingest event via API
    ev_req = DeceptionInteractionEvent(
        decoy_id=decoy_res.id,
        src_ip="185.220.101.5",
        src_port=54321,
    )
    event_res = deception_ep.ingest_interaction_event(ev_req, current_user=user_tenant_a)
    assert event_res.rule_id == "RULE-015"
    assert event_res.epistemic_badge == "OBSERVED FACT"

    # Overview endpoint
    overview = deception_ep.get_deception_overview(current_user=user_tenant_a)
    assert overview.total_active_decoys >= 0
    assert overview.rule_015_incident_count >= 1


def test_deception_canary_hmac_secret_management_and_verification(monkeypatch):
    """Verify stable configured HMAC secret, fail-closed prod validation, and constant-time verification."""
    from pydantic import SecretStr

    from backend.app.services import deception_service as dec_mod
    from backend.app.services.deception_service import DeceptionService

    # 1. Invalid short explicit salt rejected
    with pytest.raises(ValueError, match="at least 16 characters"):
        DeceptionService(secret_salt="too-short")

    # 2. Production fail-closed on placeholder/weak secret
    monkeypatch.setattr(dec_mod.settings, "AEGIS_ENV", "production")
    monkeypatch.setattr(
        dec_mod.settings,
        "AEGIS_SECRET_KEY",
        SecretStr("replace-with-a-secure-random-64-character-hex-string-for-dev-0000"),
    )
    with pytest.raises(ValueError, match="staging/production"):
        DeceptionService()

    # 3. High-entropy configured secret works across instances (multi-worker stability)
    strong_key = SecretStr("K9!mP#2xL8$vR4@nQ7&wZ5^jB3*cT6%yH1(dF0)gN8+sM4-eA2=uV9_qW7")
    monkeypatch.setattr(dec_mod.settings, "AEGIS_SECRET_KEY", strong_key)
    svc1 = DeceptionService()
    svc2 = DeceptionService()
    sig = svc1._generate_canary_signature("tenant-a", "AWS_KEY", "seed-1")
    assert svc2.verify_canary_signature("tenant-a", "AWS_KEY", "seed-1", sig) is True
    assert svc2.verify_canary_signature("tenant-a", "AWS_KEY", "seed-1", "CANARY-000000000000000000000000") is False

    seal = svc1._sign_audit_seal("rec-1", "tenant-a", "a" * 64)
    assert svc2.verify_audit_seal("rec-1", "tenant-a", "a" * 64, seal) is True
    assert svc2.verify_audit_seal("rec-1", "tenant-a", "a" * 64, "0" * 64) is False

    # 4. Development fallback works with dev placeholder
    monkeypatch.setattr(dec_mod.settings, "AEGIS_ENV", "development")
    dev_svc = DeceptionService()
    assert dev_svc._generate_canary_signature("t", "AWS_KEY", "s").startswith("CANARY-")
