"""AEGIS ONE — Idempotent Synthetic Sample Data Seeder (Phase 5).

Seeds clearly labeled SYNTHETIC / DEMO DATA into PostgreSQL 16 under tenant RLS
using existing ORM models, validated schemas, and the real FIM-to-SIEM bridge
(RULE-004) without duplicating records or modifying real customer/admin data.

Usage:
    python scripts/seed_sample_events.py --dry-run
    python scripts/seed_sample_events.py
    python scripts/seed_sample_events.py --rollback
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from sqlalchemy import delete, select, text  # noqa: E402
from sqlalchemy.ext.asyncio import AsyncSession  # noqa: E402

from backend.app.db.models.ai_security_orm import AiSecurityAssessmentORM, AiSecurityFindingORM  # noqa: E402
from backend.app.db.models.app_security_orm import AppSecurityAssessmentORM, AppSecurityFindingORM  # noqa: E402
from backend.app.db.models.cloud_security_orm import CloudSecurityAssessmentORM, CloudSecurityFindingORM  # noqa: E402
from backend.app.db.models.compliance_orm import ComplianceAssessmentORM, ComplianceControlORM  # noqa: E402
from backend.app.db.models.data_security_orm import DataSecurityAssessmentORM, DataSecurityFindingORM  # noqa: E402
from backend.app.db.models.email_security_orm import EmailSecurityAssessmentORM, EmailSecurityFindingORM  # noqa: E402
from backend.app.db.models.endpoint_orm import EndpointORM, FIMEventORM  # noqa: E402
from backend.app.db.models.fleet_orm import FleetNodeORM  # noqa: E402
from backend.app.db.models.iot_security_orm import IotSecurityAssessmentORM, IotSecurityFindingORM  # noqa: E402
from backend.app.db.models.mobile_security_orm import (  # noqa: E402
    MobileSecurityAssessmentORM,
    MobileSecurityFindingORM,
)
from backend.app.db.models.orchestration_orm import OrchPlaybook  # noqa: E402
from backend.app.db.models.siem_orm import SIEMAlertORM, SIEMEventORM, SIEMIncidentORM  # noqa: E402
from backend.app.db.models.zero_trust_orm import ZeroTrustEvaluationORM, ZeroTrustFindingORM  # noqa: E402
from backend.app.db.session import AsyncSessionLocal, engine  # noqa: E402
from backend.app.services.endpoint_service import endpoint_service  # noqa: E402
from backend.app.services.fim_siem_bridge import deterministic_alert_id, forward_fim_events_in_tx  # noqa: E402

DEFAULT_TENANT_ID = "org-00000000-0000-0000-0000-000000000001"
SEED_TAG = "SYNTHETIC / DEMO DATA"
SEED_FIM_EVENT_ID = "seed-fim-demo-0001"
SEED_DEVICE_ID = "seed-dev-win-0001"


async def _set_rls_tenant(session: AsyncSession, tenant_id: str) -> None:
    if session.get_bind() is not None and session.get_bind().dialect.name == "postgresql":
        await session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_id},
        )


async def _insert_if_absent(session: AsyncSession, model_cls: Any, id_val: str, obj: Any) -> int:
    exists = (await session.execute(select(model_cls.id).where(model_cls.id == id_val))).scalar_one_or_none()
    if exists is not None:
        return 0
    session.add(obj)
    return 1


async def seed_demo_data(tenant_id: str, dry_run: bool = False) -> Dict[str, Any]:
    """Seed deterministic synthetic/demo records across supported modules under tenant RLS."""
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()
    counts: Dict[str, int] = {}

    if dry_run:
        return {
            "mode": "dry-run",
            "tenant_id": tenant_id,
            "label": SEED_TAG,
            "planned_modules": [
                "endpoints + fim_events -> siem_events + siem_alerts (RULE-004) + siem_incidents",
                "app_security",
                "cloud_security",
                "data_security",
                "ai_security",
                "zero_trust",
                "email_security",
                "iot_security",
                "mobile_security",
                "compliance",
                "fleet",
                "threat_intel",
                "network_ndr",
                "orchestration_playbooks",
            ],
        }

    async with AsyncSessionLocal() as session:
        async with session.begin():
            await _set_rls_tenant(session, tenant_id)

            # 1. Endpoint + FIM -> Real FIM-to-SIEM Bridge (RULE-004)
            counts["endpoints"] = await _insert_if_absent(
                session,
                EndpointORM,
                "seed-ep-0001",
                EndpointORM(
                    id="seed-ep-0001",
                    device_id=SEED_DEVICE_ID,
                    tenant_id=tenant_id,
                    hostname="AEGIS-DEMO-WIN11",
                    platform_name="Windows",
                    platform_version="11-Pro",
                    sensor_version="0.1.0-demo",
                    status="ACTIVE",
                    registered_by="seed_sample_events",
                    registered_at=now,
                    last_seen_at=now,
                ),
            )

            synthetic_fim_batch: List[Dict[str, Any]] = [
                {
                    "event_id": SEED_FIM_EVENT_ID,
                    "event_type": "INTEGRITY_VIOLATION",
                    "severity": "HIGH",
                    "timestamp": now_iso,
                    "device_id": SEED_DEVICE_ID,
                    "hostname": "AEGIS-DEMO-WIN11",
                    "path": r"C:\Temp\aegis_fim_lab\synthetic_demo_probe.txt",
                    "sha256_before": "1" * 64,
                    "sha256_after": "2" * 64,
                    "sha256_baseline": "1" * 64,
                    "file_size_bytes": 128,
                    "synthetic": True,
                    "details": {
                        "label": SEED_TAG,
                        "synthetic": True,
                        "reason": "synthetic_demo_hash_mismatch",
                    },
                }
            ]
            newly_persisted_fim = await endpoint_service.persist_fim_events(
                device_id=SEED_DEVICE_ID,
                events=synthetic_fim_batch,
                tenant_id=tenant_id,
                session=session,
                return_inserted=True,
            )
            bridged_events, bridged_alerts, bridged_incidents = await forward_fim_events_in_tx(
                session=session,
                newly_persisted_fim=newly_persisted_fim,
                tenant_id=tenant_id,
            )
            counts["fim_events"] = len(newly_persisted_fim)
            counts["siem_events"] = len(bridged_events)
            counts["siem_alerts"] = len(bridged_alerts)
            counts["siem_incidents"] = len(bridged_incidents)

            # 2. DOM-D App Security
            counts["app_security_assessments"] = await _insert_if_absent(
                session,
                AppSecurityAssessmentORM,
                "seed-app-assess-0001",
                AppSecurityAssessmentORM(
                    id="seed-app-assess-0001",
                    assessment_id="app-assess-seed-0001",
                    tenant_id=tenant_id,
                    assessed_at=now,
                    total_findings=1,
                    risk_score=45.0,
                ),
            )
            counts["app_security_findings"] = await _insert_if_absent(
                session,
                AppSecurityFindingORM,
                "seed-app-find-0001",
                AppSecurityFindingORM(
                    id="seed-app-find-0001",
                    finding_id="app-find-seed-0001",
                    tenant_id=tenant_id,
                    assessment_id="app-assess-seed-0001",
                    rule_id="DOMD-HDR-001",
                    severity="medium",
                    confidence="confirmed",
                    resource="gateway/headers",
                    evidence=f"[{SEED_TAG}] Missing Content-Security-Policy header on demo response.",
                    rationale="Missing CSP increases XSS exposure.",
                    remediation="Configure strict Content-Security-Policy header.",
                ),
            )

            # 3. DOM-E Cloud Security
            counts["cloud_security_assessments"] = await _insert_if_absent(
                session,
                CloudSecurityAssessmentORM,
                "seed-cloud-assess-0001",
                CloudSecurityAssessmentORM(
                    id="seed-cloud-assess-0001",
                    assessment_id="cloud-assess-seed-0001",
                    tenant_id=tenant_id,
                    assessed_at=now,
                    provider="aws",
                    resources_inspected=5,
                    findings_count=1,
                    posture_score=80.0,
                ),
            )
            counts["cloud_security_findings"] = await _insert_if_absent(
                session,
                CloudSecurityFindingORM,
                "seed-cloud-find-0001",
                CloudSecurityFindingORM(
                    id="seed-cloud-find-0001",
                    finding_id="cloud-find-seed-0001",
                    tenant_id=tenant_id,
                    assessment_id="cloud-assess-seed-0001",
                    rule_id="DOME-S3-001",
                    resource_type="s3_bucket",
                    resource_id="s3://demo-audit-bucket",
                    severity="high",
                    provider="aws",
                    finding=f"[{SEED_TAG}] Public Read ACL Detected on Demo Bucket",
                    evidence="Synthetic cloud snapshot: ACL=public-read",
                    recommendation="Enable S3 Block Public Access.",
                ),
            )

            # 4. DOM-F Data Security
            counts["data_security_assessments"] = await _insert_if_absent(
                session,
                DataSecurityAssessmentORM,
                "seed-data-assess-0001",
                DataSecurityAssessmentORM(
                    id="seed-data-assess-0001",
                    assessment_id="data-assess-seed-0001",
                    tenant_id=tenant_id,
                    assessed_at=now,
                    classification="confidential",
                    total_pii_detections=1,
                    risk_score=50.0,
                ),
            )
            counts["data_security_findings"] = await _insert_if_absent(
                session,
                DataSecurityFindingORM,
                "seed-data-find-0001",
                DataSecurityFindingORM(
                    id="seed-data-find-0001",
                    finding_id="data-find-seed-0001",
                    tenant_id=tenant_id,
                    assessment_id="data-assess-seed-0001",
                    pii_type="api_key",
                    field_or_location="demo_payload.headers.x_demo_key",
                    severity="medium",
                    evidence=f"[{SEED_TAG}] Unmasked synthetic token pattern detected.",
                    recommendation="Store secrets in vault/env rather than plaintext.",
                ),
            )

            # 5. DOM-I AI Security
            counts["ai_security_assessments"] = await _insert_if_absent(
                session,
                AiSecurityAssessmentORM,
                "seed-ai-assess-0001",
                AiSecurityAssessmentORM(
                    id="seed-ai-assess-0001",
                    assessment_id="ai-assess-seed-0001",
                    tenant_id=tenant_id,
                    assessed_at=now,
                    samples_analyzed=10,
                    findings_count=1,
                    prompt_injection_detections=1,
                    risk_score=65.0,
                ),
            )
            counts["ai_security_findings"] = await _insert_if_absent(
                session,
                AiSecurityFindingORM,
                "seed-ai-find-0001",
                AiSecurityFindingORM(
                    id="seed-ai-find-0001",
                    finding_id="ai-find-seed-0001",
                    tenant_id=tenant_id,
                    assessment_id="ai-assess-seed-0001",
                    category="prompt_injection",
                    severity="high",
                    source="demo-soc-assistant",
                    evidence=f"[{SEED_TAG}] Indirect prompt injection pattern blocked in telemetry.",
                    recommendation="Apply strict input sanitization and HITL gating.",
                ),
            )

            # 6. DOM-K Zero Trust
            counts["zero_trust_evaluations"] = await _insert_if_absent(
                session,
                ZeroTrustEvaluationORM,
                "seed-zt-eval-0001",
                ZeroTrustEvaluationORM(
                    id="seed-zt-eval-0001",
                    evaluation_id="zt-eval-seed-0001",
                    tenant_id=tenant_id,
                    subject_id="seed-user-demo",
                    evaluated_at=now,
                    trust_score=78.5,
                    access_recommendation="STEP_UP_MFA",
                    signals_evaluated=4,
                    signals_satisfied=3,
                ),
            )
            counts["zero_trust_findings"] = await _insert_if_absent(
                session,
                ZeroTrustFindingORM,
                "seed-zt-find-0001",
                ZeroTrustFindingORM(
                    id="seed-zt-find-0001",
                    finding_id="zt-find-seed-0001",
                    tenant_id=tenant_id,
                    evaluation_id="zt-eval-seed-0001",
                    signal="device_compliant",
                    satisfied=False,
                    weight=0.25,
                    severity="medium",
                    evidence=f"[{SEED_TAG}] Unverified endpoint posture requires MFA step-up.",
                    recommendation="Verify device posture before granting privileged access.",
                ),
            )

            # 7. DOM-G Email Security
            counts["email_security_assessments"] = await _insert_if_absent(
                session,
                EmailSecurityAssessmentORM,
                "seed-email-assess-0001",
                EmailSecurityAssessmentORM(
                    id="seed-email-assess-0001",
                    assessment_id="email-assess-seed-0001",
                    tenant_id=tenant_id,
                    assessed_at=now,
                    emails_analyzed=5,
                    findings_count=1,
                    high_risk_count=1,
                ),
            )
            counts["email_security_findings"] = await _insert_if_absent(
                session,
                EmailSecurityFindingORM,
                "seed-email-find-0001",
                EmailSecurityFindingORM(
                    id="seed-email-find-0001",
                    finding_id="email-find-seed-0001",
                    tenant_id=tenant_id,
                    assessment_id="email-assess-seed-0001",
                    indicator="spoofed_domain",
                    severity="high",
                    evidence=f"[{SEED_TAG}] SPF=fail, DMARC=fail on inbound lab sample.",
                    recommendation="Enforce DMARC p=reject and DKIM signing.",
                ),
            )

            # 8. DOM-J IoT Security
            counts["iot_security_assessments"] = await _insert_if_absent(
                session,
                IotSecurityAssessmentORM,
                "seed-iot-assess-0001",
                IotSecurityAssessmentORM(
                    id="seed-iot-assess-0001",
                    assessment_id="iot-assess-seed-0001",
                    tenant_id=tenant_id,
                    assessed_at=now,
                    devices_inspected=3,
                    findings_count=1,
                    critical_count=0,
                    risk_score=40.0,
                ),
            )
            counts["iot_security_findings"] = await _insert_if_absent(
                session,
                IotSecurityFindingORM,
                "seed-iot-find-0001",
                IotSecurityFindingORM(
                    id="seed-iot-find-0001",
                    finding_id="iot-find-seed-0001",
                    tenant_id=tenant_id,
                    assessment_id="iot-assess-seed-0001",
                    category="unencrypted_protocol",
                    severity="medium",
                    device_id="demo-plc-sensor-01",
                    protocol="modbus",
                    evidence=f"[{SEED_TAG}] Unencrypted Modbus/TCP telemetry observed.",
                    recommendation="Segment OT VLAN and restrict Modbus/TCP peers.",
                ),
            )

            # 9. DOM-L Mobile Security
            counts["mobile_security_assessments"] = await _insert_if_absent(
                session,
                MobileSecurityAssessmentORM,
                "seed-mob-assess-0001",
                MobileSecurityAssessmentORM(
                    id="seed-mob-assess-0001",
                    assessment_id="mob-assess-seed-0001",
                    tenant_id=tenant_id,
                    assessed_at=now,
                    devices_inspected=4,
                    compliant_devices=3,
                    non_compliant_devices=1,
                    findings_count=1,
                    fleet_risk_score=25.0,
                ),
            )
            counts["mobile_security_findings"] = await _insert_if_absent(
                session,
                MobileSecurityFindingORM,
                "seed-mob-find-0001",
                MobileSecurityFindingORM(
                    id="seed-mob-find-0001",
                    finding_id="mob-find-seed-0001",
                    tenant_id=tenant_id,
                    assessment_id="mob-assess-seed-0001",
                    category="outdated_os",
                    severity="low",
                    device_id="demo-ios-device-01",
                    evidence=f"[{SEED_TAG}] Outdated OS patch level on demo device.",
                    recommendation="Apply latest mobile OS security update.",
                ),
            )

            # 10. DOM-M Compliance
            counts["compliance_assessments"] = await _insert_if_absent(
                session,
                ComplianceAssessmentORM,
                "seed-comp-assess-0001",
                ComplianceAssessmentORM(
                    id="seed-comp-assess-0001",
                    assessment_id="comp-assess-seed-0001",
                    tenant_id=tenant_id,
                    assessed_at=now,
                    framework="nist_csf",
                    total_controls=1,
                    implemented=1,
                    partially_implemented=0,
                    not_implemented=0,
                    compliance_percentage=100.0,
                ),
            )
            counts["compliance_controls"] = await _insert_if_absent(
                session,
                ComplianceControlORM,
                "seed-comp-ctrl-0001",
                ComplianceControlORM(
                    id="seed-comp-ctrl-0001",
                    finding_id="comp-ctrl-seed-0001",
                    tenant_id=tenant_id,
                    assessment_id="comp-assess-seed-0001",
                    control_id="DE.CM-01",
                    framework="nist_csf",
                    title="Networks and physical environment monitored for potential cybersecurity events",
                    status="implemented",
                    severity="low",
                    evidence=f"[{SEED_TAG}] Continuous FIM & SIEM monitoring enabled.",
                    gap_description="",
                    remediation="",
                ),
            )

            # 11. DOM-N Fleet
            counts["fleet_nodes"] = await _insert_if_absent(
                session,
                FleetNodeORM,
                "seed-fleet-node-0001",
                FleetNodeORM(
                    id="seed-fleet-node-0001",
                    node_id="fleet-node-seed-0001",
                    tenant_id=tenant_id,
                    hostname="aegis-demo-node-01",
                    platform="windows",
                    agent_version="0.1.0-demo",
                    posture_status="healthy",
                    approval_gate="HITL_REQUIRED",
                    notes=f"[{SEED_TAG}] Synthetic demo fleet node.",
                    last_seen_at=now,
                ),
            )

            # 12. Orchestration Playbook (advisory draft only)
            pb_exists = (
                await session.execute(select(OrchPlaybook.id).where(OrchPlaybook.playbook_id == "pb-seed-fim-triage"))
            ).scalar_one_or_none()
            if pb_exists is None:
                session.add(
                    OrchPlaybook(
                        playbook_id="pb-seed-fim-triage",
                        tenant_id=tenant_id,
                        name=f"[{SEED_TAG}] FIM Alert Triage (HITL Gated)",
                        description="Synthetic demonstration playbook; requires human approval.",
                        lifecycle_state="DRAFT",
                        trigger_domain="ENDPOINT_FIM",
                        is_system_template=False,
                        created_by="seed_sample_events",
                    )
                )
                counts["orch_playbooks"] = 1
            else:
                counts["orch_playbooks"] = 0

            # 13. Threat Intel & Network NDR (PG16 tables)
            res_ti = await session.execute(
                text(
                    "INSERT INTO threat_intel_indicators "
                    "(indicator_id, indicator_type, value, confidence, threat_actor, malware_family, "
                    "mitre_attack_techniques, source_id, source_name, tenant_id, valid_from, is_revoked, description) "
                    "VALUES (:iid, 'IP', '203.0.113.99', 0.90, 'SYNTHETIC-ACTOR', 'DEMO-RAT', "
                    "'[\"T1071\"]', 'feed_aegis_core_global', 'AEGIS Demo Feed', :tid, :vf, false, :desc) "
                    "ON CONFLICT (indicator_id) DO NOTHING"
                ),
                {
                    "iid": "ind-seed-demo-0001",
                    "tid": tenant_id,
                    "vf": now,
                    "desc": f"[{SEED_TAG}] RFC 5737 TEST-NET-3 documentation IP indicator.",
                },
            )
            counts["threat_intel_indicators"] = res_ti.rowcount or 0

            res_dns = await session.execute(
                text(
                    "INSERT INTO dns_security_logs "
                    "(log_id, tenant_id, src_ip, query_name, record_type, shannon_entropy, "
                    "is_tunneling_suspect, advisory_reason, observed_at) "
                    "VALUES (:lid, :tid, '192.0.2.50', 'xk9q2m7v4p.demo-tunnel.example', 'TXT', 3.92, "
                    "true, :reason, :obs) ON CONFLICT (log_id) DO NOTHING"
                ),
                {
                    "lid": "dns-seed-demo-0001",
                    "tid": tenant_id,
                    "reason": f"[{SEED_TAG}] Elevated subdomain Shannon entropy.",
                    "obs": now,
                },
            )
            counts["dns_security_logs"] = res_dns.rowcount or 0

    return {"mode": "seed", "tenant_id": tenant_id, "label": SEED_TAG, "inserted": counts}


async def rollback_demo_data(tenant_id: str) -> Dict[str, Any]:
    """Delete ONLY deterministic synthetic records created by seed_sample_events.py."""
    deleted: Dict[str, int] = {}
    rule4_alert_id = deterministic_alert_id(tenant_id, "RULE-004", [SEED_FIM_EVENT_ID])

    async with AsyncSessionLocal() as session:
        async with session.begin():
            await _set_rls_tenant(session, tenant_id)

            r = await session.execute(
                delete(SIEMAlertORM).where(SIEMAlertORM.tenant_id == tenant_id, SIEMAlertORM.alert_id == rule4_alert_id)
            )
            deleted["siem_alerts"] = r.rowcount or 0

            r = await session.execute(
                delete(SIEMIncidentORM).where(
                    SIEMIncidentORM.tenant_id == tenant_id,
                    SIEMIncidentORM.title.contains(SEED_DEVICE_ID),
                )
            )
            deleted["siem_incidents"] = r.rowcount or 0

            r = await session.execute(
                delete(SIEMEventORM).where(SIEMEventORM.tenant_id == tenant_id, SIEMEventORM.event_id == SEED_FIM_EVENT_ID)
            )
            deleted["siem_events"] = r.rowcount or 0

            r = await session.execute(
                delete(FIMEventORM).where(FIMEventORM.tenant_id == tenant_id, FIMEventORM.event_id == SEED_FIM_EVENT_ID)
            )
            deleted["fim_events"] = r.rowcount or 0

            r = await session.execute(
                delete(EndpointORM).where(EndpointORM.tenant_id == tenant_id, EndpointORM.id == "seed-ep-0001")
            )
            deleted["endpoints"] = r.rowcount or 0

            for tbl_cls, sid in [
                (AppSecurityFindingORM, "seed-app-find-0001"),
                (AppSecurityAssessmentORM, "seed-app-assess-0001"),
                (CloudSecurityFindingORM, "seed-cloud-find-0001"),
                (CloudSecurityAssessmentORM, "seed-cloud-assess-0001"),
                (DataSecurityFindingORM, "seed-data-find-0001"),
                (DataSecurityAssessmentORM, "seed-data-assess-0001"),
                (AiSecurityFindingORM, "seed-ai-find-0001"),
                (AiSecurityAssessmentORM, "seed-ai-assess-0001"),
                (ZeroTrustFindingORM, "seed-zt-find-0001"),
                (ZeroTrustEvaluationORM, "seed-zt-eval-0001"),
                (EmailSecurityFindingORM, "seed-email-find-0001"),
                (EmailSecurityAssessmentORM, "seed-email-assess-0001"),
                (IotSecurityFindingORM, "seed-iot-find-0001"),
                (IotSecurityAssessmentORM, "seed-iot-assess-0001"),
                (MobileSecurityFindingORM, "seed-mob-find-0001"),
                (MobileSecurityAssessmentORM, "seed-mob-assess-0001"),
                (ComplianceControlORM, "seed-comp-ctrl-0001"),
                (ComplianceAssessmentORM, "seed-comp-assess-0001"),
                (FleetNodeORM, "seed-fleet-node-0001"),
            ]:
                res = await session.execute(delete(tbl_cls).where(tbl_cls.id == sid))
                deleted[tbl_cls.__tablename__] = res.rowcount or 0

            res_pb = await session.execute(
                delete(OrchPlaybook).where(OrchPlaybook.playbook_id == "pb-seed-fim-triage")
            )
            deleted["orch_playbooks"] = res_pb.rowcount or 0

            res_ti = await session.execute(
                text("DELETE FROM threat_intel_indicators WHERE indicator_id = 'ind-seed-demo-0001' AND tenant_id = :tid"),
                {"tid": tenant_id},
            )
            deleted["threat_intel_indicators"] = res_ti.rowcount or 0

            res_dns = await session.execute(
                text("DELETE FROM dns_security_logs WHERE log_id = 'dns-seed-demo-0001' AND tenant_id = :tid"),
                {"tid": tenant_id},
            )
            deleted["dns_security_logs"] = res_dns.rowcount or 0

    return {"mode": "rollback", "tenant_id": tenant_id, "deleted": deleted}


def main() -> None:
    parser = argparse.ArgumentParser(description="AEGIS ONE Idempotent Synthetic Sample Data Seeder")
    parser.add_argument("--tenant-id", default=DEFAULT_TENANT_ID, help="Target tenant ID")
    parser.add_argument("--dry-run", action="store_true", help="Preview seed plan without writing to DB")
    parser.add_argument("--rollback", action="store_true", help="Remove only records created by this seeder")
    args = parser.parse_args()

    async def _run() -> None:
        try:
            if args.rollback:
                res = await rollback_demo_data(args.tenant_id)
            else:
                res = await seed_demo_data(args.tenant_id, dry_run=args.dry_run)
            print(json.dumps(res, indent=2))
        finally:
            await engine.dispose()

    asyncio.run(_run())


if __name__ == "__main__":
    main()
