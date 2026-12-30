"""AEGIS ONE — API v1 Master Router.

Aggregates all version 1 endpoints under the /api/v1 prefix.
"""

from fastapi import APIRouter

from backend.app.api.v1.endpoints import (
    admin,
    ai_security,
    api_security,
    app_security,
    auth,
    backup,
    cloud_security,
    compliance,
    data_security,
    deception,
    email_security,
    endpoint_security,
    fleet,
    health,
    iot_security,
    ir_lab,
    mobile_security,
    network,
    orchestration_approvals,
    orchestration_connectors,
    orchestration_outcomes,
    orchestration_playbooks,
    orchestration_policy,
    orchestration_runs,
    orchestration_triggers,
    phishing_lab,
    siem,
    soc_lab,
    threat_intel,
    zero_trust,
)

api_router = APIRouter()

# Register sub-routers
api_router.include_router(health.router, tags=["Health & Diagnostics"])
api_router.include_router(auth.router, prefix="/auth", tags=["Authentication"])
api_router.include_router(admin.router, prefix="/admin", tags=["Administration & Audit"])
api_router.include_router(endpoint_security.router, tags=["Endpoint Security"])
api_router.include_router(siem.router, prefix="/siem", tags=["SIEM & Threat Detection"])
# Phase 7: Threat Intelligence, Security Graph, HITL, and AI Analysis endpoints
api_router.include_router(
    threat_intel.router,
    prefix="/threat-intel",
    tags=["Threat Intelligence & Security Graph"],
)
# Phase 8: Network Security & Passive NDR endpoints
api_router.include_router(
    network.router,
    prefix="/network",
    tags=["Network Security & NDR"],
)
# Phase 8.7: Deception Technology & Honeypots
api_router.include_router(
    deception.router,
    tags=["Deception Technology & Honeypots"],
)
# Phase 9: Automated Orchestration & Playbooks
api_router.include_router(orchestration_policy.router, tags=["Orchestration Policy"])
api_router.include_router(orchestration_playbooks.router, tags=["Orchestration Playbooks"])
api_router.include_router(orchestration_triggers.router, tags=["Orchestration Triggers"])
api_router.include_router(orchestration_runs.router, tags=["Orchestration Runs"])
api_router.include_router(orchestration_approvals.router, tags=["Orchestration Approvals"])
api_router.include_router(orchestration_connectors.router, tags=["Orchestration Connectors"])
api_router.include_router(orchestration_outcomes.router, tags=["Orchestration Outcomes"])
# DOM-D: API Security Posture
api_router.include_router(
    api_security.router,
    prefix="/api-security",
    tags=["API Security Posture"],
)
# DOM-D: Application & Web Security
api_router.include_router(
    app_security.router,
    prefix="/app-security",
    tags=["Application & Web Security"],
)
# DOM-F: Data Security & Privacy
api_router.include_router(
    data_security.router,
    prefix="/data-security",
    tags=["Data Security & Privacy"],
)
# DOM-E: Cloud & Infrastructure Security
api_router.include_router(
    cloud_security.router,
    prefix="/cloud-security",
    tags=["Cloud & Infrastructure Security"],
)
# DOM-I: AI Security
api_router.include_router(
    ai_security.router,
    prefix="/ai-security",
    tags=["AI Security"],
)
# DOM-K: Zero Trust Architecture
api_router.include_router(
    zero_trust.router,
    prefix="/zero-trust",
    tags=["Zero Trust Architecture"],
)
# DOM-G: Email, Browser & Human Security
api_router.include_router(
    email_security.router,
    prefix="/email-security",
    tags=["Email, Browser & Human Security"],
)
# DOM-J: IoT / OT / ICS Security
api_router.include_router(
    iot_security.router,
    prefix="/iot-security",
    tags=["IoT / OT / ICS Security"],
)
# DOM-M: Compliance, Audit & Continuous Governance
api_router.include_router(
    compliance.router,
    prefix="/compliance",
    tags=["Compliance & Governance"],
)
# DOM-N: Enterprise & Fleet Management
api_router.include_router(
    fleet.router,
    prefix="/fleet",
    tags=["Enterprise & Fleet Management"],
)
# DOM-L: Mobile Security Sensors
api_router.include_router(
    mobile_security.router,
    prefix="/mobile-security",
    tags=["Mobile Security Sensors"],
)
# Module 17: Advanced SOC Home Lab
api_router.include_router(
    soc_lab.router,
    prefix="/soc-lab",
    tags=["Advanced SOC Home Lab"],
)
# Module 18: Phishing Investigation Lab
api_router.include_router(
    phishing_lab.router,
    prefix="/phishing-lab",
    tags=["Phishing Investigation Lab"],
)
# Module 19: Incident Response Lab
api_router.include_router(
    ir_lab.router,
    prefix="/ir-lab",
    tags=["Incident Response Lab"],
)
# Module 16: Read-Only Backup & Recovery Inventory
api_router.include_router(
    backup.router,
    prefix="/backup",
    tags=["Backup & Recovery Inventory"],
)
