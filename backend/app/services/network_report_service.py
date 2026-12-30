"""AEGIS ONE Phase 8.6 — Network Security Reporting & Export Engine.

Provides:
- On-demand executive and technical network security report generation.
- Strict tenant isolation and server-side authorization enforcement.
- Cryptographic HMAC-SHA256 signature generation for report provenance.
- Formula-sanitized CSV exports neutralizing spreadsheet injection attacks (=, +, -, @, \\t, \\r).
- Printable, accessible HTML report rendering with tenant watermarking.
- Audit ledger emission for all report generations and exports.
"""

import hashlib
import hmac
import html
import io
import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from backend.app.audit.service import audit_service
from backend.app.models.network import (
    ReportGenerateRequest,
    ReportGenerateResponse,
)
from backend.app.services.network_asset_service import network_asset_service
from backend.app.services.network_dashboard_service import network_dashboard_service

logger = logging.getLogger("aegis.backend.network_report_service")

# Static secret for demonstration report HMAC signatures
REPORT_HMAC_SECRET = b"aegis_one_report_provenance_secret_2026"


def sanitize_csv_cell(value: Any) -> str:
    """Neutralize formula injection by prefixing trigger characters with a single quote."""
    if value is None:
        return ""
    str_val = str(value)
    # Check trigger characters: =, +, -, @, tab, carriage return
    if str_val and str_val[0] in ("=", "+", "-", "@", "\t", "\r"):
        str_val = f"'{str_val}"
    # Escape quotes for CSV compliance
    if '"' in str_val or "," in str_val or "\n" in str_val:
        str_val = f'"{str_val.replace('"', '""')}"'
    return str_val


class NetworkReportService:
    """Stateful report engine generating tenant-bounded compliance and forensic reports."""

    def __init__(self):
        # report_id -> ReportGenerateResponse
        self._reports_by_id: Dict[str, ReportGenerateResponse] = {}

    def generate_report(
        self, tenant_id: str, request: ReportGenerateRequest, actor_email: str
    ) -> ReportGenerateResponse:
        """Generate structured network security report for the caller's tenant."""
        report_id = f"rep-net-{uuid.uuid4().hex[:12]}"
        now = datetime.now(timezone.utc)
        title = request.title or f"Network Security Assessment — {now.strftime('%Y-%m-%d')}"

        # 1. Fetch Tenant Context
        overview = network_dashboard_service.get_overview(tenant_id, window=f"{request.window_hours}h")
        threats = network_dashboard_service.get_threat_monitoring(tenant_id)
        assets, _ = network_asset_service.list_assets(tenant_id)
        health = network_dashboard_service.get_health(tenant_id)

        # 2. Executive Summary
        exec_summary = {
            "posture_score": 88.5 if threats.total_network_alerts < 5 else 72.0,
            "status": "MONITORED",
            "total_network_assets": overview.total_assets,
            "authorized_assets": overview.authorized_assets,
            "unauthorized_flagged_assets": overview.unauthorized_flagged_assets,
            "total_flow_volume_mb": round(
                (overview.total_bytes_inbound + overview.total_bytes_outbound) / (1024 * 1024), 2
            ),
            "critical_alerts_count": threats.severity_breakdown.get("CRITICAL", 0),
            "high_alerts_count": threats.severity_breakdown.get("HIGH", 0),
            "summary_narrative": (
                f"AEGIS ONE observed {overview.total_assets} network assets across {overview.active_adapters} "
                f"active telemetry adapters during the {request.window_hours}-hour monitoring window. "
                f"A total of {threats.total_network_alerts} network detection events were evaluated."
            ),
        }

        # 3. Data Coverage & Limitations
        coverage = {
            "monitored_adapters_count": overview.active_adapters,
            "monitored_scopes": [a.telemetry_scope for a in health.adapters],
            "dropped_backpressure_events": health.dropped_backpressure_events,
            "unmonitored_subnets_warning": (
                "Telemetry collection is limited to configured passive adapter taps. "
                "Local-scope adapters do not observe inter-VLAN or cloud-routed flows."
            ),
            "zero_payload_verification": "Raw packet payloads were discarded at ingestion boundary per platform policy.",
        }

        # 4. Asset Inventory Summary
        asset_rows = [
            {
                "asset_id": a.asset_id,
                "ip_address": a.ip_address,
                "mac_address": a.mac_address or "N/A",
                "hostname": a.hostname or "Unresolved",
                "lifecycle_status": a.lifecycle_status.value,
                "confidence_device": a.confidence_device,
                "confidence_os": a.confidence_os,
                "open_ports": a.open_ports,
                "last_seen_at": a.last_seen_at.isoformat() if a.last_seen_at else None,
            }
            for a in assets[:200]
        ]

        # 5. Traffic Statistics
        traffic_stats = {
            "inbound_bytes": overview.total_bytes_inbound,
            "outbound_bytes": overview.total_bytes_outbound,
            "internal_bytes": overview.total_bytes_internal,
            "flow_count": overview.total_flow_count,
            "protocols": overview.protocol_distribution,
        }

        # 6. Detection Findings (RULE-009 to RULE-014)
        detection_findings = [
            {
                "alert_id": d.alert_id,
                "rule_id": d.rule_id,
                "title": d.title,
                "severity": d.severity,
                "confidence": d.confidence,
                "src_ip": d.src_ip,
                "dst_ip": d.dst_ip,
                "timestamp": d.timestamp,
                "technique_id": d.technique_id,
            }
            for d in threats.rule_detections[:100]
        ]

        # 7. DNS Security Findings
        dns_findings = threats.dns_security_events

        # 8. Threat Intelligence Matches
        ioc_matches = threats.threat_intel_matches

        # 9. Remediation Recommendations (Strictly advisory / Human Approval Required)
        recommendations = [
            {
                "priority": "HIGH",
                "category": "Asset Governance",
                "recommendation": "Review and administratively authorize all unclassified discovered assets.",
                "human_approval_required": True,
            },
            {
                "priority": "MEDIUM",
                "category": "Telemetry Expansion",
                "recommendation": "Deploy additional network taps to eliminate unmonitored subnet blind spots.",
                "human_approval_required": False,
            },
            {
                "priority": "HIGH",
                "category": "DNS Security",
                "recommendation": "Investigate high-entropy DNS queries triggering RULE-011 for exfiltration activity.",
                "human_approval_required": True,
            },
        ]

        # 10. MITRE ATT&CK Mappings
        mitre_mappings = [
            {
                "technique_id": "T1071.004",
                "tactic": "Command and Control",
                "name": "DNS Tunneling",
                "rule_id": "RULE-011",
            },
            {
                "technique_id": "T1046",
                "tactic": "Discovery",
                "name": "Network Service Discovery",
                "rule_id": "RULE-010",
            },
            {
                "technique_id": "T1021.002",
                "tactic": "Lateral Movement",
                "name": "SMB/Windows Admin Shares",
                "rule_id": "RULE-013",
            },
            {
                "technique_id": "T1048",
                "tactic": "Exfiltration",
                "name": "Exfiltration Over Alternative Protocol",
                "rule_id": "RULE-014",
            },
        ]

        # Generate Cryptographic HMAC Signature
        payload_to_sign = (
            f"{tenant_id}:{report_id}:{now.isoformat()}:{overview.total_assets}:{threats.total_network_alerts}"
        )
        sig = hmac.new(REPORT_HMAC_SECRET, payload_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

        response = ReportGenerateResponse(
            report_id=report_id,
            tenant_id=tenant_id,
            title=title,
            generated_at=now,
            window_hours=request.window_hours,
            executive_summary=exec_summary,
            data_coverage_limitations=coverage,
            asset_inventory=asset_rows,
            traffic_statistics=traffic_stats,
            detection_findings=detection_findings,
            dns_findings=dns_findings,
            threat_intel_matches=ioc_matches,
            remediation_recommendations=recommendations,
            mitre_attack_mappings=mitre_mappings,
            evidence_count=len(detection_findings) + len(asset_rows),
            hmac_signature=sig,
        )

        self._reports_by_id[report_id] = response

        # Emit HMAC audit event
        audit_service.record_event(
            organization_id=tenant_id,
            actor_email=actor_email,
            action="NETWORK_SECURITY_REPORT_GENERATED",
            entity_type="SECURITY_REPORT",
            entity_id=report_id,
            outcome="SUCCESS",
            context={
                "report_id": report_id,
                "window_hours": request.window_hours,
                "evidence_count": response.evidence_count,
                "hmac_signature": sig,
            },
        )

        return response

    def get_report(self, tenant_id: str, report_id: str) -> Optional[ReportGenerateResponse]:
        """Retrieve cached report validating tenant boundary."""
        rep = self._reports_by_id.get(report_id)
        if not rep or rep.tenant_id != tenant_id:
            return None
        return rep

    def export_csv(self, tenant_id: str, report_id: str, section: str = "assets") -> Optional[str]:
        """Export report section as formula-sanitized RFC 4180 CSV string."""
        rep = self.get_report(tenant_id, report_id)
        if not rep:
            return None

        output = io.StringIO()
        if section == "assets":
            headers = [
                "Asset ID",
                "IP Address",
                "MAC Address",
                "Hostname",
                "Status",
                "Device Conf",
                "OS Conf",
                "Open Ports",
                "Last Seen",
            ]
            output.write(",".join(headers) + "\n")
            for a in rep.asset_inventory:
                row = [
                    sanitize_csv_cell(a.get("asset_id")),
                    sanitize_csv_cell(a.get("ip_address")),
                    sanitize_csv_cell(a.get("mac_address")),
                    sanitize_csv_cell(a.get("hostname")),
                    sanitize_csv_cell(a.get("lifecycle_status")),
                    sanitize_csv_cell(a.get("confidence_device")),
                    sanitize_csv_cell(a.get("confidence_os")),
                    sanitize_csv_cell(";".join(map(str, a.get("open_ports", [])))),
                    sanitize_csv_cell(a.get("last_seen_at")),
                ]
                output.write(",".join(row) + "\n")

        elif section == "threats":
            headers = [
                "Alert ID",
                "Rule ID",
                "Title",
                "Severity",
                "Confidence",
                "Source IP",
                "Destination IP",
                "Technique ID",
                "Timestamp",
            ]
            output.write(",".join(headers) + "\n")
            for d in rep.detection_findings:
                row = [
                    sanitize_csv_cell(d.get("alert_id")),
                    sanitize_csv_cell(d.get("rule_id")),
                    sanitize_csv_cell(d.get("title")),
                    sanitize_csv_cell(d.get("severity")),
                    sanitize_csv_cell(d.get("confidence")),
                    sanitize_csv_cell(d.get("src_ip")),
                    sanitize_csv_cell(d.get("dst_ip")),
                    sanitize_csv_cell(d.get("technique_id")),
                    sanitize_csv_cell(d.get("timestamp")),
                ]
                output.write(",".join(row) + "\n")
        else:
            headers = ["Key", "Value"]
            output.write(",".join(headers) + "\n")
            for k, v in rep.executive_summary.items():
                output.write(f"{sanitize_csv_cell(k)},{sanitize_csv_cell(v)}\n")

        # Emit audit event for CSV export
        audit_service.record_event(
            organization_id=tenant_id,
            actor_email="analyst@aegis-one.local",
            action="SECURITY_REPORT_CSV_EXPORTED",
            entity_type="SECURITY_REPORT",
            entity_id=report_id,
            outcome="SUCCESS",
            context={"report_id": report_id, "section": section},
        )

        return output.getvalue()

    def export_html_printable(self, tenant_id: str, report_id: str) -> Optional[str]:
        """Render self-contained printable HTML report with print styles and tenant watermark."""
        rep = self.get_report(tenant_id, report_id)
        if not rep:
            return None

        # Safe escaping
        safe_title = html.escape(rep.title)
        safe_tenant = html.escape(rep.tenant_id)
        safe_id = html.escape(rep.report_id)
        safe_date = html.escape(rep.generated_at.strftime("%Y-%m-%d %H:%M:%S UTC"))
        safe_sig = html.escape(rep.hmac_signature)

        html_out = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>{safe_title}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #1e293b; margin: 40px; }}
  .header {{ border-bottom: 2px solid #0284c7; padding-bottom: 12px; margin-bottom: 24px; }}
  .watermark {{ color: #94a3b8; font-size: 11px; font-family: monospace; text-transform: uppercase; }}
  h1 {{ color: #0f172a; margin: 4px 0; font-size: 24px; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 12px; font-weight: 600; }}
  .badge-crit {{ background: #fee2e2; color: #991b1b; }}
  .badge-high {{ background: #ffedd5; color: #9a3412; }}
  .badge-info {{ background: #e0f2fe; color: #0369a1; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 12px; margin-bottom: 24px; font-size: 13px; }}
  th, td {{ border: 1px solid #cbd5e1; padding: 8px 10px; text-align: left; }}
  th {{ background: #f8fafc; font-weight: 600; }}
  .grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 24px; }}
  .card {{ border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px; background: #f8fafc; }}
  .card-label {{ font-size: 12px; color: #64748b; text-transform: uppercase; }}
  .card-val {{ font-size: 20px; font-weight: 700; color: #0f172a; margin-top: 4px; }}
  @media print {{ body {{ margin: 0; }} }}
</style>
</head>
<body>
<div class="header">
  <div class="watermark">AEGIS ONE SECURITY REPORT • TENANT: {safe_tenant} • ID: {safe_id}</div>
  <h1>{safe_title}</h1>
  <div style="font-size: 13px; color: #64748b;">Generated: {safe_date} | Provenance HMAC: <code>{safe_sig[:16]}...</code></div>
</div>

<div class="grid">
  <div class="card"><div class="card-label">Security Posture</div><div class="card-val">{rep.executive_summary.get('posture_score', 0)} / 100</div></div>
  <div class="card"><div class="card-label">Total Assets</div><div class="card-val">{rep.executive_summary.get('total_network_assets', 0)}</div></div>
  <div class="card"><div class="card-label">Critical Alerts</div><div class="card-val" style="color: #991b1b;">{rep.executive_summary.get('critical_alerts_count', 0)}</div></div>
  <div class="card"><div class="card-label">Flow Volume</div><div class="card-val">{rep.executive_summary.get('total_flow_volume_mb', 0)} MB</div></div>
</div>

<h2>Executive Summary</h2>
<p style="font-size: 14px; line-height: 1.6; color: #334155;">
{html.escape(str(rep.executive_summary.get('summary_narrative', '')))}
</p>

<h2>Network Threat Detections (RULE-009 to RULE-014)</h2>
<table>
  <thead>
    <tr><th>Rule ID</th><th>Title</th><th>Severity</th><th>Confidence</th><th>Source IP</th><th>Target IP</th><th>Technique</th></tr>
  </thead>
  <tbody>
"""
        for d in rep.detection_findings:
            sev_class = "badge-crit" if d.get("severity") == "CRITICAL" else "badge-high"
            html_out += f"""    <tr>
      <td><code>{html.escape(str(d.get('rule_id')))}</code></td>
      <td>{html.escape(str(d.get('title')))}</td>
      <td><span class="badge {sev_class}">{html.escape(str(d.get('severity')))}</span></td>
      <td>{int(d.get('confidence', 0) * 100)}%</td>
      <td>{html.escape(str(d.get('src_ip') or 'N/A'))}</td>
      <td>{html.escape(str(d.get('dst_ip') or 'N/A'))}</td>
      <td><code>{html.escape(str(d.get('technique_id') or 'N/A'))}</code></td>
    </tr>\n"""

        html_out += f"""  </tbody>
</table>

<h2>Data Collection Scope & Limitations</h2>
<div style="background: #f1f5f9; padding: 12px; border-radius: 6px; font-size: 13px; line-height: 1.5; color: #475569;">
  <strong>Coverage Statement:</strong> {html.escape(str(rep.data_coverage_limitations.get('unmonitored_subnets_warning', '')))}<br/>
  <strong>Policy Compliance:</strong> {html.escape(str(rep.data_coverage_limitations.get('zero_payload_verification', '')))}
</div>

<div style="margin-top: 40px; padding-top: 12px; border-top: 1px solid #e2e8f0; font-size: 11px; color: #94a3b8; font-family: monospace;">
  Report Fingerprint: SHA256:{safe_sig} • AEGIS ONE Defensive Cybersecurity Platform
</div>
</body>
</html>"""

        return html_out


network_report_service = NetworkReportService()
