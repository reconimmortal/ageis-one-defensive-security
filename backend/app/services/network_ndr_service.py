"""AEGIS ONE Phase 8.2-8.4 — Passive NDR Core Service.

Implements:
- 8.2: Passive flow session aggregation & lateral-movement candidate rollup (network_flow_rollups).
- 8.3: Deterministic protocol anomaly detection (cleartext protocols, port-scan fanout, egress asymmetry).
- 8.4: Passive DNS tunneling/DGA entropy analysis (dns_security_logs) & passive TLS profiling.

Strict defensive-only boundaries:
- Zero active scanning, zero packet injection, zero automated blocking.
"""

from __future__ import annotations

import ipaddress
import logging
import math
import uuid
from collections import Counter
from datetime import datetime, timezone
from typing import Dict, List, Optional, Set, Tuple

from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncEngine

from backend.app.audit.service import audit_service
from backend.app.db.sqlite_persistence import extract_sqlite_path, open_sqlite_if_ready

logger = logging.getLogger("aegis.backend.network_ndr_service")

CLEARTEXT_PORTS = {21: "FTP", 23: "TELNET", 80: "HTTP", 110: "POP3", 143: "IMAP"}
LATERAL_PORTS = {22, 135, 139, 445, 3389, 5985, 5986}
DEPRECATED_TLS_VERSIONS = {"SSLv3", "TLSv1.0", "TLSv1.1"}


class FlowObservation(BaseModel):
    src_ip: str
    dst_ip: str
    dst_port: int = Field(ge=0, le=65535)
    protocol: str = Field(default="TCP")
    bytes_in: int = Field(default=0, ge=0)
    bytes_out: int = Field(default=0, ge=0)
    observed_at: Optional[str] = None


class FlowRollupRecord(BaseModel):
    rollup_id: str
    tenant_id: str
    src_ip: str
    dst_ip: str
    dst_port: int
    protocol: str
    flow_count: int
    bytes_in: int
    bytes_out: int
    is_lateral_candidate: bool
    first_seen_at: str
    last_seen_at: str


class ProtocolAnomalyFinding(BaseModel):
    finding_id: str
    rule_id: str
    severity: str
    src_ip: str
    dst_ip: Optional[str] = None
    dst_port: Optional[int] = None
    protocol: str
    description: str
    advisory_only: bool = True


class DnsQueryObservation(BaseModel):
    src_ip: str
    query_name: str = Field(min_length=1, max_length=512)
    record_type: str = Field(default="A", max_length=16)


class DnsSecurityLogRecord(BaseModel):
    log_id: str
    tenant_id: str
    src_ip: str
    query_name: str
    record_type: str
    shannon_entropy: float
    is_tunneling_suspect: bool
    advisory_reason: Optional[str] = None
    observed_at: str


class TlsHandshakeObservation(BaseModel):
    src_ip: str
    dst_ip: str
    dst_port: int = Field(default=443, ge=1, le=65535)
    tls_version: str
    cipher_suite: Optional[str] = None
    sni: Optional[str] = None
    is_self_signed: bool = False
    is_expired: bool = False
    ja3_hash: Optional[str] = None


class TlsProfileFinding(BaseModel):
    profile_id: str
    tenant_id: str
    src_ip: str
    dst_ip: str
    dst_port: int
    tls_version: str
    sni: Optional[str] = None
    ja3_hash: Optional[str] = None
    risk_flags: List[str]
    severity: str
    advisory_only: bool = True


def _is_private_ip(ip_str: str) -> bool:
    try:
        return ipaddress.ip_address(ip_str).is_private
    except ValueError:
        return False


def compute_shannon_entropy(value: str) -> float:
    """Compute Shannon entropy (bits/char) for passive DNS label analysis."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return round(-sum((c / length) * math.log2(c / length) for c in counts.values()), 4)


class NetworkNDRService:
    """Passive NDR Core service covering Milestones 8.2, 8.3, and 8.4."""

    def __init__(self, db_url: Optional[str] = None) -> None:
        self._rollups_by_tenant: Dict[str, Dict[Tuple[str, str, int, str], FlowRollupRecord]] = {}
        self._dns_logs_by_tenant: Dict[str, List[DnsSecurityLogRecord]] = {}
        self._tls_profiles_by_tenant: Dict[str, List[TlsProfileFinding]] = {}
        self._sqlite_path: Optional[str] = extract_sqlite_path(db_url)

    def configure_persistence(self, db_url: Optional[str]) -> None:
        self._sqlite_path = extract_sqlite_path(db_url)

    def load_from_db(self) -> int:
        loaded = 0
        with open_sqlite_if_ready(self._sqlite_path, "network_flow_rollups") as conn:
            if conn is not None:
                for row in conn.execute(
                    "SELECT rollup_id, tenant_id, src_ip, dst_ip, dst_port, protocol, "
                    "flow_count, bytes_in, bytes_out, is_lateral_candidate, first_seen_at, last_seen_at "
                    "FROM network_flow_rollups"
                ).fetchall():
                    rec = FlowRollupRecord(
                        rollup_id=row[0],
                        tenant_id=row[1],
                        src_ip=row[2],
                        dst_ip=row[3],
                        dst_port=row[4],
                        protocol=row[5],
                        flow_count=row[6],
                        bytes_in=row[7],
                        bytes_out=row[8],
                        is_lateral_candidate=bool(row[9]),
                        first_seen_at=row[10],
                        last_seen_at=row[11],
                    )
                    key = (rec.src_ip, rec.dst_ip, rec.dst_port, rec.protocol)
                    self._rollups_by_tenant.setdefault(rec.tenant_id, {})[key] = rec
                    loaded += 1

        with open_sqlite_if_ready(self._sqlite_path, "dns_security_logs") as conn:
            if conn is not None:
                for row in conn.execute(
                    "SELECT log_id, tenant_id, src_ip, query_name, record_type, shannon_entropy, "
                    "is_tunneling_suspect, advisory_reason, observed_at FROM dns_security_logs ORDER BY observed_at ASC"
                ).fetchall():
                    dns_rec = DnsSecurityLogRecord(
                        log_id=row[0],
                        tenant_id=row[1],
                        src_ip=row[2],
                        query_name=row[3],
                        record_type=row[4],
                        shannon_entropy=row[5],
                        is_tunneling_suspect=bool(row[6]),
                        advisory_reason=row[7],
                        observed_at=row[8],
                    )
                    self._dns_logs_by_tenant.setdefault(dns_rec.tenant_id, []).append(dns_rec)
                    loaded += 1
        return loaded

    async def aload_from_db(self, engine: AsyncEngine) -> int:
        self.configure_persistence(engine.url.render_as_string(hide_password=False))
        if engine.dialect.name != "postgresql":
            return self.load_from_db()

        from sqlalchemy import text

        loaded = 0
        try:
            async with engine.connect() as conn:
                rollups = (
                    await conn.execute(
                        text(
                            "SELECT rollup_id, tenant_id, src_ip, dst_ip, dst_port, protocol, flow_count, "
                            "bytes_in, bytes_out, is_lateral_candidate, first_seen_at, last_seen_at "
                            "FROM network_flow_rollups ORDER BY last_seen_at ASC"
                        )
                    )
                ).fetchall()
                for row in rollups:
                    rec = FlowRollupRecord(
                        rollup_id=row[0],
                        tenant_id=row[1],
                        src_ip=row[2],
                        dst_ip=row[3],
                        dst_port=row[4],
                        protocol=row[5],
                        flow_count=row[6],
                        bytes_in=row[7],
                        bytes_out=row[8],
                        is_lateral_candidate=bool(row[9]),
                        first_seen_at=row[10].isoformat() if hasattr(row[10], "isoformat") else str(row[10]),
                        last_seen_at=row[11].isoformat() if hasattr(row[11], "isoformat") else str(row[11]),
                    )
                    self._rollups_by_tenant.setdefault(rec.tenant_id, {})[
                        (rec.src_ip, rec.dst_ip, rec.dst_port, rec.protocol)
                    ] = rec
                    loaded += 1

                dns_rows = (
                    await conn.execute(
                        text(
                            "SELECT log_id, tenant_id, src_ip, query_name, record_type, shannon_entropy, "
                            "is_tunneling_suspect, advisory_reason, observed_at "
                            "FROM dns_security_logs ORDER BY observed_at ASC"
                        )
                    )
                ).fetchall()
                for row in dns_rows:
                    dns_rec = DnsSecurityLogRecord(
                        log_id=row[0],
                        tenant_id=row[1],
                        src_ip=row[2],
                        query_name=row[3],
                        record_type=row[4],
                        shannon_entropy=row[5],
                        is_tunneling_suspect=bool(row[6]),
                        advisory_reason=row[7] or "",
                        observed_at=row[8].isoformat() if hasattr(row[8], "isoformat") else str(row[8]),
                    )
                    existing_ids = {d.log_id for d in self._dns_logs_by_tenant.get(dns_rec.tenant_id, [])}
                    if dns_rec.log_id not in existing_ids:
                        self._dns_logs_by_tenant.setdefault(dns_rec.tenant_id, []).append(dns_rec)
                        loaded += 1
        except Exception as exc:
            logger.warning(f"NetworkNDR PG load skipped: {exc}")
        return loaded

    def _persist_rollup(self, rec: FlowRollupRecord) -> None:
        with open_sqlite_if_ready(self._sqlite_path, "network_flow_rollups") as conn:
            if conn is None:
                return
            conn.execute(
                "INSERT INTO network_flow_rollups "
                "(rollup_id, tenant_id, src_ip, dst_ip, dst_port, protocol, flow_count, bytes_in, "
                "bytes_out, is_lateral_candidate, first_seen_at, last_seen_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(rollup_id) DO UPDATE SET "
                "flow_count=excluded.flow_count, bytes_in=excluded.bytes_in, bytes_out=excluded.bytes_out, "
                "is_lateral_candidate=excluded.is_lateral_candidate, last_seen_at=excluded.last_seen_at",
                (
                    rec.rollup_id,
                    rec.tenant_id,
                    rec.src_ip,
                    rec.dst_ip,
                    rec.dst_port,
                    rec.protocol,
                    rec.flow_count,
                    rec.bytes_in,
                    rec.bytes_out,
                    1 if rec.is_lateral_candidate else 0,
                    rec.first_seen_at,
                    rec.last_seen_at,
                ),
            )
            conn.commit()

    def _persist_dns_log(self, rec: DnsSecurityLogRecord) -> None:
        with open_sqlite_if_ready(self._sqlite_path, "dns_security_logs") as conn:
            if conn is None:
                return
            conn.execute(
                "INSERT OR IGNORE INTO dns_security_logs "
                "(log_id, tenant_id, src_ip, query_name, record_type, shannon_entropy, "
                "is_tunneling_suspect, advisory_reason, observed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    rec.log_id,
                    rec.tenant_id,
                    rec.src_ip,
                    rec.query_name,
                    rec.record_type,
                    rec.shannon_entropy,
                    1 if rec.is_tunneling_suspect else 0,
                    rec.advisory_reason,
                    rec.observed_at,
                ),
            )
            conn.commit()

    # ------------------------------------------------------------------
    # Milestone 8.2: Flow Analysis & Session Aggregation
    # ------------------------------------------------------------------

    def aggregate_flows(
        self,
        tenant_id: str,
        flows: List[FlowObservation],
    ) -> List[FlowRollupRecord]:
        """Aggregate passive flow tuples into session rollups (Milestone 8.2)."""
        now_iso = datetime.now(timezone.utc).isoformat()
        tenant_rollups = self._rollups_by_tenant.setdefault(tenant_id, {})
        updated: List[FlowRollupRecord] = []

        for f in flows:
            proto = f.protocol.upper().strip()
            ts = f.observed_at or now_iso
            key = (f.src_ip, f.dst_ip, f.dst_port, proto)
            lateral = f.dst_port in LATERAL_PORTS and _is_private_ip(f.src_ip) and _is_private_ip(f.dst_ip)
            existing = tenant_rollups.get(key)
            if existing:
                existing.flow_count += 1
                existing.bytes_in += f.bytes_in
                existing.bytes_out += f.bytes_out
                existing.last_seen_at = ts
                existing.is_lateral_candidate = existing.is_lateral_candidate or lateral
                rec = existing
            else:
                rec = FlowRollupRecord(
                    rollup_id=f"flow_{uuid.uuid4().hex[:12]}",
                    tenant_id=tenant_id,
                    src_ip=f.src_ip,
                    dst_ip=f.dst_ip,
                    dst_port=f.dst_port,
                    protocol=proto,
                    flow_count=1,
                    bytes_in=f.bytes_in,
                    bytes_out=f.bytes_out,
                    is_lateral_candidate=lateral,
                    first_seen_at=ts,
                    last_seen_at=ts,
                )
                tenant_rollups[key] = rec
            self._persist_rollup(rec)
            updated.append(rec)
        return updated

    def list_flow_rollups(self, tenant_id: str) -> List[FlowRollupRecord]:
        return list(self._rollups_by_tenant.get(tenant_id, {}).values())

    # ------------------------------------------------------------------
    # Milestone 8.3: Protocol Anomaly & Threat Detection (NDR Core)
    # ------------------------------------------------------------------

    def evaluate_protocol_anomalies(
        self,
        tenant_id: str,
        flows: Optional[List[FlowObservation]] = None,
        port_scan_threshold: int = 10,
    ) -> List[ProtocolAnomalyFinding]:
        """Detect passive protocol anomalies across flows or stored rollups (Milestone 8.3)."""
        findings: List[ProtocolAnomalyFinding] = []
        source_records: List[Tuple[str, str, int, str, int, int]] = []

        if flows is not None:
            for f in flows:
                source_records.append((f.src_ip, f.dst_ip, f.dst_port, f.protocol.upper(), f.bytes_in, f.bytes_out))
        else:
            for r in self.list_flow_rollups(tenant_id):
                source_records.append((r.src_ip, r.dst_ip, r.dst_port, r.protocol, r.bytes_in, r.bytes_out))

        ports_by_src: Dict[str, Set[int]] = {}
        for src_ip, dst_ip, dst_port, proto, bytes_in, bytes_out in source_records:
            ports_by_src.setdefault(src_ip, set()).add(dst_port)

            if dst_port in CLEARTEXT_PORTS and not dst_ip.startswith("127."):
                findings.append(
                    ProtocolAnomalyFinding(
                        finding_id=f"ndrp_{uuid.uuid4().hex[:10]}",
                        rule_id="NDR-PROTO-001",
                        severity="MEDIUM",
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        dst_port=dst_port,
                        protocol=proto,
                        description=f"Cleartext {CLEARTEXT_PORTS[dst_port]} traffic observed on port {dst_port}.",
                    )
                )

            if bytes_out >= 1_000_000 and bytes_out > max(1, bytes_in) * 10:
                findings.append(
                    ProtocolAnomalyFinding(
                        finding_id=f"ndrp_{uuid.uuid4().hex[:10]}",
                        rule_id="NDR-PROTO-003",
                        severity="HIGH",
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        dst_port=dst_port,
                        protocol=proto,
                        description=f"Asymmetric outbound byte ratio ({bytes_out} out vs {bytes_in} in).",
                    )
                )

        for src_ip, ports in ports_by_src.items():
            if len(ports) >= port_scan_threshold:
                findings.append(
                    ProtocolAnomalyFinding(
                        finding_id=f"ndrp_{uuid.uuid4().hex[:10]}",
                        rule_id="NDR-PROTO-002",
                        severity="HIGH",
                        src_ip=src_ip,
                        protocol="TCP/UDP",
                        description=f"High-fanout port sweep observed from {src_ip} across {len(ports)} distinct ports.",
                    )
                )

        return findings

    # ------------------------------------------------------------------
    # Milestone 8.4: Passive DNS Security & TLS Profiling
    # ------------------------------------------------------------------

    def analyze_dns_query(
        self,
        tenant_id: str,
        obs: DnsQueryObservation,
        actor_email: str = "ndr_service",
    ) -> DnsSecurityLogRecord:
        """Analyze passive DNS query for tunneling/DGA entropy indicators (Milestone 8.4)."""
        qname = obs.query_name.strip().lower().rstrip(".")
        leftmost_label = qname.split(".", 1)[0]
        entropy = compute_shannon_entropy(leftmost_label)
        reasons: List[str] = []

        if entropy >= 3.8 and len(leftmost_label) >= 16:
            reasons.append(f"High subdomain Shannon entropy ({entropy})")
        if len(leftmost_label) >= 45:
            reasons.append(f"Oversized DNS label ({len(leftmost_label)} chars)")
        if obs.record_type.upper() in {"TXT", "NULL"} and len(qname) >= 40:
            reasons.append(f"Suspicious {obs.record_type.upper()} query length ({len(qname)})")

        is_suspect = len(reasons) > 0
        rec = DnsSecurityLogRecord(
            log_id=f"dns_{uuid.uuid4().hex[:12]}",
            tenant_id=tenant_id,
            src_ip=obs.src_ip,
            query_name=qname,
            record_type=obs.record_type.upper(),
            shannon_entropy=entropy,
            is_tunneling_suspect=is_suspect,
            advisory_reason="; ".join(reasons) if reasons else None,
            observed_at=datetime.now(timezone.utc).isoformat(),
        )
        self._dns_logs_by_tenant.setdefault(tenant_id, []).append(rec)
        self._persist_dns_log(rec)

        if is_suspect:
            audit_service.record_event(
                organization_id=tenant_id,
                actor_email=actor_email,
                action="DNS_TUNNELING_SUSPECT_OBSERVED",
                entity_type="DNS_QUERY",
                entity_id=rec.log_id,
                outcome="ADVISORY",
                context={"src_ip": obs.src_ip, "query_name": qname, "entropy": entropy},
            )
        return rec

    def list_dns_logs(self, tenant_id: str, suspects_only: bool = False) -> List[DnsSecurityLogRecord]:
        logs = list(self._dns_logs_by_tenant.get(tenant_id, []))
        if suspects_only:
            logs = [log_rec for log_rec in logs if log_rec.is_tunneling_suspect]
        return logs

    def profile_tls_handshake(
        self,
        tenant_id: str,
        obs: TlsHandshakeObservation,
    ) -> TlsProfileFinding:
        """Profile passive TLS handshake metadata without active probing (Milestone 8.4)."""
        flags: List[str] = []
        if obs.tls_version in DEPRECATED_TLS_VERSIONS:
            flags.append(f"DEPRECATED_TLS_{obs.tls_version}")
        if obs.is_self_signed:
            flags.append("SELF_SIGNED_CERT")
        if obs.is_expired:
            flags.append("EXPIRED_CERT")

        severity = (
            "HIGH"
            if obs.tls_version in DEPRECATED_TLS_VERSIONS or obs.is_expired
            else ("MEDIUM" if flags else "INFORMATIONAL")
        )
        finding = TlsProfileFinding(
            profile_id=f"tls_{uuid.uuid4().hex[:12]}",
            tenant_id=tenant_id,
            src_ip=obs.src_ip,
            dst_ip=obs.dst_ip,
            dst_port=obs.dst_port,
            tls_version=obs.tls_version,
            sni=obs.sni,
            ja3_hash=obs.ja3_hash,
            risk_flags=flags,
            severity=severity,
        )
        self._tls_profiles_by_tenant.setdefault(tenant_id, []).append(finding)
        return finding


network_ndr_service = NetworkNDRService()
