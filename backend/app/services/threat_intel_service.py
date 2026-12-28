"""AEGIS ONE Phase 7 — Threat Intelligence & IoC Matching Service.

Coordinates:
- Feed source registration, provenance, and reputation scoring.
- Ingestion and schema validation of indicators (IP, DOMAIN, SHA256, URL, CVE).
- Defense against prompt injection and malicious payload injection in external intelligence.
- Indicator decay computation based on temporal freshness and validity windows.
- Stream and retroactive matching against NormalizedSecurityEvents.
- Strict server-enforced tenant scoping (tenant feeds + global system feeds).
- Cryptographic append-only audit trail integration via Phase 4 HMAC ledger.
"""

import ipaddress
import json
import logging
import re
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.ext.asyncio import AsyncEngine

from backend.app.audit.service import audit_service
from backend.app.db.sqlite_persistence import extract_sqlite_path, open_sqlite_if_ready
from backend.app.models.siem import NormalizedSecurityEvent
from backend.app.models.threat_intel import (
    IndicatorType,
    IoCIndicator,
    IoCMatchResult,
    ThreatFeedSource,
)

logger = logging.getLogger("aegis.backend.threat_intel")

# Injection and malicious syntax patterns for untrusted threat intel payloads
INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?(previous|prior)\s+instructions", re.IGNORECASE),
    re.compile(r"system\s+prompt\s*:", re.IGNORECASE),
    re.compile(r"<script.*?>.*?</script>", re.IGNORECASE),
    re.compile(r"(--|;|\bDROP\b|\bUNION\b|\bSELECT\b).*?\bFROM\b", re.IGNORECASE),
    re.compile(r"\{\{.*?\}\}", re.IGNORECASE),
]


class ThreatIntelligenceService:
    """Enterprise Threat Intelligence lifecycle, matching, and provenance service."""

    def __init__(self, db_url: Optional[str] = None):
        # tenant_id -> Dict[source_id, ThreatFeedSource]
        self._sources_by_tenant: Dict[str, Dict[str, ThreatFeedSource]] = {}
        # tenant_id -> Dict[indicator_id, IoCIndicator]
        self._indicators_by_tenant: Dict[str, Dict[str, IoCIndicator]] = {}
        # Fast lookup indices per tenant: (indicator_type, normalized_value) -> indicator_id
        self._lookup_by_tenant: Dict[str, Dict[Tuple[str, str], str]] = {}
        # Global matches cache: tenant_id -> List[IoCMatchResult]
        self._matches_by_tenant: Dict[str, List[IoCMatchResult]] = {}
        self._sqlite_path: Optional[str] = extract_sqlite_path(db_url)

        self._seed_default_sources()

    def configure_persistence(self, db_url: Optional[str]) -> None:
        """Configure SQLite file-backed persistence for Threat Intel tables (0007)."""
        self._sqlite_path = extract_sqlite_path(db_url)

    def load_from_db(self) -> int:
        """Load persisted Threat Intel sources and indicators from SQLite."""
        loaded = 0
        with open_sqlite_if_ready(self._sqlite_path, "threat_intel_sources") as conn:
            if conn is None:
                return 0
            for row in conn.execute(
                "SELECT source_id, name, source_type, url, confidence_weight, is_active, tenant_id "
                "FROM threat_intel_sources ORDER BY created_at ASC"
            ).fetchall():
                src = ThreatFeedSource(
                    source_id=row[0],
                    name=row[1],
                    source_type=row[2],
                    url=row[3],
                    confidence_weight=row[4],
                    is_active=bool(row[5]),
                    tenant_id=row[6],
                )
                self._sources_by_tenant.setdefault(src.tenant_id, {})[src.source_id] = src
                loaded += 1

            for row in conn.execute(
                "SELECT indicator_id, indicator_type, value, confidence, threat_actor, malware_family, "
                "mitre_attack_techniques, source_id, source_name, tenant_id, valid_from, valid_until, "
                "is_revoked, description FROM threat_intel_indicators ORDER BY created_at ASC"
            ).fetchall():
                ind = IoCIndicator(
                    indicator_id=row[0],
                    indicator_type=IndicatorType(row[1]),
                    value=row[2],
                    confidence=row[3],
                    threat_actor=row[4],
                    malware_family=row[5],
                    mitre_attack_techniques=json.loads(row[6] or "[]"),
                    source_id=row[7],
                    source_name=row[8],
                    tenant_id=row[9],
                    valid_from=row[10],
                    valid_until=row[11],
                    is_revoked=bool(row[12]),
                    description=row[13],
                )
                self._indicators_by_tenant.setdefault(ind.tenant_id, {})[ind.indicator_id] = ind
                self._lookup_by_tenant.setdefault(ind.tenant_id, {})[(ind.indicator_type.value, ind.value)] = (
                    ind.indicator_id
                )
                loaded += 1
        return loaded

    async def aload_from_db(self, engine: AsyncEngine) -> int:
        """Configure persistence from an async SQLAlchemy engine and load Threat Intel state."""
        self.configure_persistence(engine.url.render_as_string(hide_password=False))
        if engine.dialect.name != "postgresql":
            return self.load_from_db()

        from sqlalchemy import text

        loaded = 0
        try:
            async with engine.connect() as conn:
                src_rows = (
                    await conn.execute(
                        text(
                            "SELECT source_id, name, source_type, url, confidence_weight, is_active, tenant_id "
                            "FROM threat_intel_sources ORDER BY created_at ASC"
                        )
                    )
                ).fetchall()
                for row in src_rows:
                    src = ThreatFeedSource(
                        source_id=row[0],
                        name=row[1],
                        source_type=row[2],
                        url=row[3],
                        confidence_weight=row[4],
                        is_active=bool(row[5]),
                        tenant_id=row[6],
                    )
                    self._sources_by_tenant.setdefault(src.tenant_id, {})[src.source_id] = src
                    loaded += 1

                ind_rows = (
                    await conn.execute(
                        text(
                            "SELECT indicator_id, indicator_type, value, confidence, threat_actor, malware_family, "
                            "mitre_attack_techniques, source_id, source_name, tenant_id, valid_from, valid_until, "
                            "is_revoked, description FROM threat_intel_indicators ORDER BY created_at ASC"
                        )
                    )
                ).fetchall()
                for row in ind_rows:
                    mitre_raw = row[6]
                    mitre_list = json.loads(mitre_raw) if isinstance(mitre_raw, str) else (mitre_raw or [])
                    raw_ind_type = str(row[1] or "").strip().upper()
                    if raw_ind_type in {"IP_ADDRESS", "IPV4", "IPV6"}:
                        raw_ind_type = "IP"
                    try:
                        ind_type = IndicatorType(raw_ind_type)
                    except ValueError:
                        logger.warning(f"ThreatIntel PG load skipped unsupported indicator_type={row[1]!r} id={row[0]}")
                        continue
                    ind = IoCIndicator(
                        indicator_id=row[0],
                        indicator_type=ind_type,
                        value=row[2],
                        confidence=row[3],
                        threat_actor=row[4],
                        malware_family=row[5],
                        mitre_attack_techniques=mitre_list,
                        source_id=row[7],
                        source_name=row[8],
                        tenant_id=row[9],
                        valid_from=row[10],
                        valid_until=row[11],
                        is_revoked=bool(row[12]),
                        description=row[13],
                    )
                    self._indicators_by_tenant.setdefault(ind.tenant_id, {})[ind.indicator_id] = ind
                    self._lookup_by_tenant.setdefault(ind.tenant_id, {})[(ind.indicator_type.value, ind.value)] = (
                        ind.indicator_id
                    )
                    loaded += 1
        except Exception as exc:
            logger.warning(f"ThreatIntel PG load skipped: {exc}")
        return loaded

    def _persist_source(self, source: ThreatFeedSource) -> None:
        with open_sqlite_if_ready(self._sqlite_path, "threat_intel_sources") as conn:
            if conn is None:
                return
            conn.execute(
                "INSERT OR IGNORE INTO threat_intel_sources "
                "(source_id, name, source_type, url, confidence_weight, is_active, tenant_id) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    source.source_id,
                    source.name,
                    source.source_type,
                    source.url,
                    source.confidence_weight,
                    1 if source.is_active else 0,
                    source.tenant_id,
                ),
            )
            conn.commit()

    def _persist_indicator(self, ind: IoCIndicator) -> None:
        with open_sqlite_if_ready(self._sqlite_path, "threat_intel_indicators") as conn:
            if conn is None:
                return
            conn.execute(
                "INSERT INTO threat_intel_indicators "
                "(indicator_id, indicator_type, value, confidence, threat_actor, malware_family, "
                "mitre_attack_techniques, source_id, source_name, tenant_id, valid_from, valid_until, "
                "is_revoked, description) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(indicator_id) DO UPDATE SET is_revoked=excluded.is_revoked",
                (
                    ind.indicator_id,
                    ind.indicator_type.value,
                    ind.value,
                    ind.confidence,
                    ind.threat_actor,
                    ind.malware_family,
                    json.dumps(ind.mitre_attack_techniques),
                    ind.source_id,
                    ind.source_name,
                    ind.tenant_id,
                    ind.valid_from if isinstance(ind.valid_from, str) else ind.valid_from.isoformat(),
                    ind.valid_until
                    if (ind.valid_until is None or isinstance(ind.valid_until, str))
                    else ind.valid_until.isoformat(),
                    1 if ind.is_revoked else 0,
                    ind.description,
                ),
            )
            conn.commit()

    def _seed_default_sources(self):
        """Seed default system threat intelligence sources."""
        default_feed = ThreatFeedSource(
            source_id="feed_aegis_core_global",
            name="AEGIS Global Threat Intelligence Consortium",
            source_type="STIX_2.1",
            confidence_weight=1.0,
            is_active=True,
            tenant_id="system",
        )
        self._sources_by_tenant.setdefault("system", {})[default_feed.source_id] = default_feed

    def sanitize_untrusted_input(self, text_val: str) -> str:
        """Sanitize external intelligence data against prompt injection and control exploits."""
        if not text_val:
            return ""
        # Check for injection attempts
        for pattern in INJECTION_PATTERNS:
            if pattern.search(text_val):
                logger.warning(f"Potential injection detected in threat intel: {text_val[:50]}...")
                text_val = pattern.sub("[REDACTED_INJECTION_ATTEMPT]", text_val)

        # Strip unprintable control characters
        sanitized = re.sub(r"[\r\n\t\x00-\x1f]", " ", text_val).strip()
        return sanitized

    def register_source(
        self,
        name: str,
        source_type: str = "STIX",
        url: Optional[str] = None,
        confidence_weight: float = 1.0,
        tenant_id: str = "system",
    ) -> ThreatFeedSource:
        """Register a new intelligence feed source scoped to tenant."""
        source = ThreatFeedSource(
            source_id=f"feed_{uuid.uuid4().hex[:10]}",
            name=self.sanitize_untrusted_input(name),
            source_type=source_type.upper(),
            url=url,
            confidence_weight=max(0.1, min(1.0, confidence_weight)),
            is_active=True,
            tenant_id=tenant_id,
        )
        self._sources_by_tenant.setdefault(tenant_id, {})[source.source_id] = source
        self._persist_source(source)
        return source

    def list_sources(self, tenant_id: str = "system") -> List[ThreatFeedSource]:
        """List active feeds accessible to tenant (tenant feeds + global system feeds)."""
        sources = list(self._sources_by_tenant.get("system", {}).values())
        if tenant_id != "system":
            sources.extend(self._sources_by_tenant.get(tenant_id, {}).values())
        return sources

    def validate_indicator_value(self, itype: IndicatorType, value: str) -> Tuple[bool, str]:
        """Validate indicator syntax by type."""
        val = value.strip().lower()
        if itype == IndicatorType.IP:
            try:
                ipaddress.ip_address(val)
                return True, val
            except ValueError:
                return False, f"Invalid IP address format: '{val}'"
        elif itype == IndicatorType.SHA256:
            if re.fullmatch(r"^[a-f0-9]{64}$", val):
                return True, val
            return False, f"Invalid SHA-256 hash format (must be 64 hex characters): '{val}'"
        elif itype == IndicatorType.DOMAIN:
            if re.fullmatch(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$", val):
                return True, val
            return False, f"Invalid domain name format: '{val}'"
        elif itype == IndicatorType.CVE:
            if re.fullmatch(r"^cve-\d{4}-\d{4,8}$", val):
                return True, val.upper()
            return False, f"Invalid CVE identifier format: '{val}'"
        elif itype == IndicatorType.URL:
            if val.startswith("http://") or val.startswith("https://"):
                return True, val
            return False, f"Invalid URL format (must begin with http:// or https://): '{val}'"
        return True, val

    def ingest_indicators(
        self,
        indicators_data: List[Dict[str, Any]],
        source_id: Optional[str] = None,
        tenant_id: str = "system",
        actor_email: str = "threat_intel_service",
    ) -> Dict[str, Any]:
        """Validate, normalize, and store threat indicators with tenant scoping."""
        accepted = 0
        rejected = 0
        errors = []
        ingested_ids = []

        tenant_indicators = self._indicators_by_tenant.setdefault(tenant_id, {})
        tenant_lookup = self._lookup_by_tenant.setdefault(tenant_id, {})

        for idx, item in enumerate(indicators_data):
            if not isinstance(item, dict):
                rejected += 1
                errors.append(f"Item #{idx}: Expected dict, got {type(item).__name__}")
                continue

            raw_type = item.get("indicator_type")
            try:
                itype = IndicatorType(raw_type)
            except Exception:
                rejected += 1
                errors.append(f"Item #{idx}: Unsupported indicator type '{raw_type}'")
                continue

            raw_val = str(item.get("value", ""))
            valid, norm_val = self.validate_indicator_value(itype, raw_val)
            if not valid:
                rejected += 1
                errors.append(f"Item #{idx}: {norm_val}")
                continue

            desc = self.sanitize_untrusted_input(item.get("description", ""))
            actor = self.sanitize_untrusted_input(item.get("threat_actor", ""))
            malware = self.sanitize_untrusted_input(item.get("malware_family", ""))

            indicator = IoCIndicator(
                indicator_type=itype,
                value=norm_val,
                confidence=float(item.get("confidence", 0.80)),
                threat_actor=actor or None,
                malware_family=malware or None,
                mitre_attack_techniques=item.get("mitre_attack_techniques", []),
                source_id=source_id or item.get("source_id", "feed_aegis_core_global"),
                source_name=item.get("source_name", "Global Consortium Feed"),
                tenant_id=tenant_id,
                valid_from=item.get("valid_from") or datetime.now(timezone.utc),
                valid_until=item.get("valid_until"),
                description=desc or None,
            )

            tenant_indicators[indicator.indicator_id] = indicator
            lookup_key = (indicator.indicator_type.value, indicator.value)
            tenant_lookup[lookup_key] = indicator.indicator_id
            self._persist_indicator(indicator)
            ingested_ids.append(indicator.indicator_id)
            accepted += 1

        if accepted > 0:
            audit_service.record_event(
                organization_id=tenant_id,
                actor_email=actor_email,
                action="THREAT_INTEL_IOC_INGESTED",
                entity_type="THREAT_INTEL",
                entity_id=source_id or "bulk_ingest",
                outcome="SUCCESS",
                context={"accepted": accepted, "rejected": rejected, "tenant_id": tenant_id},
            )

        return {
            "status": "success" if accepted > 0 or len(indicators_data) == 0 else "error",
            "accepted": accepted,
            "rejected": rejected,
            "errors": errors,
            "indicator_ids": ingested_ids,
        }

    def match_event(
        self,
        event: NormalizedSecurityEvent,
        tenant_id: Optional[str] = None,
    ) -> List[IoCMatchResult]:
        """Evaluate a NormalizedSecurityEvent against active indicators for the event's tenant."""
        effective_tenant = tenant_id or event.tenant_id
        matches: List[IoCMatchResult] = []

        # Check tenant indicators + global system indicators
        tenants_to_check = {effective_tenant, "system"}

        candidate_values: List[Tuple[IndicatorType, str, str]] = []
        if event.ip_address:
            candidate_values.append((IndicatorType.IP, event.ip_address.strip().lower(), "ip_address"))

        # Check evidence references for hashes and indicators
        for ref in event.evidence_references:
            ref_clean = ref.strip().lower()
            if ref_clean.startswith("file_hash:"):
                hval = ref_clean.split(":", 1)[1]
                if len(hval) == 64:
                    candidate_values.append((IndicatorType.SHA256, hval, "evidence_references.file_hash"))
            elif ref_clean.startswith("ip:"):
                candidate_values.append((IndicatorType.IP, ref_clean.split(":", 1)[1], "evidence_references.ip"))
            elif ref_clean.startswith("domain:"):
                candidate_values.append(
                    (IndicatorType.DOMAIN, ref_clean.split(":", 1)[1], "evidence_references.domain")
                )
            elif ref_clean.startswith("cve:"):
                candidate_values.append(
                    (IndicatorType.CVE, ref_clean.split(":", 1)[1].upper(), "evidence_references.cve")
                )

        # Check details dict
        if isinstance(event.details, dict):
            for k in ["sha256_after", "sha256_before", "sha256_baseline", "file_hash"]:
                if k in event.details and isinstance(event.details[k], str) and len(event.details[k]) == 64:
                    candidate_values.append((IndicatorType.SHA256, event.details[k].strip().lower(), f"details.{k}"))
            for k in ["dest_ip", "src_ip", "remote_ip"]:
                if k in event.details and isinstance(event.details[k], str):
                    candidate_values.append((IndicatorType.IP, event.details[k].strip().lower(), f"details.{k}"))
            for k in ["domain", "hostname", "cve"]:
                if k in event.details and isinstance(event.details[k], str):
                    itype = IndicatorType.CVE if k == "cve" else IndicatorType.DOMAIN
                    candidate_values.append((itype, event.details[k].strip().lower(), f"details.{k}"))

        for t in tenants_to_check:
            tenant_lookup = self._lookup_by_tenant.get(t, {})
            tenant_indicators = self._indicators_by_tenant.get(t, {})

            for itype, val, field_name in candidate_values:
                key = (itype.value, val)
                if key in tenant_lookup:
                    ind_id = tenant_lookup[key]
                    indicator = tenant_indicators.get(ind_id)
                    if indicator and indicator.is_currently_valid:
                        decayed_conf = indicator.calculate_decayed_confidence()
                        technique = (
                            indicator.mitre_attack_techniques[0] if indicator.mitre_attack_techniques else "T1071"
                        )
                        match = IoCMatchResult(
                            indicator_id=indicator.indicator_id,
                            indicator_type=indicator.indicator_type,
                            indicator_value=indicator.value,
                            matched_event_id=event.event_id,
                            matched_field=field_name,
                            matched_value=val,
                            confidence=decayed_conf,
                            threat_actor=indicator.threat_actor,
                            malware_family=indicator.malware_family,
                            mitre_attack_technique=technique,
                            tenant_id=effective_tenant,
                            timestamp=datetime.now(timezone.utc),
                            is_retroactive=False,
                        )
                        matches.append(match)

        if matches:
            stored_matches = self._matches_by_tenant.setdefault(effective_tenant, [])
            stored_matches.extend(matches)
            # Log critical indicator hits to Phase 4 HMAC audit ledger
            audit_service.record_event(
                organization_id=effective_tenant,
                actor_email="threat_intel_matcher",
                action="THREAT_INTEL_MATCH_DETECTED",
                entity_type="EVENT",
                entity_id=event.event_id,
                outcome="MATCH",
                context={
                    "indicator_count": len(matches),
                    "matched_values": [m.indicator_value for m in matches],
                    "threat_actors": [m.threat_actor for m in matches if m.threat_actor],
                },
            )

        return matches

    def match_retroactive(
        self,
        events: List[NormalizedSecurityEvent],
        tenant_id: str,
    ) -> List[IoCMatchResult]:
        """Perform retroactive matching across past event history."""
        all_matches = []
        for ev in events:
            if ev.tenant_id == tenant_id:
                m = self.match_event(ev, tenant_id=tenant_id)
                for item in m:
                    item.is_retroactive = True
                all_matches.extend(m)
        return all_matches

    def get_matches(self, tenant_id: str = "system") -> List[IoCMatchResult]:
        """Retrieve stored threat matches for tenant."""
        return list(self._matches_by_tenant.get(tenant_id, []))

    def get_indicators(
        self,
        tenant_id: str = "system",
        indicator_type: Optional[str] = None,
        threat_actor: Optional[str] = None,
    ) -> List[IoCIndicator]:
        """Query active indicators for tenant."""
        indicators = list(self._indicators_by_tenant.get(tenant_id, {}).values())
        if tenant_id != "system":
            indicators.extend(self._indicators_by_tenant.get("system", {}).values())

        if indicator_type:
            indicators = [i for i in indicators if i.indicator_type.value == indicator_type.upper()]
        if threat_actor:
            indicators = [i for i in indicators if i.threat_actor and threat_actor.lower() in i.threat_actor.lower()]

        return indicators


threat_intel_service = ThreatIntelligenceService()
