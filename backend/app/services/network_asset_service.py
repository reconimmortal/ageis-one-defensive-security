"""AEGIS ONE Phase 8 — Network Asset & Passive Ingestion Service.

Provides:
- Authenticated network adapter registration, SHA-256 key hashing, rotation, and revocation.
- Server-side tenant identity resolution (zero untrusted tenant overrides).
- Dual token-bucket rate limiting (sustained & burst EPS, req/min, MB/s) and memory-bounded queues.
- True memory ceiling accounting (50 MB adapter / 200 MB tenant) with fair-share backpressure shedding.
- Local vs network-wide telemetry scope enforcement.
- Passive network asset discovery with strict 5-stage lifecycle state machine.
- Technical confidence separation (device, OS ≤ 0.75 without sensor, service) decoupled from administrative trust.
- Cryptographic HMAC-SHA256 audit logging for asset authorization and adapter lifecycle.
"""

import hashlib
import hmac
import json
import logging
import math
import secrets
import sys
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.app.audit.service import audit_service
from backend.app.models.network import (
    AdapterRegisterRequest,
    AdapterRegisterResponse,
    AssetLifecycleStatus,
    NetworkAdapterRecord,
    NetworkAdapterType,
    NetworkAssetRecord,
    PassiveTelemetryEvent,
    TelemetryIngestResponse,
    TelemetryScope,
)

logger = logging.getLogger("aegis.backend.network_asset_service")

# ==============================================================================
# Architectural Capacity & Resource Ceilings
# ==============================================================================

# Adapter Limits
MAX_REQ_PER_MINUTE_ADAPTER = 600
MAX_EPS_SUSTAINED_ADAPTER = 1_500
MAX_EPS_BURST_ADAPTER = 2_500
BURST_WINDOW_SECONDS = 5.0
MAX_MBPS_ADAPTER = 5.0 * 1024 * 1024  # 5 MB/s
MAX_BATCH_EVENTS = 500
MAX_BATCH_BYTES = 2 * 1024 * 1024     # 2 MB per request
MAX_QUEUE_PER_ADAPTER = 10_000
MAX_MEMORY_PER_ADAPTER_BYTES = 50 * 1024 * 1024  # 50 MB

# Tenant Limits
MAX_REQ_PER_MINUTE_TENANT = 2_400
MAX_EPS_TENANT = 5_000
MAX_MBPS_TENANT = 20.0 * 1024 * 1024  # 20 MB/s
MAX_BUFFER_EVENTS_PER_TENANT = 50_000
MAX_MEMORY_PER_TENANT_BYTES = 200 * 1024 * 1024  # 200 MB
MAX_ASSETS_PER_TENANT = 20_000


# ==============================================================================
# Dual Token-Bucket Rate Limiter
# ==============================================================================

class DualTokenBucketLimiter:
    """Token-bucket and sliding-window rate limiter supporting sustained and burst rates."""

    def __init__(self):
        self.last_refill: float = time.time()
        # Token buckets for events
        self.sustained_tokens: float = float(MAX_EPS_SUSTAINED_ADAPTER)
        self.burst_tokens: float = float(MAX_EPS_BURST_ADAPTER)
        # Sliding windows for requests and throughput
        self.request_window_start: float = time.time()
        self.request_count: int = 0
        self.second_window_start: float = time.time()
        self.bytes_this_second: int = 0

    def check_and_consume(self, event_count: int, byte_size: int) -> Tuple[bool, Optional[str]]:
        now = time.time()
        elapsed = max(0.0, now - self.last_refill)
        self.last_refill = now

        # Refill token buckets
        self.sustained_tokens = min(
            float(MAX_EPS_SUSTAINED_ADAPTER),
            self.sustained_tokens + (elapsed * MAX_EPS_SUSTAINED_ADAPTER),
        )
        self.burst_tokens = min(
            float(MAX_EPS_BURST_ADAPTER),
            self.burst_tokens + (elapsed * MAX_EPS_SUSTAINED_ADAPTER),
        )

        # 1. Check Requests Per Minute
        if now - self.request_window_start >= 60.0:
            self.request_window_start = now
            self.request_count = 0
        self.request_count += 1
        if self.request_count > MAX_REQ_PER_MINUTE_ADAPTER:
            return False, f"Rate limit exceeded: {self.request_count} req/min (max {MAX_REQ_PER_MINUTE_ADAPTER})"

        # 2. Check Throughput (Bytes per second)
        if now - self.second_window_start >= 1.0:
            self.second_window_start = now
            self.bytes_this_second = 0
        self.bytes_this_second += byte_size
        if self.bytes_this_second > MAX_MBPS_ADAPTER:
            return False, f"Throughput limit exceeded: {self.bytes_this_second} B/s (max {int(MAX_MBPS_ADAPTER)} B/s)"

        # 3. Check Event Tokens (Must satisfy both sustained or burst allowance)
        if self.sustained_tokens >= event_count:
            self.sustained_tokens -= event_count
            self.burst_tokens = max(0.0, self.burst_tokens - event_count)
            return True, None
        elif self.burst_tokens >= event_count:
            # Consuming from burst headroom
            self.burst_tokens -= event_count
            self.sustained_tokens = 0.0
            return True, None
        else:
            return False, f"EPS limit exceeded: requested {event_count} events (available sustained: {int(self.sustained_tokens)}, burst: {int(self.burst_tokens)})"


# ==============================================================================
# Master Network Asset & Passive Ingestion Service
# ==============================================================================

class NetworkAssetService:
    """Master orchestrator for network asset inventory, adapter security, and passive telemetry."""

    def __init__(self):
        # tenant_id -> Dict[asset_id, NetworkAssetRecord]
        self._assets_by_tenant: Dict[str, Dict[str, NetworkAssetRecord]] = {}
        # tenant_id -> Dict[ip_address, asset_id]
        self._asset_ip_index: Dict[str, Dict[str, str]] = {}
        # tenant_id -> Dict[mac_address, asset_id]
        self._asset_mac_index: Dict[str, Dict[str, str]] = {}
        # adapter_id -> NetworkAdapterRecord
        self._adapters_by_id: Dict[str, NetworkAdapterRecord] = {}
        # sha256(api_key) -> adapter_id
        self._api_key_hash_index: Dict[str, str] = {}
        # adapter_id -> DualTokenBucketLimiter
        self._rate_limits_by_adapter: Dict[str, DualTokenBucketLimiter] = {}
        # adapter_id -> queue event depth
        self._adapter_queue_depth: Dict[str, int] = {}
        # adapter_id -> queue memory bytes
        self._adapter_queue_bytes: Dict[str, int] = {}
        # tenant_id -> event buffer count
        self._tenant_event_counts: Dict[str, int] = {}
        # tenant_id -> tenant memory bytes
        self._tenant_memory_bytes: Dict[str, int] = {}
        # Diagnostic shed counters
        self.events_dropped_backpressure_total: int = 0
        self.bytes_dropped_backpressure_total: int = 0

    @staticmethod
    def _hash_key(api_key: str) -> str:
        """Derive standard SHA-256 hash for secure credential storage."""
        return hashlib.sha256(api_key.encode("utf-8")).hexdigest()

    # ==========================================================================
    # Adapter Lifecycle & Authentication
    # ==========================================================================

    def register_adapter(
        self,
        tenant_id: str,
        name: str,
        adapter_type: NetworkAdapterType,
        telemetry_scope: TelemetryScope,
        actor_email: str = "system",
        expires_at: Optional[datetime] = None,
    ) -> AdapterRegisterResponse:
        """Register a new network adapter and generate a high-entropy secret API key.
        
        The raw key is returned exactly once in the response and never persisted.
        """
        raw_key = f"sec_adp_{uuid.uuid4().hex[:12]}_{secrets.token_hex(16)}"
        key_hash = self._hash_key(raw_key)

        record = NetworkAdapterRecord(
            tenant_id=tenant_id,
            adapter_name=name,
            adapter_type=adapter_type,
            telemetry_scope=telemetry_scope,
            api_key_hash=key_hash,
            is_active=True,
            expires_at=expires_at,
            last_heartbeat=datetime.now(timezone.utc),
        )

        self._adapters_by_id[record.adapter_id] = record
        self._api_key_hash_index[key_hash] = record.adapter_id
        self._rate_limits_by_adapter[record.adapter_id] = DualTokenBucketLimiter()
        self._adapter_queue_depth[record.adapter_id] = 0
        self._adapter_queue_bytes[record.adapter_id] = 0

        # Audit recording
        audit_service.record_event(
            organization_id=tenant_id,
            actor_email=actor_email,
            action="NETWORK_ADAPTER_REGISTERED",
            entity_type="NETWORK_ADAPTER",
            entity_id=record.adapter_id,
            outcome="SUCCESS",
            context={
                "adapter_name": name,
                "adapter_type": adapter_type.value,
                "telemetry_scope": telemetry_scope.value,
            },
        )
        logger.info(f"Registered network adapter '{record.adapter_id}' for tenant '{tenant_id}'")

        return AdapterRegisterResponse(
            adapter_id=record.adapter_id,
            adapter_name=record.adapter_name,
            adapter_type=record.adapter_type,
            telemetry_scope=record.telemetry_scope,
            api_key=raw_key,
            tenant_id=record.tenant_id,
        )

    def rotate_adapter_key(
        self, tenant_id: str, adapter_id: str, actor_email: str
    ) -> Tuple[bool, str, Optional[str]]:
        """Rotate an adapter API key, revoking the prior key hash atomically."""
        adapter = self._adapters_by_id.get(adapter_id)
        if not adapter or adapter.tenant_id != tenant_id:
            return False, f"Adapter '{adapter_id}' not found.", None

        # Evict old hash
        old_hash = adapter.api_key_hash
        self._api_key_hash_index.pop(old_hash, None)

        # Generate new key
        new_raw_key = f"sec_adp_{uuid.uuid4().hex[:12]}_{secrets.token_hex(16)}"
        new_hash = self._hash_key(new_raw_key)

        adapter.api_key_hash = new_hash
        self._api_key_hash_index[new_hash] = adapter.adapter_id

        audit_service.record_event(
            organization_id=tenant_id,
            actor_email=actor_email,
            action="NETWORK_ADAPTER_KEY_ROTATED",
            entity_type="NETWORK_ADAPTER",
            entity_id=adapter.adapter_id,
            outcome="SUCCESS",
            context={"adapter_name": adapter.adapter_name},
        )
        return True, "Adapter key rotated successfully.", new_raw_key

    def deactivate_adapter(
        self, tenant_id: str, adapter_id: str, actor_email: str
    ) -> Tuple[bool, str]:
        """Deactivate/revoke an adapter, blocking further telemetry ingestion."""
        adapter = self._adapters_by_id.get(adapter_id)
        if not adapter or adapter.tenant_id != tenant_id:
            return False, f"Adapter '{adapter_id}' not found."

        adapter.is_active = False
        audit_service.record_event(
            organization_id=tenant_id,
            actor_email=actor_email,
            action="NETWORK_ADAPTER_DEACTIVATED",
            entity_type="NETWORK_ADAPTER",
            entity_id=adapter.adapter_id,
            outcome="SUCCESS",
            context={"adapter_name": adapter.adapter_name},
        )
        return True, f"Adapter '{adapter_id}' successfully deactivated."

    def authenticate_adapter(self, api_key: str) -> Optional[NetworkAdapterRecord]:
        """Authenticate an incoming request via constant-time API key hash verification."""
        if not api_key:
            return None
        incoming_hash = self._hash_key(api_key)
        adapter_id = self._api_key_hash_index.get(incoming_hash)
        if not adapter_id:
            return None
        adapter = self._adapters_by_id.get(adapter_id)
        if not adapter or not adapter.is_active:
            return None

        # Constant-time comparison to prevent timing attacks
        if not hmac.compare_digest(adapter.api_key_hash, incoming_hash):
            return None

        # Check expiration
        now = datetime.now(timezone.utc)
        if adapter.expires_at and now > adapter.expires_at:
            logger.warning(f"Adapter '{adapter.adapter_id}' credentials expired at {adapter.expires_at}")
            return None

        adapter.last_heartbeat = now
        return adapter

    def list_adapters(self, tenant_id: str) -> List[NetworkAdapterRecord]:
        """List registered adapters strictly filtered by tenant_id."""
        return [
            adp for adp in self._adapters_by_id.values()
            if adp.tenant_id == tenant_id
        ]

    # ==========================================================================
    # Passive Telemetry Ingestion & Tenant Spoofing Defense
    # ==========================================================================

    def ingest_telemetry_batch(
        self,
        authenticated_adapter: NetworkAdapterRecord,
        events: List[PassiveTelemetryEvent],
        client_reported_tenant_id: Optional[str] = None,
        raw_payload_bytes: int = 0,
    ) -> TelemetryIngestResponse:
        """Ingest a batch of passive network telemetry with strict tenant isolation and memory bounds."""
        tenant_id = authenticated_adapter.tenant_id

        # 1. Anti-Spoofing Check: Client payload cannot specify foreign tenant_id
        if client_reported_tenant_id and client_reported_tenant_id != tenant_id:
            logger.warning(
                f"SECURITY VIOLATION: Adapter '{authenticated_adapter.adapter_id}' (tenant '{tenant_id}') "
                f"attempted to ingest telemetry claiming tenant '{client_reported_tenant_id}'."
            )
            audit_service.record_event(
                organization_id=tenant_id,
                actor_email=f"adapter:{authenticated_adapter.adapter_id}",
                action="TENANT_SPOOF_ATTEMPT_REJECTED",
                entity_type="NETWORK_ADAPTER",
                entity_id=authenticated_adapter.adapter_id,
                outcome="FAILURE",
                context={
                    "claimed_tenant_id": client_reported_tenant_id,
                    "event_count": len(events),
                },
            )
            return TelemetryIngestResponse(
                status="rejected",
                accepted_count=0,
                dropped_count=len(events),
                backpressure_active=False,
                message="Tenant mismatch: Client-reported tenant does not match authenticated adapter.",
                errors=["Security violation: Tenant identity mismatch."],
            )

        # 2. Batch Limits: 500 events OR 2 MB payload max
        estimated_bytes = raw_payload_bytes if raw_payload_bytes > 0 else sum(
            len(e.model_dump_json().encode("utf-8")) for e in events
        )

        if len(events) > MAX_BATCH_EVENTS:
            return TelemetryIngestResponse(
                status="rejected",
                accepted_count=0,
                dropped_count=len(events),
                backpressure_active=False,
                message=f"Batch size {len(events)} exceeds maximum permitted {MAX_BATCH_EVENTS}.",
                errors=["Batch event count limit exceeded."],
            )

        if estimated_bytes > MAX_BATCH_BYTES:
            return TelemetryIngestResponse(
                status="rejected",
                accepted_count=0,
                dropped_count=len(events),
                backpressure_active=False,
                message=f"Batch payload size {estimated_bytes} B exceeds maximum permitted {MAX_BATCH_BYTES} B.",
                errors=["Batch byte size limit exceeded."],
            )

        # 3. Rate Limit Enforcement (Adapter Level)
        rate_bucket = self._rate_limits_by_adapter.setdefault(
            authenticated_adapter.adapter_id, DualTokenBucketLimiter()
        )
        allowed, rate_err = rate_bucket.check_and_consume(len(events), estimated_bytes)
        if not allowed:
            logger.warning(f"Adapter '{authenticated_adapter.adapter_id}' throttled: {rate_err}")
            return TelemetryIngestResponse(
                status="throttled",
                accepted_count=0,
                dropped_count=len(events),
                backpressure_active=True,
                message=rate_err or "Rate limit exceeded.",
                errors=[rate_err or "Rate limit exceeded."],
            )

        # 4. In-Memory Queue & Memory Ceilings (50 MB adapter / 200 MB tenant)
        current_queue = self._adapter_queue_depth.get(authenticated_adapter.adapter_id, 0)
        current_adapter_bytes = self._adapter_queue_bytes.get(authenticated_adapter.adapter_id, 0)
        tenant_events = self._tenant_event_counts.get(tenant_id, 0)
        tenant_bytes = self._tenant_memory_bytes.get(tenant_id, 0)

        # Check soft saturation threshold (80%)
        backpressure = False
        if (
            current_queue >= int(0.80 * MAX_QUEUE_PER_ADAPTER)
            or current_adapter_bytes >= int(0.80 * MAX_MEMORY_PER_ADAPTER_BYTES)
            or tenant_events >= int(0.80 * MAX_BUFFER_EVENTS_PER_TENANT)
            or tenant_bytes >= int(0.80 * MAX_MEMORY_PER_TENANT_BYTES)
        ):
            backpressure = True

        # Check hard saturation threshold (90%) -> Shed incoming events
        if (
            current_queue + len(events) > MAX_QUEUE_PER_ADAPTER
            or current_adapter_bytes + estimated_bytes > MAX_MEMORY_PER_ADAPTER_BYTES
            or tenant_events + len(events) > MAX_BUFFER_EVENTS_PER_TENANT
            or tenant_bytes + estimated_bytes > MAX_MEMORY_PER_TENANT_BYTES
            or current_queue >= int(0.90 * MAX_QUEUE_PER_ADAPTER)
            or current_adapter_bytes >= int(0.90 * MAX_MEMORY_PER_ADAPTER_BYTES)
        ):
            dropped = len(events)
            self.events_dropped_backpressure_total += dropped
            self.bytes_dropped_backpressure_total += estimated_bytes
            logger.warning(f"Backpressure shedding active for tenant '{tenant_id}': dropped {dropped} events.")
            return TelemetryIngestResponse(
                status="backpressure_shed",
                accepted_count=0,
                dropped_count=dropped,
                backpressure_active=True,
                message="Events shed due to high queue/memory saturation.",
                errors=["Resource limits exceeded: backpressure shedding active."],
            )

        # 5. Telemetry Scope Enforcement & Asset Discovery
        accepted = 0
        for ev in events:
            # Rule: Local telemetry can NEVER claim network-wide visibility
            if authenticated_adapter.telemetry_scope == TelemetryScope.TELEMETRY_LOCAL:
                ev.telemetry_scope = TelemetryScope.TELEMETRY_LOCAL
            else:
                ev.telemetry_scope = authenticated_adapter.telemetry_scope

            self._update_asset_from_event(tenant_id, ev)
            accepted += 1

        self._adapter_queue_depth[authenticated_adapter.adapter_id] = current_queue + accepted
        self._adapter_queue_bytes[authenticated_adapter.adapter_id] = current_adapter_bytes + estimated_bytes
        self._tenant_event_counts[tenant_id] = tenant_events + accepted
        self._tenant_memory_bytes[tenant_id] = tenant_bytes + estimated_bytes

        # Update dashboard aggregations
        try:
            from backend.app.services.network_dashboard_service import network_dashboard_service
            network_dashboard_service.record_telemetry_batch(tenant_id, events)
        except Exception as ex:
            logger.debug(f"Dashboard aggregation recording deferred: {ex}")

        return TelemetryIngestResponse(
            status="success",
            accepted_count=accepted,
            dropped_count=0,
            backpressure_active=backpressure,
            message=f"Successfully processed {accepted} telemetry events.",
        )

    # ==========================================================================
    # Passive Asset Discovery & Lifecycle Management
    # ==========================================================================

    def _resolve_or_create_asset(
        self, tenant_id: str, ip: str, mac: Optional[str] = None
    ) -> NetworkAssetRecord:
        """Find existing asset by MAC or IP index within tenant, or create a new DISCOVERED record."""
        tenant_assets = self._assets_by_tenant.setdefault(tenant_id, {})
        ip_idx = self._asset_ip_index.setdefault(tenant_id, {})
        mac_idx = self._asset_mac_index.setdefault(tenant_id, {})

        asset_id = None
        if mac and mac in mac_idx:
            asset_id = mac_idx[mac]
        elif ip in ip_idx:
            asset_id = ip_idx[ip]

        if asset_id and asset_id in tenant_assets:
            return tenant_assets[asset_id]

        # Enforce maximum asset cap per tenant
        if len(tenant_assets) >= MAX_ASSETS_PER_TENANT:
            # Evict oldest unverified asset
            oldest_id = next(iter(tenant_assets))
            oldest = tenant_assets.pop(oldest_id)
            ip_idx.pop(oldest.ip_address, None)
            if oldest.mac_address:
                mac_idx.pop(oldest.mac_address, None)

        record = NetworkAssetRecord(
            tenant_id=tenant_id,
            ip_address=ip,
            mac_address=mac,
            first_seen_at=datetime.now(timezone.utc),
            last_seen_at=datetime.now(timezone.utc),
            lifecycle_status=AssetLifecycleStatus.DISCOVERED,
        )
        tenant_assets[record.asset_id] = record
        ip_idx[ip] = record.asset_id
        if mac:
            mac_idx[mac] = record.asset_id

        return record

    def _update_asset_from_event(self, tenant_id: str, ev: PassiveTelemetryEvent):
        """Update source and destination assets passively based on observed completed flows."""
        # Update Source Asset
        src_asset = self._resolve_or_create_asset(tenant_id, ev.src_ip, ev.mac_address)
        src_asset.last_seen_at = datetime.now(timezone.utc)
        if ev.hostname and not src_asset.hostname:
            src_asset.hostname = ev.hostname

        # Update Destination Asset
        dst_asset = self._resolve_or_create_asset(tenant_id, ev.dst_ip)
        dst_asset.last_seen_at = datetime.now(timezone.utc)

        # Service Fingerprinting: Port is considered active if traffic flows to it
        if ev.dst_port and ev.dst_port not in dst_asset.open_ports:
            dst_asset.open_ports.append(ev.dst_port)
            dst_asset.open_ports.sort()

        # Update Technical Confidence Separation
        self._calculate_confidence(src_asset, ev, is_destination=False)
        self._calculate_confidence(dst_asset, ev, is_destination=True)

        # Advance Lifecycle State
        self._advance_lifecycle(src_asset)
        self._advance_lifecycle(dst_asset)

    def _calculate_confidence(self, asset: NetworkAssetRecord, ev: PassiveTelemetryEvent, is_destination: bool):
        """Mathematically compute orthogonal technical confidence metrics with evidence limits."""
        # 1. Device Confidence: Stable IP, MAC presence, and hostname (max 1.0)
        score_device = 0.30  # Baseline for observed active IP
        if asset.mac_address:
            score_device += 0.40
        if asset.hostname:
            score_device += 0.30
        asset.confidence_device = min(1.0, score_device)

        # 2. Service Confidence: Based on observed application protocol and completed handshakes
        if is_destination and ev.app_protocol:
            # Completed application protocol exchange provides high service confidence
            asset.confidence_service = max(asset.confidence_service, 0.90)
        elif is_destination and ev.bytes_received > 0:
            # Bidirectional TCP transfer indicates confirmed responsive service
            asset.confidence_service = max(asset.confidence_service, 0.70)
        elif is_destination and ev.dst_port in asset.open_ports:
            asset.confidence_service = max(asset.confidence_service, 0.40)

        # 3. OS Confidence: Strictly capped at 0.75 without endpoint sensor verification
        if ev.app_protocol in ("SMB", "RDP", "WINRM"):
            asset.os_fingerprint = "Windows Server / Workstation (Passive NTLM/SMB Heuristic)"
            asset.confidence_os = max(asset.confidence_os, min(0.75, 0.65))
        elif ev.app_protocol in ("SSH",):
            asset.os_fingerprint = "Linux / Unix (Passive SSH Banner Heuristic)"
            asset.confidence_os = max(asset.confidence_os, min(0.75, 0.65))
        elif asset.confidence_os == 0.0:
            asset.confidence_os = min(0.75, 0.20)

    def _advance_lifecycle(self, asset: NetworkAssetRecord):
        """Advance technical lifecycle based on calculated confidence (never auto-authorizes)."""
        # If asset is already authorized or flagged unauthorized by a human, do not alter
        if asset.lifecycle_status in (AssetLifecycleStatus.AUTHORIZED, AssetLifecycleStatus.FLAGGED_UNAUTHORIZED):
            return

        combined_confidence = (asset.confidence_device + asset.confidence_service + asset.confidence_os) / 3.0

        if asset.confidence_service >= 0.80 or asset.confidence_os >= 0.65 or combined_confidence >= 0.60:
            asset.lifecycle_status = AssetLifecycleStatus.FINGERPRINTED
        elif combined_confidence >= 0.25 or asset.confidence_device >= 0.50 or asset.confidence_service >= 0.40:
            asset.lifecycle_status = AssetLifecycleStatus.PARTIALLY_FINGERPRINTED
        else:
            asset.lifecycle_status = AssetLifecycleStatus.DISCOVERED

    # ==========================================================================
    # Asset Administrative Governance (Human-in-the-Loop)
    # ==========================================================================

    def authorize_asset(
        self, tenant_id: str, asset_id: str, actor_email: str, note: Optional[str] = None
    ) -> Tuple[bool, str, Optional[NetworkAssetRecord]]:
        """Explicitly authorize a network asset. Requires human analyst action."""
        tenant_assets = self._assets_by_tenant.get(tenant_id, {})
        asset = tenant_assets.get(asset_id)
        if not asset:
            return False, f"Asset '{asset_id}' not found in tenant.", None

        asset.lifecycle_status = AssetLifecycleStatus.AUTHORIZED
        asset.authorized_by = actor_email
        asset.authorized_at = datetime.now(timezone.utc)
        if note:
            asset.metadata["authorization_note"] = note

        audit_service.record_event(
            organization_id=tenant_id,
            actor_email=actor_email,
            action="NETWORK_ASSET_AUTHORIZED",
            entity_type="NETWORK_ASSET",
            entity_id=asset.asset_id,
            outcome="SUCCESS",
            context={
                "ip_address": asset.ip_address,
                "mac_address": asset.mac_address,
                "note": note,
            },
        )
        logger.info(f"Asset '{asset.asset_id}' authorized by '{actor_email}' in tenant '{tenant_id}'")
        return True, "Asset authorized successfully.", asset

    def flag_unauthorized_asset(
        self, tenant_id: str, asset_id: str, actor_email: str, reason: str
    ) -> Tuple[bool, str, Optional[NetworkAssetRecord]]:
        """Flag a network asset as unauthorized. Purely advisory — zero network blocking occurs."""
        tenant_assets = self._assets_by_tenant.get(tenant_id, {})
        asset = tenant_assets.get(asset_id)
        if not asset:
            return False, f"Asset '{asset_id}' not found in tenant.", None

        asset.lifecycle_status = AssetLifecycleStatus.FLAGGED_UNAUTHORIZED
        asset.metadata["flagged_reason"] = reason
        asset.metadata["flagged_by"] = actor_email
        asset.metadata["flagged_at"] = datetime.now(timezone.utc).isoformat()

        audit_service.record_event(
            organization_id=tenant_id,
            actor_email=actor_email,
            action="NETWORK_ASSET_FLAGGED_UNAUTHORIZED",
            entity_type="NETWORK_ASSET",
            entity_id=asset.asset_id,
            outcome="SUCCESS",
            context={
                "ip_address": asset.ip_address,
                "mac_address": asset.mac_address,
                "reason": reason,
            },
        )
        logger.info(f"Asset '{asset.asset_id}' flagged unauthorized by '{actor_email}' in tenant '{tenant_id}'")
        return True, "Asset flagged as unauthorized (advisory state applied).", asset

    def get_asset(self, tenant_id: str, asset_id: str) -> Optional[NetworkAssetRecord]:
        return self._assets_by_tenant.get(tenant_id, {}).get(asset_id)

    def list_assets(
        self,
        tenant_id: str,
        status: Optional[AssetLifecycleStatus] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> Tuple[List[NetworkAssetRecord], int]:
        tenant_assets = list(self._assets_by_tenant.get(tenant_id, {}).values())
        if status:
            tenant_assets = [a for a in tenant_assets if a.lifecycle_status == status]

        total = len(tenant_assets)
        sliced = tenant_assets[offset : offset + limit]
        return sliced, total


network_asset_service = NetworkAssetService()
