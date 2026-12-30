"""AEGIS ONE Phase 7 — Persistent Security Context Graph Service.

Manages the in-memory Security Context Graph across tenants:
- Entity node upsert with crown jewel and exposure annotations.
- Directed edge creation distinguishing confirmed telemetry from predicted risk vectors.
- Tenant isolation enforced server-side — no cross-tenant graph traversal.
- Attack path discovery from compromised entities to crown jewel assets.
- Choke point identification for defensive containment prioritization.
- Full cryptographic audit trail via Phase 4 HMAC ledger.

SAFETY CONTROLS:
- is_predicted=True edges are always clearly distinguished from confirmed telemetry edges.
- Predictions are never presented as confirmed attacks.
- No automated remediation actions are initiated from graph analysis.
"""

import json
import logging
import uuid
from collections import deque
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from sqlalchemy.ext.asyncio import AsyncEngine

from backend.app.audit.service import audit_service
from backend.app.db.sqlite_persistence import extract_sqlite_path, open_sqlite_if_ready
from backend.app.models.graph import (
    AttackPath,
    ChokePoint,
    GraphEdgeRecord,
    GraphEdgeType,
    GraphNodeRecord,
    GraphNodeType,
)

logger = logging.getLogger("aegis.backend.security_graph")

# Capacity limits per tenant
MAX_NODES_PER_TENANT = 10_000
MAX_EDGES_PER_TENANT = 50_000


class SecurityGraphService:
    """In-memory Security Context Graph with tenant isolation and attack path analysis."""

    def __init__(self, db_url: Optional[str] = None):
        # tenant_id -> Dict[node_id, GraphNodeRecord]
        self._nodes_by_tenant: Dict[str, Dict[str, GraphNodeRecord]] = {}
        # tenant_id -> Dict[edge_id, GraphEdgeRecord]
        self._edges_by_tenant: Dict[str, Dict[str, GraphEdgeRecord]] = {}
        # tenant_id -> Dict[source_node_id, List[edge_id]] for fast traversal
        self._adjacency_by_tenant: Dict[str, Dict[str, List[str]]] = {}
        self._sqlite_path: Optional[str] = extract_sqlite_path(db_url)

    def configure_persistence(self, db_url: Optional[str]) -> None:
        """Configure SQLite file-backed persistence for Security Graph tables (0007)."""
        self._sqlite_path = extract_sqlite_path(db_url)

    def load_from_db(self) -> int:
        """Load persisted Security Graph nodes and edges from SQLite."""
        loaded = 0
        with open_sqlite_if_ready(self._sqlite_path, "security_graph_nodes") as conn:
            if conn is None:
                return 0
            for row in conn.execute(
                "SELECT node_id, tenant_id, node_type, label, properties, is_crown_jewel, "
                "exposure_level, updated_at FROM security_graph_nodes"
            ).fetchall():
                node = GraphNodeRecord(
                    node_id=row[0],
                    tenant_id=row[1],
                    node_type=GraphNodeType(row[2]),
                    label=row[3],
                    properties=json.loads(row[4] or "{}"),
                    is_crown_jewel=bool(row[5]),
                    exposure_level=row[6],
                    updated_at=row[7],
                )
                self._nodes_by_tenant.setdefault(node.tenant_id, {})[node.node_id] = node
                loaded += 1

            for row in conn.execute(
                "SELECT edge_id, tenant_id, source_id, target_id, relationship, weight, "
                "observed_at, is_predicted FROM security_graph_edges"
            ).fetchall():
                edge = GraphEdgeRecord(
                    edge_id=row[0],
                    tenant_id=row[1],
                    source_id=row[2],
                    target_id=row[3],
                    relationship=GraphEdgeType(row[4]),
                    weight=row[5],
                    observed_at=row[6],
                    is_predicted=bool(row[7]),
                )
                self._edges_by_tenant.setdefault(edge.tenant_id, {})[edge.edge_id] = edge
                self._adjacency_by_tenant.setdefault(edge.tenant_id, {}).setdefault(edge.source_id, []).append(
                    edge.edge_id
                )
                loaded += 1
        return loaded

    async def aload_from_db(self, engine: AsyncEngine) -> int:
        """Configure persistence from an async SQLAlchemy engine and load Security Graph state."""
        self.configure_persistence(engine.url.render_as_string(hide_password=False))
        if engine.dialect.name != "postgresql":
            return self.load_from_db()

        from sqlalchemy import text

        loaded = 0
        try:
            async with engine.connect() as conn:
                nodes = (
                    await conn.execute(
                        text(
                            "SELECT node_id, tenant_id, node_type, label, properties, "
                            "is_crown_jewel, exposure_level, updated_at "
                            "FROM security_graph_nodes ORDER BY updated_at ASC"
                        )
                    )
                ).fetchall()
                for row in nodes:
                    props = json.loads(row[4]) if isinstance(row[4], str) else (row[4] or {})
                    node = GraphNodeRecord(
                        node_id=row[0],
                        tenant_id=row[1],
                        node_type=GraphNodeType(row[2]),
                        label=row[3],
                        properties=props,
                        is_crown_jewel=bool(row[5]),
                        exposure_level=row[6],
                        updated_at=row[7].isoformat() if hasattr(row[7], "isoformat") else str(row[7]),
                    )
                    self._nodes_by_tenant.setdefault(node.tenant_id, {})[node.node_id] = node
                    loaded += 1

                edges = (
                    await conn.execute(
                        text(
                            "SELECT edge_id, tenant_id, source_id, target_id, relationship, weight, "
                            "observed_at, is_predicted FROM security_graph_edges ORDER BY observed_at ASC"
                        )
                    )
                ).fetchall()
                for row in edges:
                    edge = GraphEdgeRecord(
                        edge_id=row[0],
                        tenant_id=row[1],
                        source_id=row[2],
                        target_id=row[3],
                        relationship=GraphEdgeType(row[4]),
                        weight=row[5],
                        observed_at=row[6].isoformat() if hasattr(row[6], "isoformat") else str(row[6]),
                        is_predicted=bool(row[7]),
                    )
                    self._edges_by_tenant.setdefault(edge.tenant_id, {})[edge.edge_id] = edge
                    adj = self._adjacency_by_tenant.setdefault(edge.tenant_id, {}).setdefault(edge.source_id, [])
                    if edge.edge_id not in adj:
                        adj.append(edge.edge_id)
                    loaded += 1
        except Exception as exc:
            logger.warning(f"SecurityGraph PG load skipped: {exc}")
        return loaded

    def _persist_node(self, node: GraphNodeRecord) -> None:
        with open_sqlite_if_ready(self._sqlite_path, "security_graph_nodes") as conn:
            if conn is None:
                return
            conn.execute(
                "INSERT INTO security_graph_nodes "
                "(node_id, tenant_id, node_type, label, properties, is_crown_jewel, exposure_level, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(node_id) DO UPDATE SET label=excluded.label, properties=excluded.properties, "
                "is_crown_jewel=excluded.is_crown_jewel, exposure_level=excluded.exposure_level, updated_at=excluded.updated_at",
                (
                    node.node_id,
                    node.tenant_id,
                    node.node_type.value,
                    node.label,
                    json.dumps(node.properties, default=str),
                    1 if node.is_crown_jewel else 0,
                    node.exposure_level,
                    node.updated_at if isinstance(node.updated_at, str) else node.updated_at.isoformat(),
                ),
            )
            conn.commit()

    def _persist_edge(self, edge: GraphEdgeRecord) -> None:
        with open_sqlite_if_ready(self._sqlite_path, "security_graph_edges") as conn:
            if conn is None:
                return
            conn.execute(
                "INSERT OR IGNORE INTO security_graph_edges "
                "(edge_id, tenant_id, source_id, target_id, relationship, weight, observed_at, is_predicted) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    edge.edge_id,
                    edge.tenant_id,
                    edge.source_id,
                    edge.target_id,
                    edge.relationship.value,
                    edge.weight,
                    edge.observed_at if isinstance(edge.observed_at, str) else edge.observed_at.isoformat(),
                    1 if edge.is_predicted else 0,
                ),
            )
            conn.commit()

    # ------------------------------------------------------------------
    # Node Management
    # ------------------------------------------------------------------

    def upsert_node(
        self,
        node_id: str,
        node_type: GraphNodeType,
        label: str,
        tenant_id: str,
        properties: Optional[Dict[str, Any]] = None,
        is_crown_jewel: bool = False,
        exposure_level: str = "INTERNAL",
        actor_email: str = "graph_service",
    ) -> GraphNodeRecord:
        """Create or update a graph entity node with tenant isolation."""
        tenant_nodes = self._nodes_by_tenant.setdefault(tenant_id, {})

        # Enforce capacity bound
        if node_id not in tenant_nodes and len(tenant_nodes) >= MAX_NODES_PER_TENANT:
            logger.warning(f"Graph node capacity reached for tenant '{tenant_id}' — evicting oldest node.")
            oldest_id = next(iter(tenant_nodes))
            tenant_nodes.pop(oldest_id, None)

        existing = tenant_nodes.get(node_id)
        node = GraphNodeRecord(
            node_id=node_id,
            tenant_id=tenant_id,
            node_type=node_type,
            label=label,
            properties=properties or (existing.properties if existing else {}),
            is_crown_jewel=is_crown_jewel,
            exposure_level=exposure_level,
            updated_at=datetime.now(timezone.utc),
        )
        tenant_nodes[node_id] = node
        self._persist_node(node)

        audit_service.record_event(
            organization_id=tenant_id,
            actor_email=actor_email,
            action="GRAPH_NODE_UPSERTED",
            entity_type="GRAPH_NODE",
            entity_id=node_id,
            outcome="SUCCESS",
            context={
                "node_type": node_type.value,
                "label": label,
                "is_crown_jewel": is_crown_jewel,
                "is_update": existing is not None,
            },
        )
        return node

    def get_node(self, node_id: str, tenant_id: str) -> Optional[GraphNodeRecord]:
        """Retrieve a node strictly within tenant boundary."""
        return self._nodes_by_tenant.get(tenant_id, {}).get(node_id)

    def list_nodes(self, tenant_id: str, node_type: Optional[GraphNodeType] = None) -> List[GraphNodeRecord]:
        """List all nodes for a tenant, optionally filtered by type."""
        nodes = list(self._nodes_by_tenant.get(tenant_id, {}).values())
        if node_type:
            nodes = [n for n in nodes if n.node_type == node_type]
        return nodes

    # ------------------------------------------------------------------
    # Edge Management
    # ------------------------------------------------------------------

    def add_edge(
        self,
        source_id: str,
        target_id: str,
        relationship: GraphEdgeType,
        tenant_id: str,
        weight: float = 1.0,
        is_predicted: bool = False,
        actor_email: str = "graph_service",
    ) -> GraphEdgeRecord:
        """Add a directed edge between two nodes with explicit fact/prediction distinction."""
        tenant_edges = self._edges_by_tenant.setdefault(tenant_id, {})
        adj = self._adjacency_by_tenant.setdefault(tenant_id, {})

        # Enforce capacity bound
        if len(tenant_edges) >= MAX_EDGES_PER_TENANT:
            oldest_edge_id = next(iter(tenant_edges))
            oldest_edge = tenant_edges.pop(oldest_edge_id, None)
            if oldest_edge:
                src_adj = adj.get(oldest_edge.source_id, [])
                if oldest_edge_id in src_adj:
                    src_adj.remove(oldest_edge_id)

        edge = GraphEdgeRecord(
            edge_id=f"edge_{uuid.uuid4().hex[:12]}",
            tenant_id=tenant_id,
            source_id=source_id,
            target_id=target_id,
            relationship=relationship,
            weight=max(0.0, min(10.0, weight)),
            observed_at=datetime.now(timezone.utc),
            is_predicted=is_predicted,
        )
        tenant_edges[edge.edge_id] = edge
        adj.setdefault(source_id, []).append(edge.edge_id)
        self._persist_edge(edge)

        audit_service.record_event(
            organization_id=tenant_id,
            actor_email=actor_email,
            action="GRAPH_EDGE_ADDED",
            entity_type="GRAPH_EDGE",
            entity_id=edge.edge_id,
            outcome="SUCCESS",
            context={
                "source_id": source_id,
                "target_id": target_id,
                "relationship": relationship.value,
                "is_predicted": is_predicted,
            },
        )
        return edge

    def list_edges(self, tenant_id: str, is_predicted: Optional[bool] = None) -> List[GraphEdgeRecord]:
        """List all edges for tenant, optionally filtered by prediction status."""
        edges = list(self._edges_by_tenant.get(tenant_id, {}).values())
        if is_predicted is not None:
            edges = [e for e in edges if e.is_predicted == is_predicted]
        return edges

    def get_neighbors(
        self,
        node_id: str,
        tenant_id: str,
        include_predicted: bool = True,
    ) -> List[Tuple[GraphEdgeRecord, GraphNodeRecord]]:
        """Return direct neighbors reachable from node_id within tenant boundary."""
        adj = self._adjacency_by_tenant.get(tenant_id, {})
        edges_map = self._edges_by_tenant.get(tenant_id, {})
        nodes_map = self._nodes_by_tenant.get(tenant_id, {})

        result: List[Tuple[GraphEdgeRecord, GraphNodeRecord]] = []
        for edge_id in adj.get(node_id, []):
            edge = edges_map.get(edge_id)
            if edge is None:
                continue
            if not include_predicted and edge.is_predicted:
                continue
            target_node = nodes_map.get(edge.target_id)
            if target_node:
                result.append((edge, target_node))
        return result

    def get_graph_for_tenant(self, tenant_id: str) -> Dict[str, Any]:
        """Retrieve full graph (nodes + edges) for tenant, with metadata."""
        nodes = list(self._nodes_by_tenant.get(tenant_id, {}).values())
        edges = list(self._edges_by_tenant.get(tenant_id, {}).values())
        confirmed_edges = [e for e in edges if not e.is_predicted]
        predicted_edges = [e for e in edges if e.is_predicted]
        crown_jewels = [n for n in nodes if n.is_crown_jewel]

        return {
            "tenant_id": tenant_id,
            "node_count": len(nodes),
            "edge_count": len(edges),
            "confirmed_edge_count": len(confirmed_edges),
            "predicted_edge_count": len(predicted_edges),
            "crown_jewel_count": len(crown_jewels),
            "nodes": [n.model_dump() for n in nodes],
            "edges": [e.model_dump() for e in edges],
            "generated_at": datetime.now(timezone.utc).isoformat(),
        }

    # ------------------------------------------------------------------
    # Attack Path Analysis
    # ------------------------------------------------------------------

    def find_attack_paths(
        self,
        source_node_id: str,
        tenant_id: str,
        max_hops: int = 6,
        include_predicted: bool = True,
    ) -> List[AttackPath]:
        """BFS-based attack path discovery from source node to crown jewel assets.

        Clearly distinguishes paths composed entirely of confirmed edges (is_fully_confirmed=True)
        from paths containing at least one predicted edge (is_fully_confirmed=False).
        Predictions are never presented as confirmed attacks.
        """
        nodes_map = self._nodes_by_tenant.get(tenant_id, {})
        edges_map = self._edges_by_tenant.get(tenant_id, {})
        adj = self._adjacency_by_tenant.get(tenant_id, {})

        if source_node_id not in nodes_map:
            return []

        crown_jewel_ids: Set[str] = {n.node_id for n in nodes_map.values() if n.is_crown_jewel}
        if not crown_jewel_ids:
            return []

        attack_paths: List[AttackPath] = []
        # BFS: queue items are (current_node_id, path_node_ids, path_edge_ids, has_any_predicted, cumulative_weight)
        queue: deque = deque()
        queue.append((source_node_id, [source_node_id], [], False, 1.0))
        visited: Set[Tuple[str, ...]] = set()

        while queue:
            current_id, path_nodes, path_edges, has_predicted, cum_weight = queue.popleft()

            if len(path_nodes) > max_hops + 1:
                continue

            path_key = tuple(path_nodes)
            if path_key in visited:
                continue
            visited.add(path_key)

            if current_id in crown_jewel_ids and len(path_nodes) > 1:
                hops = len(path_nodes) - 1
                # Risk is higher with more hops to crown jewels (attacker closer = higher risk)
                hop_penalty = max(0.0, 1.0 - (hops - 1) * 0.1)
                raw_risk = min(100.0, (cum_weight / max(1, hops)) * hop_penalty * 85.0)
                confidence = 0.95 if not has_predicted else 0.65
                is_confirmed = not has_predicted

                source_node = nodes_map.get(source_node_id)
                target_node = nodes_map.get(current_id)
                attack_paths.append(
                    AttackPath(
                        source_node_id=source_node_id,
                        target_node_id=current_id,
                        path_nodes=list(path_nodes),
                        path_edges=list(path_edges),
                        total_hops=hops,
                        calculated_risk_score=round(raw_risk, 1),
                        confidence=confidence,
                        rationale=(
                            f"{'Confirmed' if is_confirmed else 'Predicted'} attack path: "
                            f"{source_node.label if source_node else source_node_id} → "
                            f"{target_node.label if target_node else current_id} "
                            f"via {hops} hop(s). "
                            f"{'All edges backed by confirmed telemetry.' if is_confirmed else 'Contains predicted risk vectors — requires analyst validation.'}"
                        ),
                        is_fully_confirmed=is_confirmed,
                    )
                )
                continue  # Don't traverse beyond crown jewel

            # Expand neighbors
            for edge_id in adj.get(current_id, []):
                edge = edges_map.get(edge_id)
                if edge is None:
                    continue
                if not include_predicted and edge.is_predicted:
                    continue
                next_id = edge.target_id
                if next_id in path_nodes:
                    continue  # Prevent cycles
                queue.append(
                    (
                        next_id,
                        path_nodes + [next_id],
                        path_edges + [edge_id],
                        has_predicted or edge.is_predicted,
                        cum_weight * edge.weight,
                    )
                )

        # Sort: confirmed paths first, then by risk score descending
        attack_paths.sort(key=lambda p: (not p.is_fully_confirmed, -p.calculated_risk_score))
        return attack_paths

    def identify_choke_points(self, tenant_id: str) -> List[ChokePoint]:
        """Identify nodes whose isolation would disrupt the most attack paths to crown jewels.

        Methodology: enumerate all attack paths across all non-crown-jewel source nodes,
        then count how many paths each intermediate node participates in.
        """
        nodes_map = self._nodes_by_tenant.get(tenant_id, {})
        crown_jewel_ids: Set[str] = {n.node_id for n in nodes_map.values() if n.is_crown_jewel}

        all_paths: List[AttackPath] = []
        for node_id, _node in nodes_map.items():
            if node_id not in crown_jewel_ids:
                paths = self.find_attack_paths(node_id, tenant_id, max_hops=5)
                all_paths.extend(paths)

        total_paths = len(all_paths)
        if total_paths == 0:
            return []

        node_path_count: Dict[str, int] = {}
        for path in all_paths:
            # Intermediate nodes only (exclude source and final crown jewel)
            intermediate = path.path_nodes[1:-1]
            for nid in intermediate:
                node_path_count[nid] = node_path_count.get(nid, 0) + 1

        choke_points: List[ChokePoint] = []
        for node_id, path_count in sorted(node_path_count.items(), key=lambda x: -x[1]):
            if path_count == 0:
                continue
            choke_node = nodes_map.get(node_id)
            if choke_node is None:
                continue
            impact_reduction = round((path_count / total_paths) * 100.0, 1)
            choke_points.append(
                ChokePoint(
                    node_id=node_id,
                    label=choke_node.label,
                    node_type=choke_node.node_type,
                    blocked_paths_count=path_count,
                    impact_reduction_percent=impact_reduction,
                    recommendation=(
                        f"Isolating or hardening '{choke_node.label}' ({choke_node.node_type.value}) "
                        f"would disrupt {path_count} of {total_paths} identified attack path(s), "
                        f"reducing attack surface by approximately {impact_reduction}%."
                    ),
                )
            )

        return choke_points[:10]  # Return top 10 strategic choke points


security_graph_service = SecurityGraphService()
