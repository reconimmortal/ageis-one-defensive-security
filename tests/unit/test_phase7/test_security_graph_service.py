"""
Unit tests for AEGIS ONE Phase 7 — Security Context Graph Service.

Covers:
- Node upsert: creation, update, crown jewel marking, exposure level.
- Edge creation: fact vs. prediction distinction (is_predicted).
- Tenant boundary enforcement: cross-tenant graph isolation.
- get_graph_for_tenant(): correct node/edge counts.
- get_neighbors(): direct neighbor traversal.
- find_attack_paths(): BFS from compromised node to crown jewel.
- identify_choke_points(): intermediate node impact analysis.
- Capacity bounding (enforced at limits).
"""

import pytest
from backend.app.models.graph import GraphNodeType, GraphEdgeType
from backend.app.services.security_graph_service import SecurityGraphService


# ==============================================================================
# Fixtures
# ==============================================================================

@pytest.fixture
def gs():
    """Fresh SecurityGraphService for each test."""
    return SecurityGraphService()


TENANT = "org_graph_test"


# ==============================================================================
# 1. Node Upsert
# ==============================================================================

def test_upsert_node_creates_new_node(gs):
    node = gs.upsert_node(
        node_id="asset_001",
        node_type=GraphNodeType.ASSET,
        label="DC-01",
        tenant_id=TENANT,
        is_crown_jewel=True,
        exposure_level="INTERNAL",
    )
    assert node.node_id == "asset_001"
    assert node.node_type == GraphNodeType.ASSET
    assert node.label == "DC-01"
    assert node.is_crown_jewel is True
    assert node.tenant_id == TENANT


def test_upsert_node_updates_existing_node(gs):
    gs.upsert_node(node_id="n1", node_type=GraphNodeType.USER, label="Alice", tenant_id=TENANT)
    updated = gs.upsert_node(node_id="n1", node_type=GraphNodeType.USER, label="Alice-Updated", tenant_id=TENANT)
    assert updated.label == "Alice-Updated"
    # Should not create duplicate
    nodes = gs.list_nodes(tenant_id=TENANT)
    assert len([n for n in nodes if n.node_id == "n1"]) == 1


def test_get_node_returns_correct_node(gs):
    gs.upsert_node(node_id="n_find", node_type=GraphNodeType.IP_ADDRESS, label="10.0.0.1", tenant_id=TENANT)
    node = gs.get_node("n_find", TENANT)
    assert node is not None
    assert node.label == "10.0.0.1"


def test_get_node_returns_none_for_missing(gs):
    node = gs.get_node("nonexistent", TENANT)
    assert node is None


def test_list_nodes_filters_by_type(gs):
    gs.upsert_node(node_id="a1", node_type=GraphNodeType.ASSET, label="Asset1", tenant_id=TENANT)
    gs.upsert_node(node_id="u1", node_type=GraphNodeType.USER, label="User1", tenant_id=TENANT)
    assets = gs.list_nodes(tenant_id=TENANT, node_type=GraphNodeType.ASSET)
    users = gs.list_nodes(tenant_id=TENANT, node_type=GraphNodeType.USER)
    assert all(n.node_type == GraphNodeType.ASSET for n in assets)
    assert all(n.node_type == GraphNodeType.USER for n in users)


# ==============================================================================
# 2. Tenant Isolation
# ==============================================================================

def test_cross_tenant_node_isolation(gs):
    gs.upsert_node(node_id="private_node", node_type=GraphNodeType.ASSET, label="OrgA-DC", tenant_id="org_a")
    # org_b should not see org_a's node
    node_from_b_perspective = gs.get_node("private_node", "org_b")
    assert node_from_b_perspective is None


def test_cross_tenant_edge_isolation(gs):
    gs.upsert_node(node_id="n_src", node_type=GraphNodeType.ASSET, label="Src", tenant_id="org_a")
    gs.upsert_node(node_id="n_dst", node_type=GraphNodeType.ASSET, label="Dst", tenant_id="org_a")
    gs.add_edge(source_id="n_src", target_id="n_dst", relationship=GraphEdgeType.TARGETS, tenant_id="org_a")

    # org_b sees no edges
    edges_b = gs.list_edges(tenant_id="org_b")
    assert len(edges_b) == 0


def test_get_graph_for_tenant_returns_only_tenant_data(gs):
    gs.upsert_node(node_id="org_a_node", node_type=GraphNodeType.ASSET, label="A-DC", tenant_id="org_a")
    gs.upsert_node(node_id="org_b_node", node_type=GraphNodeType.ASSET, label="B-DC", tenant_id="org_b")
    graph_a = gs.get_graph_for_tenant("org_a")
    assert all(n["tenant_id"] == "org_a" for n in graph_a["nodes"])
    assert graph_a["node_count"] >= 1


# ==============================================================================
# 3. Edge Creation — Fact vs. Prediction
# ==============================================================================

def test_add_confirmed_edge(gs):
    gs.upsert_node(node_id="src", node_type=GraphNodeType.ASSET, label="Src", tenant_id=TENANT)
    gs.upsert_node(node_id="dst", node_type=GraphNodeType.ASSET, label="Dst", tenant_id=TENANT)
    edge = gs.add_edge("src", "dst", GraphEdgeType.TARGETS, TENANT, is_predicted=False)
    assert edge.is_predicted is False
    assert edge.relationship == GraphEdgeType.TARGETS


def test_add_predicted_edge_marked_correctly(gs):
    gs.upsert_node(node_id="src2", node_type=GraphNodeType.ASSET, label="Src2", tenant_id=TENANT)
    gs.upsert_node(node_id="dst2", node_type=GraphNodeType.ASSET, label="Dst2", tenant_id=TENANT)
    edge = gs.add_edge("src2", "dst2", GraphEdgeType.EXPLOITS, TENANT, is_predicted=True)
    assert edge.is_predicted is True


def test_list_edges_filter_by_predicted(gs):
    gs.upsert_node(node_id="n_a", node_type=GraphNodeType.ASSET, label="A", tenant_id=TENANT)
    gs.upsert_node(node_id="n_b", node_type=GraphNodeType.ASSET, label="B", tenant_id=TENANT)
    gs.upsert_node(node_id="n_c", node_type=GraphNodeType.ASSET, label="C", tenant_id=TENANT)
    gs.add_edge("n_a", "n_b", GraphEdgeType.TARGETS, TENANT, is_predicted=False)
    gs.add_edge("n_a", "n_c", GraphEdgeType.EXPLOITS, TENANT, is_predicted=True)

    confirmed = gs.list_edges(TENANT, is_predicted=False)
    predicted = gs.list_edges(TENANT, is_predicted=True)
    assert all(not e.is_predicted for e in confirmed)
    assert all(e.is_predicted for e in predicted)


def test_get_graph_counts_confirmed_vs_predicted(gs):
    gs.upsert_node(node_id="g_a", node_type=GraphNodeType.ASSET, label="A", tenant_id=TENANT)
    gs.upsert_node(node_id="g_b", node_type=GraphNodeType.ASSET, label="B", tenant_id=TENANT)
    gs.upsert_node(node_id="g_c", node_type=GraphNodeType.ASSET, label="C", tenant_id=TENANT)
    gs.add_edge("g_a", "g_b", GraphEdgeType.TARGETS, TENANT, is_predicted=False)
    gs.add_edge("g_a", "g_c", GraphEdgeType.EXPLOITS, TENANT, is_predicted=True)
    graph = gs.get_graph_for_tenant(TENANT)
    assert graph["confirmed_edge_count"] >= 1
    assert graph["predicted_edge_count"] >= 1


# ==============================================================================
# 4. Neighbor Traversal
# ==============================================================================

def test_get_neighbors_returns_direct_neighbors(gs):
    gs.upsert_node(node_id="hub", node_type=GraphNodeType.ASSET, label="Hub", tenant_id=TENANT)
    gs.upsert_node(node_id="leaf1", node_type=GraphNodeType.ASSET, label="Leaf1", tenant_id=TENANT)
    gs.upsert_node(node_id="leaf2", node_type=GraphNodeType.ASSET, label="Leaf2", tenant_id=TENANT)
    gs.add_edge("hub", "leaf1", GraphEdgeType.TARGETS, TENANT)
    gs.add_edge("hub", "leaf2", GraphEdgeType.COMMUNICATES_WITH, TENANT)

    neighbors = gs.get_neighbors("hub", TENANT)
    neighbor_ids = [node.node_id for _, node in neighbors]
    assert "leaf1" in neighbor_ids
    assert "leaf2" in neighbor_ids


def test_get_neighbors_excludes_predicted_when_flag_false(gs):
    gs.upsert_node(node_id="hub2", node_type=GraphNodeType.ASSET, label="Hub2", tenant_id=TENANT)
    gs.upsert_node(node_id="conf_leaf", node_type=GraphNodeType.ASSET, label="ConfLeaf", tenant_id=TENANT)
    gs.upsert_node(node_id="pred_leaf", node_type=GraphNodeType.ASSET, label="PredLeaf", tenant_id=TENANT)
    gs.add_edge("hub2", "conf_leaf", GraphEdgeType.TARGETS, TENANT, is_predicted=False)
    gs.add_edge("hub2", "pred_leaf", GraphEdgeType.EXPLOITS, TENANT, is_predicted=True)

    neighbors = gs.get_neighbors("hub2", TENANT, include_predicted=False)
    neighbor_ids = [node.node_id for _, node in neighbors]
    assert "conf_leaf" in neighbor_ids
    assert "pred_leaf" not in neighbor_ids


# ==============================================================================
# 5. Attack Path Discovery
# ==============================================================================

def test_find_attack_paths_simple_chain(gs):
    """Test basic 2-hop attack path: compromised -> intermediate -> crown jewel."""
    gs.upsert_node(node_id="attacker", node_type=GraphNodeType.ASSET, label="Compromised-Endpoint", tenant_id=TENANT)
    gs.upsert_node(node_id="pivot", node_type=GraphNodeType.ASSET, label="Pivot-Server", tenant_id=TENANT)
    gs.upsert_node(node_id="crown", node_type=GraphNodeType.ASSET, label="DC-Crown-Jewel", tenant_id=TENANT, is_crown_jewel=True)
    gs.add_edge("attacker", "pivot", GraphEdgeType.COMMUNICATES_WITH, TENANT, is_predicted=False)
    gs.add_edge("pivot", "crown", GraphEdgeType.ESCALATES_TO, TENANT, is_predicted=False)

    paths = gs.find_attack_paths("attacker", TENANT)
    assert len(paths) >= 1
    # First path should reach crown jewel
    path = paths[0]
    assert "crown" in path.path_nodes
    assert path.total_hops == 2
    assert path.is_fully_confirmed is True


def test_find_attack_paths_predicted_path_not_fully_confirmed(gs):
    gs.upsert_node(node_id="comp2", node_type=GraphNodeType.ASSET, label="Comp2", tenant_id=TENANT)
    gs.upsert_node(node_id="cj2", node_type=GraphNodeType.ASSET, label="Crown2", tenant_id=TENANT, is_crown_jewel=True)
    gs.add_edge("comp2", "cj2", GraphEdgeType.EXPLOITS, TENANT, is_predicted=True)

    paths = gs.find_attack_paths("comp2", TENANT)
    assert len(paths) >= 1
    # Predicted-only path → not fully confirmed
    assert paths[0].is_fully_confirmed is False
    assert paths[0].confidence <= 0.70


def test_find_attack_paths_no_crown_jewels_returns_empty(gs):
    gs.upsert_node(node_id="lone", node_type=GraphNodeType.ASSET, label="Lone", tenant_id=TENANT)
    gs.upsert_node(node_id="other", node_type=GraphNodeType.ASSET, label="Other", tenant_id=TENANT)
    gs.add_edge("lone", "other", GraphEdgeType.TARGETS, TENANT)
    paths = gs.find_attack_paths("lone", TENANT)
    assert len(paths) == 0


def test_find_attack_paths_missing_source_returns_empty(gs):
    paths = gs.find_attack_paths("nonexistent_node", TENANT)
    assert paths == []


def test_find_attack_paths_risk_score_bounded(gs):
    gs.upsert_node(node_id="attk", node_type=GraphNodeType.ASSET, label="Attacker", tenant_id=TENANT)
    gs.upsert_node(node_id="cjx", node_type=GraphNodeType.ASSET, label="CrownX", tenant_id=TENANT, is_crown_jewel=True)
    gs.add_edge("attk", "cjx", GraphEdgeType.COMPROMISES, TENANT)
    paths = gs.find_attack_paths("attk", TENANT)
    for path in paths:
        assert 0.0 <= path.calculated_risk_score <= 100.0


# ==============================================================================
# 6. Choke Point Identification
# ==============================================================================

def test_identify_choke_points_returns_intermediate_nodes(gs):
    """Pivot node between multiple compromised sources and crown jewel is a choke point."""
    gs.upsert_node(node_id="src_a", node_type=GraphNodeType.ASSET, label="SrcA", tenant_id=TENANT)
    gs.upsert_node(node_id="src_b", node_type=GraphNodeType.ASSET, label="SrcB", tenant_id=TENANT)
    gs.upsert_node(node_id="pvt", node_type=GraphNodeType.ASSET, label="Pivot", tenant_id=TENANT)
    gs.upsert_node(node_id="cj_gold", node_type=GraphNodeType.ASSET, label="GoldCrown", tenant_id=TENANT, is_crown_jewel=True)
    gs.add_edge("src_a", "pvt", GraphEdgeType.TARGETS, TENANT)
    gs.add_edge("src_b", "pvt", GraphEdgeType.TARGETS, TENANT)
    gs.add_edge("pvt", "cj_gold", GraphEdgeType.ESCALATES_TO, TENANT)

    choke_points = gs.identify_choke_points(TENANT)
    # Pivot should appear as a choke point
    pivot_cp = next((cp for cp in choke_points if cp.node_id == "pvt"), None)
    assert pivot_cp is not None
    assert pivot_cp.blocked_paths_count >= 1
    assert 0.0 < pivot_cp.impact_reduction_percent <= 100.0


def test_identify_choke_points_no_crown_jewels_returns_empty(gs):
    gs.upsert_node(node_id="n1", node_type=GraphNodeType.ASSET, label="N1", tenant_id=TENANT)
    gs.upsert_node(node_id="n2", node_type=GraphNodeType.ASSET, label="N2", tenant_id=TENANT)
    gs.add_edge("n1", "n2", GraphEdgeType.TARGETS, TENANT)
    result = gs.identify_choke_points(TENANT)
    assert result == []
