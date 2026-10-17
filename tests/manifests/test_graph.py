"""Tests for the graph builder."""

from kubepath.graph.builder import (
    add_binding_grants_role_edges,
    add_role_permits_secret_edges,
    add_service_selects_pod_edges,
    add_uses_serviceaccount_edges,
    build_graph,
)
from kubepath.parser.loader import load_yaml_files
from kubepath.parser.normalizer import normalize


VULN_DIR = "tests/manifests/vulnerable"


def _graph():
    docs, _ = load_yaml_files(VULN_DIR)
    resources, _ = normalize(docs)
    g = build_graph(resources)
    add_uses_serviceaccount_edges(g)
    add_service_selects_pod_edges(g)
    add_binding_grants_role_edges(g)
    add_role_permits_secret_edges(g)
    return g


def test_every_resource_becomes_a_node():
    g = _graph()
    assert "default/Pod/web" in g
    assert "default/ServiceAccount/web-sa" in g
    assert "cluster/ClusterRole/secret-reader" in g


def test_pod_uses_serviceaccount_edge_exists_with_evidence():
    g = _graph()
    assert g.has_edge("default/Pod/web", "default/ServiceAccount/web-sa")
    edge = g["default/Pod/web"]["default/ServiceAccount/web-sa"]
    assert edge["relation"] == "uses_serviceaccount"
    assert "web-sa" in edge["evidence"]


def test_no_phantom_edge_to_missing_serviceaccount():
    """A Pod naming a non-existent SA gets no edge."""
    from kubepath.graph.builder import build_graph as bg
    from kubepath.parser.models import Resource
    pod = Resource(
        api_version="v1", kind="Pod", name="ghost", namespace="default",
        raw={"spec": {"serviceAccountName": "does-not-exist"}},
    )
    g = bg([pod])
    add_uses_serviceaccount_edges(g)
    add_service_selects_pod_edges(g)
    assert g.number_of_edges() == 0

def test_service_selects_pod_via_label_subset():
    g = _graph()  # note: update _graph to add the new edges — see below
    assert g.has_edge("default/Service/web-svc", "default/Pod/web")
    edge = g["default/Service/web-svc"]["default/Pod/web"]
    assert edge["relation"] == "selects_pod"
    
def test_serviceaccount_granted_clusterrole_via_binding():
    g = _graph()
    assert g.has_edge("default/ServiceAccount/web-sa", "cluster/ClusterRole/secret-reader")
    edge = g["default/ServiceAccount/web-sa"]["cluster/ClusterRole/secret-reader"]
    assert edge["relation"] == "granted_role"
    assert "secret-reader" in edge["evidence"]
    
def test_clusterrole_permits_secret_access():
    g = _graph()
    assert g.has_edge("cluster/ClusterRole/secret-reader", "default/Secret/db-credentials")
    edge = g["cluster/ClusterRole/secret-reader"]["default/Secret/db-credentials"]
    assert edge["relation"] == "permits_secret_access"


def test_full_attack_chain_is_connected():
    """The whole path exists edge-by-edge: Service -> Pod -> SA -> Role -> Secret."""
    import networkx as nx
    g = _graph()
    path = nx.shortest_path(
        g,
        source="default/Service/web-svc",
        target="default/Secret/db-credentials",
    )
    assert path == [
        "default/Service/web-svc",
        "default/Pod/web",
        "default/ServiceAccount/web-sa",
        "cluster/ClusterRole/secret-reader",
        "default/Secret/db-credentials",
    ]