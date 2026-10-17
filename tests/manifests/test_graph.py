"""Tests for the graph builder."""

from kubepath.graph.builder import (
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