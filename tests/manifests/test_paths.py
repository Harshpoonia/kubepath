"""Tests for the attack-path engine."""

from kubepath.graph.builder import (
    add_binding_grants_role_edges,
    add_role_permits_secret_edges,
    add_service_selects_pod_edges,
    add_uses_serviceaccount_edges,
    build_graph,
)
from kubepath.parser.loader import load_yaml_files
from kubepath.parser.normalizer import normalize
from kubepath.paths.engine import find_paths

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


def test_finds_the_exposed_workload_to_secret_path():
    matches = find_paths(_graph())
    assert len(matches) == 1
    m = matches[0]
    assert m.template.id == "APT-001"
    assert m.nodes == [
        "default/Service/web-svc",
        "default/Pod/web",
        "default/ServiceAccount/web-sa",
        "cluster/ClusterRole/secret-reader",
        "default/Secret/db-credentials",
    ]
    assert len(m.evidence) == 4  # one evidence string per hop


def test_evidence_is_captured_for_every_hop():
    m = find_paths(_graph())[0]
    assert all(ev for ev in m.evidence)  # no empty evidence strings
    
SAFE_DIR = "tests/manifests/safe"


def _graph_from(directory):
    docs, _ = load_yaml_files(directory)
    resources, _ = normalize(docs)
    g = build_graph(resources)
    add_uses_serviceaccount_edges(g)
    add_service_selects_pod_edges(g)
    add_binding_grants_role_edges(g)
    add_role_permits_secret_edges(g)
    return g


def test_safe_cluster_yields_no_paths():
    """Same shape as the vulnerable case, but the role grants pods not secrets.
    The engine must report ZERO paths — no false positive."""
    matches = find_paths(_graph_from(SAFE_DIR))
    assert matches == []
    
def test_apt_001_is_critical_via_clusterrole():
    """The vulnerable case uses a ClusterRole, so it must grade Critical."""
    from kubepath.report import analyze
    result = analyze(VULN_DIR)
    assert len(result["paths"]) == 1
    p = result["paths"][0]
    assert p["severity"] == "Critical"
    assert "ClusterRole" in p["severity_rationale"]