"""Tests for the YAML parser (loader + normalizer)."""

from kubepath.parser.loader import load_yaml_files
from kubepath.parser.normalizer import normalize

VULN_DIR = "tests/manifests/vulnerable"


def test_loads_all_documents():
    """Every resource across all files is found, including multi-doc files."""
    docs, issues = load_yaml_files(VULN_DIR)
    kinds = sorted(d.get("kind") for d in docs)
    assert kinds == ["ClusterRole", "Pod","RoleBinding","Secret", "Service", "ServiceAccount"]
    assert issues == []


def test_namespaced_resources_get_namespace():
    """A namespaced resource with no namespace defaults to 'default'."""
    docs, _ = load_yaml_files(VULN_DIR)
    resources, _ = normalize(docs)
    pod = next(r for r in resources if r.kind == "Pod")
    assert pod.namespace == "default"
    assert pod.ref == "default/Pod/web"


def test_cluster_scoped_has_no_namespace():
    """A ClusterRole stays cluster-scoped — no fake namespace invented."""
    docs, _ = load_yaml_files(VULN_DIR)
    resources, _ = normalize(docs)
    cr = next(r for r in resources if r.kind == "ClusterRole")
    assert cr.namespace is None
    assert cr.ref == "cluster/ClusterRole/secret-reader"


def test_missing_kind_is_reported_not_dropped():
    """A document without 'kind' becomes an issue, not a broken Resource."""
    resources, issues = normalize([{"metadata": {"name": "orphan"}}])
    assert resources == []
    assert len(issues) == 1