"""Run the full analysis pipeline and shape the result as plain data.

Kept separate from any presentation (text/JSON/dashboard) so every surface
consumes the same structured result.
"""

from __future__ import annotations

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
from kubepath.scoring.severity import grade


def analyze(directory: str) -> dict:
    """Run load -> normalize -> graph -> path-search on a manifest directory.

    Returns a JSON-serializable dict describing resources parsed, issues found,
    and attack paths detected (with per-hop evidence and template assumptions).
    """
    raw_docs, load_issues = load_yaml_files(directory)
    resources, norm_issues = normalize(raw_docs)

    graph = build_graph(resources)
    add_uses_serviceaccount_edges(graph)
    add_service_selects_pod_edges(graph)
    add_binding_grants_role_edges(graph)
    add_role_permits_secret_edges(graph)

    matches = find_paths(graph)

    issues = [
        {"source": i.source_file, "problem": i.problem}
        for i in (load_issues + norm_issues)
    ]

    paths = []
    for m in matches:
        # Pair each hop (edge) with the evidence that justifies it.
        hops = [
            {"from": m.nodes[i], "to": m.nodes[i + 1], "evidence": m.evidence[i]}
            for i in range(len(m.nodes) - 1)
        ]
        tier, rationale = grade(graph, m.template.id, m.nodes)
        paths.append({
            "template_id": m.template.id,
            "template_name": m.template.name,
            "description": m.template.description,
            "severity": tier,
            "severity_rationale": rationale,
            "nodes": m.nodes,
            "hops": hops,
            "assumptions": m.template.assumptions,
        })

    return {
        "directory": directory,
        "resource_count": len(resources),
        "issues": issues,
        "paths": paths,
    }