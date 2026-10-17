"""Search the graph for matches to documented attack-path templates."""

from __future__ import annotations

from dataclasses import dataclass

import networkx as nx

from kubepath.parser.models import Resource
from kubepath.paths.templates import ALL_TEMPLATES, PathTemplate

EXPOSED_SERVICE_TYPES = {"LoadBalancer", "NodePort"}  # D-009


@dataclass
class PathMatch:
    """A concrete attack path found in the graph, matching a template."""

    template: PathTemplate
    nodes: list[str]                       # ordered node refs, start -> end
    evidence: list[str]                    # evidence string per hop


def _service_is_exposed(graph: nx.DiGraph, node_id: str) -> bool:
    """A Service is exposed only if its type is LoadBalancer or NodePort."""
    resource: Resource = graph.nodes[node_id]["resource"]
    svc_type = (resource.raw.get("spec") or {}).get("type", "ClusterIP")
    return svc_type in EXPOSED_SERVICE_TYPES


def _walk(graph: nx.DiGraph, node: str, remaining: list[str]) -> list[list[str]]:
    """Recursively collect node sequences whose edges match `remaining` relations.

    Returns a list of node-paths (each a list of node ids). An edge qualifies
    only if its 'relation' equals the next required relation in the template.
    """
    if not remaining:
        return [[node]]  # template fully matched; this node is the end

    next_relation = remaining[0]
    results: list[list[str]] = []

    for _, target, data in graph.out_edges(node, data=True):
        if data.get("relation") != next_relation:
            continue
        for tail in _walk(graph, target, remaining[1:]):
            results.append([node] + tail)

    return results


def find_paths(graph: nx.DiGraph) -> list[PathMatch]:
    """Find every match for every documented template in the graph."""
    matches: list[PathMatch] = []

    for template in ALL_TEMPLATES:
        for node_id, data in graph.nodes(data=True):
            if data.get("kind") != template.start_kind:
                continue
            # Entry condition for this template: Service must be exposed.
            if template.start_kind == "Service" and not _service_is_exposed(graph, node_id):
                continue

            for node_path in _walk(graph, node_id, template.edge_sequence):
                # Confirm the end node is the expected kind.
                if graph.nodes[node_path[-1]].get("kind") != template.end_kind:
                    continue
                # Collect the evidence string from each edge along the path.
                evidence = [
                    graph[node_path[i]][node_path[i + 1]]["evidence"]
                    for i in range(len(node_path) - 1)
                ]
                matches.append(PathMatch(
                    template=template,
                    nodes=node_path,
                    evidence=evidence,
                ))

    return matches