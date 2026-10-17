"""Build a NetworkX graph from parsed Kubernetes resources."""

from __future__ import annotations

import networkx as nx

from kubepath.parser.models import Resource


def build_graph(resources: list[Resource]) -> nx.DiGraph:
    """Create a directed graph with one node per resource.

    Node id   = resource.ref (e.g. 'default/Pod/web') — unique and readable.
    Node data = kind, name, namespace, and the Resource object itself,
                so later stages can read kind-specific fields from `.raw`.

    A directed graph (DiGraph) is used because attack paths have direction:
    a Service leads to a Pod, a Pod uses a ServiceAccount — not the reverse.
    """
    graph = nx.DiGraph()

    for resource in resources:
        graph.add_node(
            resource.ref,
            kind=resource.kind,
            name=resource.name,
            namespace=resource.namespace,
            resource=resource,
        )

    return graph

def add_uses_serviceaccount_edges(graph: nx.DiGraph) -> None:
    """Connect each Pod to the ServiceAccount it runs as.

    Evidence: the Pod's spec.serviceAccountName field.
    Edge direction: Pod -> ServiceAccount (the pod *uses* the identity).

    Only drawn when the named ServiceAccount actually exists as a node in
    the same namespace. If it's named but absent, we do NOT invent an edge —
    an edge with no real target would be an unsupported relationship.
    """
    for node_id, data in list(graph.nodes(data=True)):
        if data.get("kind") != "Pod":
            continue

        resource: Resource = data["resource"]
        spec = resource.raw.get("spec") or {}
        sa_name = spec.get("serviceAccountName")
        if not sa_name:
            continue  # no SA named → pod uses 'default' SA; we handle that later

        # The ServiceAccount must be in the same namespace as the Pod.
        target_ref = f"{resource.namespace}/ServiceAccount/{sa_name}"

        if graph.has_node(target_ref):
            graph.add_edge(
                node_id,
                target_ref,
                relation="uses_serviceaccount",
                evidence=f"spec.serviceAccountName = {sa_name}",
            )
            
def add_service_selects_pod_edges(graph: nx.DiGraph) -> None:
    """Connect each Service to the Pods it routes to, via label selectors.

    Evidence: the Service's spec.selector matched against each Pod's labels.
    Edge direction: Service -> Pod (traffic flows into the pod).

    Matching rule: a Service selects a Pod when EVERY key/value in the
    selector is present in the Pod's labels (subset match), and both are in
    the same namespace. An empty or missing selector matches nothing — we
    never treat "no selector" as "selects everything".
    """
    # Collect pods once, grouped by namespace, so we don't re-scan per service.
    pods = [
        (nid, d) for nid, d in graph.nodes(data=True) if d.get("kind") == "Pod"
    ]

    for svc_id, svc_data in list(graph.nodes(data=True)):
        if svc_data.get("kind") != "Service":
            continue

        svc: Resource = svc_data["resource"]
        selector = (svc.raw.get("spec") or {}).get("selector") or {}
        if not selector:
            continue  # no selector → selects nothing; do not guess

        for pod_id, pod_data in pods:
            pod: Resource = pod_data["resource"]
            if pod.namespace != svc.namespace:
                continue

            pod_labels = pod.labels
            # subset match: every selector pair must appear in the pod's labels
            if all(pod_labels.get(k) == v for k, v in selector.items()):
                graph.add_edge(
                    svc_id,
                    pod_id,
                    relation="selects_pod",
                    evidence=f"spec.selector {selector} ⊆ pod labels {pod_labels}",
                )