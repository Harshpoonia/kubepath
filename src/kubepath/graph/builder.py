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
def add_binding_grants_role_edges(graph: nx.DiGraph) -> None:
    """Connect each ServiceAccount subject to the Role/ClusterRole it is bound to.

    Evidence: a RoleBinding's `subjects` (the ServiceAccount) and `roleRef`
    (the role being granted).
    Edge direction: ServiceAccount -> Role  (the identity gains the role's powers).

    MVP scope — we handle the clearly-correct cases and skip ambiguous ones:
      - subject kind must be 'ServiceAccount' (Group/User subjects are deferred)
      - RoleBinding -> Role: the Role must be in the binding's namespace
      - RoleBinding -> ClusterRole: allowed (namespaced grant of a cluster role)
      - cross-namespace subjects and ClusterRoleBinding are NOT handled here;
        they are later templates, not silent guesses.
    """
    for bind_id, bind_data in list(graph.nodes(data=True)):
        if bind_data.get("kind") != "RoleBinding":
            continue

        binding: Resource = bind_data["resource"]
        raw = binding.raw
        ns = binding.namespace

        role_ref = raw.get("roleRef") or {}
        role_kind = role_ref.get("kind")      # "Role" or "ClusterRole"
        role_name = role_ref.get("name")
        if not role_kind or not role_name:
            continue  # malformed binding, nothing to connect

        # Resolve the role node id based on its scope.
        if role_kind == "Role":
            role_ref_id = f"{ns}/Role/{role_name}"
        elif role_kind == "ClusterRole":
            role_ref_id = f"cluster/ClusterRole/{role_name}"
        else:
            continue  # unknown roleRef kind

        if not graph.has_node(role_ref_id):
            continue  # role named but not present → no phantom edge

        for subject in raw.get("subjects") or []:
            if subject.get("kind") != "ServiceAccount":
                continue  # defer Group/User subjects

            sa_name = subject.get("name")
            if not sa_name:
                continue

            # Subject namespace: explicit, else the binding's namespace.
            sa_ns = subject.get("namespace") or ns
            if sa_ns != ns:
                continue  # cross-namespace subject deferred for MVP

            sa_ref_id = f"{sa_ns}/ServiceAccount/{sa_name}"
            if not graph.has_node(sa_ref_id):
                continue  # subject named but SA not present → no phantom edge

            graph.add_edge(
                sa_ref_id,
                role_ref_id,
                relation="granted_role",
                evidence=(
                    f"RoleBinding {binding.name} binds SA '{sa_name}' "
                    f"to {role_kind} '{role_name}'"
                ),
            )
            
# RBAC verbs that meaningfully grant read access to a secret's contents.
SECRET_READ_VERBS = {"get", "list", "watch", "*"}


def _rule_covers_secrets(rule: dict) -> bool:
    """True if an RBAC rule grants a secret-read verb on the 'secrets' resource.

    Checks the core API group (secrets live in the "" group) with a
    secret-read verb. Wildcards ('*') in either resources or verbs count.
    MVP scope: we do not model resourceNames restrictions or other groups.
    """
    resources = rule.get("resources") or []
    verbs = rule.get("verbs") or []
    api_groups = rule.get("apiGroups") or []

    covers_secrets = "secrets" in resources or "*" in resources
    has_read_verb = any(v in SECRET_READ_VERBS for v in verbs)
    # Secrets are in the core group: "" (or "*" if the rule wildcards groups).
    in_core_group = "" in api_groups or "*" in api_groups

    return covers_secrets and has_read_verb and in_core_group


def add_role_permits_secret_edges(graph: nx.DiGraph) -> None:
    """Connect a Role/ClusterRole to each Secret its rules allow reading.

    Evidence: the specific RBAC rule (resources + verbs) that grants access.
    Edge direction: Role -> Secret (the role permits access to the secret).

    MVP scope: matches rules granting get/list/watch/* on 'secrets' in the
    core API group. A Role (namespaced) can only reach Secrets in its own
    namespace; a ClusterRole can reach Secrets in any namespace.
    """
    roles = [
        (nid, d) for nid, d in graph.nodes(data=True)
        if d.get("kind") in ("Role", "ClusterRole")
    ]
    secrets = [
        (nid, d) for nid, d in graph.nodes(data=True)
        if d.get("kind") == "Secret"
    ]

    for role_id, role_data in roles:
        role: Resource = role_data["resource"]
        rules = role.raw.get("rules") or []

        # Find the first rule that grants secret read — that's our evidence.
        matching_rule = next((r for r in rules if _rule_covers_secrets(r)), None)
        if matching_rule is None:
            continue

        is_cluster_role = role.kind == "ClusterRole"

        for secret_id, secret_data in secrets:
            secret: Resource = secret_data["resource"]
            # A namespaced Role only reaches secrets in its own namespace.
            if not is_cluster_role and secret.namespace != role.namespace:
                continue

            graph.add_edge(
                role_id,
                secret_id,
                relation="permits_secret_access",
                evidence=(
                    f"rule allows {matching_rule.get('verbs')} on "
                    f"{matching_rule.get('resources')} (apiGroups "
                    f"{matching_rule.get('apiGroups')})"
                ),
            )