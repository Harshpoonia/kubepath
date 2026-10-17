"""Assign a severity tier and written rationale to a detected attack path.

Severity comes from explicit, documented rules (not a numeric formula), so
every rating can be read and justified. See decision D-011.
"""

from __future__ import annotations

import networkx as nx

# Verbs that represent especially broad permission (wildcard).
WILDCARD_VERBS = {"*"}


def _role_is_cluster_wide(role_ref: str) -> bool:
    """A ClusterRole node id begins with 'cluster/'."""
    return role_ref.startswith("cluster/ClusterRole/")


def _role_uses_wildcard(graph: nx.DiGraph, role_ref: str) -> bool:
    """True if the role's rules use a wildcard verb on its secret rule."""
    resource = graph.nodes[role_ref]["resource"]
    for rule in resource.raw.get("rules") or []:
        verbs = rule.get("verbs") or []
        if any(v in WILDCARD_VERBS for v in verbs):
            return True
    return False


def grade_apt_001(graph: nx.DiGraph, nodes: list[str]) -> tuple[str, str]:
    """Return (tier, rationale) for an APT-001 match.

    APT-001 matches always have an exposed entry Service reaching a Secret
    (those are template preconditions), so the tier turns on permission breadth:
      - ClusterRole or wildcard verb -> Critical (cluster-wide blast radius)
      - namespaced Role with specific verbs -> High
    """
    # Path shape: [Service, Pod, ServiceAccount, Role/ClusterRole, Secret]
    role_ref = nodes[3]
    secret_ref = nodes[-1]

    cluster_wide = _role_is_cluster_wide(role_ref)
    wildcard = _role_uses_wildcard(graph, role_ref)

    if cluster_wide or wildcard:
        reason = "a ClusterRole" if cluster_wide else "a wildcard (*) permission"
        tier = "Critical"
        rationale = (
            f"Externally exposed Service reaches Secret '{secret_ref}' through "
            f"{reason}, giving cluster-wide access to secret data."
        )
    else:
        tier = "High"
        rationale = (
            f"Externally exposed Service reaches Secret '{secret_ref}' through a "
            f"namespaced Role; impact is limited to this namespace."
        )

    return tier, rationale


# Map each template id to the function that grades it.
GRADERS = {
    "APT-001": grade_apt_001,
}


def grade(graph: nx.DiGraph, template_id: str, nodes: list[str]) -> tuple[str, str]:
    """Dispatch to the right grader for a template; default to unrated."""
    grader = GRADERS.get(template_id)
    if grader is None:
        return "Unrated", "No severity rule defined for this template."
    return grader(graph, nodes)