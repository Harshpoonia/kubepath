"""Documented attack-path templates.

Each template is an explicit, bounded pattern: the exact sequence of edge
relations that defines a known attack path, plus the conditions that must
hold at the entry point. The engine searches ONLY for these shapes — it does
not claim to discover arbitrary attacks.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class PathTemplate:
    """One named, documented attack-path pattern."""

    id: str
    name: str
    description: str
    # The ordered edge relations that make up the path, hop by hop.
    edge_sequence: list[str]
    # Node kinds expected at the start and end (sanity anchors).
    start_kind: str
    end_kind: str
    # Human-readable assumptions/unknowns to surface with every match.
    assumptions: list[str] = field(default_factory=list)


EXPOSED_WORKLOAD_TO_SECRET = PathTemplate(
    id="APT-001",
    name="Exposed Workload to Sensitive Secret",
    description=(
        "An externally exposed Service routes to a Pod that runs as a "
        "ServiceAccount which, via an RBAC binding, is granted a role "
        "permitting read access to a Secret."
    ),
    edge_sequence=[
        "selects_pod",              # Service  -> Pod
        "uses_serviceaccount",      # Pod      -> ServiceAccount
        "granted_role",             # SA       -> Role/ClusterRole
        "permits_secret_access",    # Role     -> Secret
    ],
    start_kind="Service",
    end_kind="Secret",
    assumptions=[
        "Network reachability to the exposed Service is assumed, not verified.",
        "No NetworkPolicy / admission-control enforcement is modelled.",
        "RBAC coverage is limited to documented secret-read rules (see D-007).",
    ],
)

ALL_TEMPLATES = [EXPOSED_WORKLOAD_TO_SECRET]