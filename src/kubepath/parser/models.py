"""Internal data shapes for parsed Kubernetes resources."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Resource:
    """A single Kubernetes resource, normalized into a predictable shape.

    We keep the full original manifest in `raw` so later stages can pull
    out kind-specific fields (selectors, serviceAccountName, RBAC rules)
    without the parser needing to know about every field up front.
    """

    api_version: str
    kind: str
    name: str
    namespace: str | None          # None for cluster-scoped kinds (e.g. ClusterRole)
    labels: dict[str, str] = field(default_factory=dict)
    raw: dict = field(default_factory=dict)

    @property
    def ref(self) -> str:
        """A short, unique, human-readable identifier for this resource."""
        scope = self.namespace if self.namespace else "cluster"
        return f"{scope}/{self.kind}/{self.name}"


@dataclass
class ParseIssue:
    """Something we couldn't parse cleanly — reported, not silently dropped."""

    source_file: str
    problem: str