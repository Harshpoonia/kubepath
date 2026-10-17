"""Turn raw YAML dicts into clean, validated Resource objects."""

from __future__ import annotations

from kubepath.parser.models import ParseIssue, Resource

# Kinds that live at cluster scope — they legitimately have no namespace.
CLUSTER_SCOPED_KINDS = {"ClusterRole", "ClusterRoleBinding", "Namespace"}


def normalize(documents: list[dict]) -> tuple[list[Resource], list[ParseIssue]]:
    """Convert raw YAML dicts into Resource objects.

    Returns (resources, issues). A document missing the fields that make it
    identifiable (kind, metadata.name) is reported as an issue, not turned
    into a half-formed Resource.
    """
    resources: list[Resource] = []
    issues: list[ParseIssue] = []

    for doc in documents:
        kind = doc.get("kind")
        api_version = doc.get("apiVersion")
        metadata = doc.get("metadata") or {}
        name = metadata.get("name")

        # A resource we can't name or type is unusable downstream — flag it.
        if not kind or not name:
            label = kind or name or "unknown"
            issues.append(ParseIssue(
                source_file=f"<{label}>",
                problem="Document missing required 'kind' or 'metadata.name'",
            ))
            continue

        namespace = metadata.get("namespace")
        # Namespaced resources default to 'default' when none is given,
        # mirroring how kubectl treats them. Cluster-scoped kinds stay None.
        if kind not in CLUSTER_SCOPED_KINDS and namespace is None:
            namespace = "default"

        resources.append(Resource(
            api_version=api_version or "",
            kind=kind,
            name=name,
            namespace=namespace,
            labels=metadata.get("labels") or {},
            raw=doc,
        ))

    return resources, issues