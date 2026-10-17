"""Load raw Kubernetes resources from YAML files on disk."""

from __future__ import annotations

from pathlib import Path

import yaml

from kubepath.parser.models import ParseIssue


def load_yaml_files(directory: str) -> tuple[list[dict], list[ParseIssue]]:
    """Read every .yaml/.yml file in a directory into raw dicts.

    Returns a tuple of (documents, issues):
      - documents: each valid YAML document found, as a plain dict
      - issues:    files or documents we could not read, reported not dropped

    A single file may contain several resources separated by '---',
    so one file can produce multiple documents.
    """
    documents: list[dict] = []
    issues: list[ParseIssue] = []

    folder = Path(directory)
    if not folder.is_dir():
        issues.append(ParseIssue(source_file=directory, problem="Not a directory"))
        return documents, issues

    yaml_files = sorted(folder.glob("*.yaml")) + sorted(folder.glob("*.yml"))

    if not yaml_files:
        issues.append(ParseIssue(source_file=directory, problem="No YAML files found"))
        return documents, issues

    for path in yaml_files:
        try:
            text = path.read_text(encoding="utf-8")
            # safe_load_all handles multi-document files ('---' separators).
            for doc in yaml.safe_load_all(text):
                if doc is None:
                    continue  # empty document (e.g. trailing '---'), skip
                if not isinstance(doc, dict):
                    issues.append(ParseIssue(
                        source_file=path.name,
                        problem=f"Top-level YAML is not a mapping (got {type(doc).__name__})",
                    ))
                    continue
                documents.append(doc)
        except yaml.YAMLError as exc:
            issues.append(ParseIssue(source_file=path.name, problem=f"Invalid YAML: {exc}"))
        except OSError as exc:
            issues.append(ParseIssue(source_file=path.name, problem=f"Could not read file: {exc}"))

    return documents, issues