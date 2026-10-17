"""Command-line entry point: python -m kubepath analyze <dir> [--json]"""

from __future__ import annotations

import argparse
import json
import sys

from kubepath.report import analyze


def _print_text(result: dict) -> None:
    """Human-readable rendering of an analysis result."""
    print(f"\nKubePath analysis of: {result['directory']}")
    print(f"Resources parsed: {result['resource_count']}")

    issues = result["issues"]
    if issues:
        print(f"\n⚠ Parse issues ({len(issues)}):")
        for i in issues:
            print(f"  - [{i['source']}] {i['problem']}")

    paths = result["paths"]
    if not paths:
        print("\n✓ No attack paths matched the documented templates.")
        return

    print(f"\n✗ Attack paths found: {len(paths)}")
    for n, p in enumerate(paths, start=1):
        print(f"\n  [{n}] {p['template_id']} — {p['template_name']}")
        print(f"      Severity: {p['severity']} — {p['severity_rationale']}")
        print(f"      {p['description']}")
        print("      Path:")
        print(f"        {' → '.join(p['nodes'])}")
        print("      Evidence per hop:")
        for hop in p["hops"]:
            print(f"        • {hop['from']} → {hop['to']}")
            print(f"            {hop['evidence']}")
        print("      Assumptions / unknowns:")
        for a in p["assumptions"]:
            print(f"        - {a}")
    print()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="kubepath", description="Kubernetes attack-path analyzer")
    sub = parser.add_subparsers(dest="command", required=True)

    analyze_cmd = sub.add_parser("analyze", help="Analyze a directory of YAML manifests")
    analyze_cmd.add_argument("directory", help="Path to a folder of Kubernetes YAML files")
    analyze_cmd.add_argument("--json", action="store_true", help="Output structured JSON")

    args = parser.parse_args(argv)

    if args.command == "analyze":
        result = analyze(args.directory)
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            _print_text(result)
        # Exit code 1 if any path was found — useful for CI / scripting later.
        return 1 if result["paths"] else 0

    return 0


if __name__ == "__main__":
    sys.exit(main())