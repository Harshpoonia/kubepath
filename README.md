# KubePath — Kubernetes Attack-Path Analyzer

KubePath reads Kubernetes YAML manifests, builds a graph of resources and their
relationships, and finds **evidence-backed potential attack paths** from an
externally exposed workload to a sensitive asset — showing the configuration
behind every link and the assumptions behind every claim.

> **Potential, not proven.** A path found in configuration is a *potential*
> attack path, not proof of exploitability. Network reachability, runtime state,
> NetworkPolicy, and admission control are reported as assumptions — not asserted
> as facts. KubePath never claims a relationship the manifests don't support.

---

## What it does

- **Parses** Services, Pods, ServiceAccounts, Roles, ClusterRoles, and
  RoleBindings from a folder of manifests — reporting anything it can't parse
  rather than dropping it silently.
- **Builds a directed graph** where every edge is justified by a specific
  configuration field (a selector, a `serviceAccountName`, an RBAC rule).
- **Detects documented attack-path templates** — not arbitrary paths. It finds
  only known, named patterns and stays silent on everything else.
- **Rates severity** with transparent tiers (Critical/High/Medium/Low) and a
  written rationale — no opaque numeric score.
- **Outputs** a human-readable report or structured JSON.

## Example

A workload where an internet-facing Service routes to a Pod whose ServiceAccount
is granted cluster-wide secret access:

## Example

A workload where an internet-facing Service routes to a Pod whose ServiceAccount
is granted cluster-wide secret access:

```
python -m kubepath analyze tests/manifests/vulnerable
```

```
✗ Attack paths found: 1

  [1] APT-001 — Exposed Workload to Sensitive Secret
      Severity: Critical — Externally exposed Service reaches Secret
      'default/Secret/db-credentials' through a ClusterRole, giving
      cluster-wide access to secret data.
      Path:
        default/Service/web-svc → default/Pod/web →
        default/ServiceAccount/web-sa → cluster/ClusterRole/secret-reader →
        default/Secret/db-credentials
      Evidence per hop:
        • Service → Pod:  spec.selector {'app': 'frontend'} ⊆ pod labels
        • Pod → SA:       spec.serviceAccountName = web-sa
        • SA → Role:      RoleBinding binds SA 'web-sa' to ClusterRole 'secret-reader'
        • Role → Secret:  rule allows ['get','list'] on ['secrets']
      Assumptions / unknowns:
        - Network reachability to the exposed Service is assumed, not verified.
        - No NetworkPolicy / admission-control enforcement is modelled.
```

Run it against the safe twin and it correctly reports nothing:

```
python -m kubepath analyze tests/manifests/safe
✓ No attack paths matched the documented templates.
```

## How it works

YAML manifests
→ Parser (loader + normalizer → typed Resource objects)
→ Graph builder (NetworkX DiGraph; evidence-backed typed edges)
→ Path engine (matches documented templates by edge sequence)
→ Severity (documented tier rules + written rationale)
→ CLI report (text or --json)


Every edge type is a documented relationship:
`selects_pod`, `uses_serviceaccount`, `granted_role`, `permits_secret_access`.

## Install & run

```bash
py -3.14 -m venv venv
.\venv\Scripts\Activate.ps1          # Windows (use source venv/bin/activate on Linux/macOS)
pip install -r requirements.txt
pip install -e .

python -m kubepath analyze <folder-of-yaml>
python -m kubepath analyze <folder-of-yaml> --json
```

Run the tests:

```bash
pytest
```

## Scope (what it deliberately does and does not claim)

KubePath is an MVP focused on **local static analysis of supplied YAML**. It is
intentionally bounded — these are documented decisions, not oversights:

- **Static only** — no live-cluster collection, no runtime or network reachability.
- **One attack-path template** (APT-001). It does not claim exhaustive discovery.
- **Partial RBAC** — detects secret-read rules (`get`/`list`/`watch`/`*` on
  `secrets`); defers cross-namespace subjects, Group/User subjects, and
  ClusterRoleBindings.
- **"Exposed"** means Service type `LoadBalancer` or `NodePort`.
- **Never reads Secret values** — works from metadata and access scope only.

Design decisions and their rationale are recorded in
[`docs/decisions.md`](docs/decisions.md).

## Tech stack

Python 3.14 · PyYAML · NetworkX · pytest

## Roadmap

- [x] YAML parser with validation
- [x] Evidence-backed resource graph
- [x] Attack-path template engine (APT-001)
- [x] Severity tiers with rationale
- [x] CLI (text + JSON)
- [x] Vulnerable / safe test manifests
- [ ] Additional path templates
- [ ] Remediation suggestions
- [ ] Before/after re-run comparison
- [ ] Dashboard (FastAPI + Streamlit)

## Status

🚧 Active development — core MVP complete.

## License

MIT — see [LICENSE](LICENSE).

---

Built by Harsh — [github.com/Harshpoonia](https://github.com/Harshpoonia)

