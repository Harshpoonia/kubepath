# KubePath

**Traces how an exposed Kubernetes service could reach a secret, and cites the config behind every step.**

KubePath reads a folder of Kubernetes YAML. It never connects to a cluster and never reads secret values.

![Attack path from Service to Pod to ServiceAccount to ClusterRole to Secret, with the evidence for each step](docs/images/attack-path.svg)

> **Potential, not proven.** KubePath reports what the config allows. It doesn't check network reachability, NetworkPolicy, admission control or anything at runtime, and every path it reports says so.

## Try it

Requires Python 3.13 or newer.

```bash
git clone https://github.com/Harshpoonia/kubepath
cd kubepath
python -m venv venv
source venv/bin/activate      # Windows: .\venv\Scripts\Activate.ps1
pip install -e .

python -m kubepath analyze tests/manifests/vulnerable
python -m kubepath analyze tests/manifests/safe
```

Add `--json` for structured output.

The vulnerable example reports one Critical path (shortened here):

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
```

The safe example reports nothing:

```
✓ No attack paths matched the documented templates.
```

## How it works

1. **Parse:** load the YAML and report anything that can't be read.
2. **Build a graph:** connect resources only where a config field justifies it, and store that field as evidence.
3. **Match:** look for documented attack patterns, not arbitrary paths.
4. **Rate:** assign Critical, High, Medium or Low by written rules, with a reason.

The reasoning behind each choice is in the [decision log](docs/decisions.md).

## What it covers

| Area | Covered | Not covered yet |
|---|---|---|
| Attack patterns | One: exposed workload to secret (APT-001) | Everything else |
| Exposure | `LoadBalancer` and `NodePort` services | Internal movement |
| RBAC | RoleBindings to a Role or ClusterRole that can read secrets | ClusterRoleBindings, users, groups, cross-namespace subjects |

## Tests

```bash
pip install -e ".[dev]"
pytest
```

Next up: more attack patterns, fix suggestions, and comparing results before and after a fix.

## License

[MIT](LICENSE)
