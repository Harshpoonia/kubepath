# Decision Log — KubePath

A running record of the decisions made while building KubePath, why they were
made, and what has changed. Kept so any choice can be explained and defended
later, and so the project's scope stays honest about what it does and doesn't claim.

Format: newest entries at the top of the Decisions section. Progress and Changelog
track state and notable shifts.

---

## Decisions

### D-011 · Severity by documented tier rules, not a numeric score (2026-10-17)
**Decision:** Severity is assigned by explicit, written rules per template, each
match carrying a tier (Critical/High/Medium/Low) plus a one-sentence rationale citing
the factors that set it. No weighted numeric formula.
**For APT-001:** exposed entry + reaches a Secret is the baseline; the tier then turns
on permission breadth — a ClusterRole or wildcard verb → **Critical** (cluster-wide
blast radius); a namespaced Role with specific verbs → **High**.
**Why:** The concept doc favours transparent, explainable tiers over an opaque score
with arbitrary weights. A written rationale is defensible in review; a magic number is not.


### D-010 · CLI output: human-readable text by default, `--json` flag (2026-10-17)
**Decision:** The CLI prints formatted plain text by default and accepts a `--json`
flag that emits the same analysis as structured JSON. No `rich`/color dependency for
the MVP.
**Why:** Plain text keeps the MVP lean and readable. Structured JSON is the format a
later dashboard and the "re-run after fix and compare" deliverable will consume, so
producing it now (from one source) avoids rework and matches the JSON-first storage plan.


### D-009 · "Exposed" means Service type LoadBalancer or NodePort (2026-10-17)
**Decision:** For the attack-path entry point, a Service counts as externally
exposed only if its `spec.type` is `LoadBalancer` or `NodePort`. ClusterIP and
headless services are not treated as exposed.
**Why:** These two types are the ones genuinely reachable from outside the cluster,
matching the "internet-facing" entry point in the concept doc. It keeps false
positives low. Internal-exposure/lateral-movement variants are noted as future
extensions, not claimed now.

### D-008 · RBAC modelling scoped to clearly-correct cases (2026-10-17)
**Decision:** Model the binding (ServiceAccount → Role/ClusterRole) and permission
(Role → Secret) edges only for unambiguous cases. Handle: ServiceAccount subjects,
RoleBinding → Role (same namespace), RoleBinding → ClusterRole. Defer and flag:
cross-namespace subjects, Group/User subjects, and ClusterRoleBinding.
**Why:** Full RBAC semantics (wildcards, resourceNames, aggregation) are large and
error-prone. Guessing the ambiguous cases would risk false edges, which breaks the
project's core promise. A documented boundary is more defensible than silent guessing.

### D-007 · MVP secret-permission rule kept deliberately narrow (2026-10-17)
**Decision:** For the MVP, treat a role as granting secret access only when its rules
allow `get`, `list`, or `*` on `secrets`.
**Why:** This is the permission that matters most for a path to a Secret, it is
unambiguous, and it keeps the detection honest about its (limited) scope rather than
claiming exhaustive RBAC coverage.

### D-006 · Every edge carries evidence (ongoing, set 2026-10-17)
**Decision:** Each graph edge stores an `evidence` string naming the exact config
field that justified it, plus a `relation` type.
**Why:** The project's central claim is "evidence-backed paths." Making evidence a
required property of every edge turns that claim into something enforced by the code.

### D-005 · No phantom edges — relationships require both endpoints present (2026-10-17)
**Decision:** An edge is only drawn when both nodes exist in the parsed manifests
(e.g. a Pod naming a ServiceAccount that isn't present gets no edge). Label-selector
matching uses subset semantics and same-namespace scope.
**Why:** Asserting a relationship the manifests don't support would be a false claim.
Tested explicitly (phantom-edge test).

### D-004 · Directed graph (NetworkX DiGraph) (2026-10-17)
**Decision:** Use a directed graph for resources and relationships.
**Why:** Attack paths have direction (entry → workload → identity → target).
Direction lets path search follow the route an attacker would take.

### D-003 · Parser reports problems, never drops silently (2026-10-14)
**Decision:** Loader and normalizer return `(results, issues)`. Malformed or
unidentifiable documents become reported issues, not discarded or half-built objects.
**Why:** A security tool that silently ignores input it can't handle is untrustworthy.
Visible gaps are part of the deliverable.

### D-002 · Typed dataclasses for internal resources (2026-10-14)
**Decision:** Represent parsed resources as a typed `Resource` dataclass, keeping the
full original manifest in a `raw` field for later stages.
**Why:** Type safety and readability over plain dicts; `raw` avoids pre-extracting
every field up front while keeping kind-specific data available downstream.

### D-001 · Build step-by-step locally, CLI before UI (2026-10-13)
**Decision:** Implement the tool incrementally by hand, as a command-line tool first;
FastAPI/Streamlit deferred. Python 3.14, PyYAML, NetworkX; pytest for tests.
**Why:** The goal is to understand and defend the code, not to ship fast. A working
CLI is a complete project; a dashboard over broken logic is not. (Python 3.14 chosen
over the just-released 3.15 to avoid library-compatibility gaps.)

---

## Progress

| Phase | Status |
|-------|--------|
| 0. Environment + scaffolding | ✅ Done |

| 1. Project structure, git, README | ✅ Done |

| 2. YAML parser (loader, normalizer, models) | ✅ Done, tested |

| 3. Graph builder | ✅ Done, tested |
| — Pod → ServiceAccount (`uses_serviceaccount`) | ✅ Done, tested |
| — Service → Pod (`selects_pod`) | ✅ Done, tested |
| — ServiceAccount → Role (`granted_role`) | ✅ Done, tested |
| — Role → Secret (`permits_access`) | ✅ Done, tested |

| 4. Security checks | ⬜ Not started |

| 5. Attack-path templates | 🚧 First template done (APT-001), tested |

| 6. Prioritization (severity tiers) | ⬜ Not started |

| 7. CLI report | ✅ Done (text + JSON) |

| 8. Test manifests + evaluation | 🚧 Vulnerable + safe twin established |

---

## Changelog (notable changes)

- **2026-10-17** — CLI working end to end: `python -m kubepath analyze <dir>` prints the found path with per-hop evidence and assumptions; `--json` emits structured output. Vulnerable folder flags APT-001; safe folder clean.
- **2026-10-17** — Path engine built. Template APT-001 (Exposed Workload → Secret) found on vulnerable manifest and correctly NOT found on safe twin (same shape, role grants pods not secrets).
- **2026-10-17** — Completed graph builder: RBAC permission edge (Role→Secret). Full attack chain (Service→Pod→SA→Role→Secret) now connected and tested.
- **2026-10-17** — Added Service→Pod selector edge; added RBAC binding edge (in progress).
- **2026-10-17** — Graph builder created with first evidence-backed edge.
- **2026-10-14** — Parser completed with pytest suite.
- **2026-10-13** — Project scaffolded; environment set up (Python 3.14, venv, git).

---

## Known limitations (deliberate, for the report)
- Static YAML only — no live-cluster collection, no runtime/network reachability.
- RBAC coverage is partial by design (see D-007, D-008).
- Paths found are *potential*, not confirmed exploitable.