# KubePath — Kubernetes Attack-Path Analyzer

A static analysis tool that reads Kubernetes YAML manifests, builds a graph of
resources and their relationships, and identifies **potential** attack paths
from an exposed workload to a sensitive asset — with the evidence behind each
link made visible.

> **Note:** A path found in configuration is a *potential* attack path, not
> proof of exploitability. Network reachability, runtime state, and admission
> controls are reported as assumptions, not facts.

## Status
🚧 In development — MVP (local YAML analysis).

## Tech stack
- Python 3.14
- PyYAML — manifest parsing
- NetworkX — graph construction and path search

## Setup
py -3.14 -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt


## Roadmap
- [x] Project scaffolding
- [ ] YAML parser
- [ ] Graph builder
- [ ] Security checks
- [ ] Attack-path templates
- [ ] Prioritization (severity tiers)
- [ ] CLI report
- [ ] Test manifests + evaluation