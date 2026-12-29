# NetSec Agent Runtime V3

[简体中文](README.md) | English

**A unified autonomous agent runtime and operations console for authorized security testing.**

`V3.1.0` current stable release · compatible baseline [`v3.0.0`](CHANGELOG.md) · Python 3.13+ · Node.js 22+

![NetSec Agent V3 operations console](docs/assets/v3-agent-chat.png)

## Overview

NetSec brings target exploration, security capabilities, execution environments, evidence verification and reporting
into one Runtime V3. The model owns exploration, mechanism and tool selection. The platform owns scope, Rules of
Engagement, approvals, evidence identity, cleanup proof, budgets, terminal state and delivery.

Use it only against assets you own, targets with explicit authorization, isolated ranges and approved research
environments. The console and core workflows support Simplified Chinese and English.

## Core Capabilities

- One Agent Runtime for conversational exploration and structured professional tasks;
- Scope-aware projects, immutable configuration snapshots, approvals and readback-based cleanup;
- Environment-neutral tools across local hosts, SSH Kali VMs, isolated containers, platform sandboxes and Remote MCP;
- Canonical observation, artifact, evidence, verdict, finding and report lineage;
- Durable event-sourced recovery, leases, checkpoints and same-Run budget continuation;
- Stable context prefix, append-only history, bounded compaction and cost/cache accounting;
- Project materials from uploads, archives and Git repositories with frozen input manifests;
- Local BM25 + SQL graph knowledge by default, with optional hybrid and external retrieval;
- Central provider/model catalog and credentials with project/session/Run boundaries and reasoning controls.

## Showcase

### Agent Chat and Run Configuration

![Agent Chat](docs/assets/v3-agent-chat.png)

### Settings Center

![Settings Center](docs/assets/v3-settings.png)

## Quick Start

Prerequisites: Python 3.13+, Node.js 22+ and Git.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[control-plane,model-litellm,capabilities]"
npm --prefix apps/web ci
npm --prefix apps/web run build
netsec init
netsec doctor --probe
netsec serve
```

Open `http://127.0.0.1:8000/app/`, create the local administrator password, configure a model provider, create an
authorized project, then start a Run from Agent Chat or Professional Mode.

The full walkthrough is in [First Local Run](docs/tutorials/first-local-run.md) (Simplified Chinese).

## Documentation

Core repository documentation is currently maintained in Simplified Chinese, with this English README as the public
entry point. Sections are organized with Diátaxis:

- [Tutorials](docs/tutorials/README.md) — learn by completing a real path;
- [How-to guides](docs/how-to/README.md) — accomplish installation, configuration, operation and recovery tasks;
- [Reference](docs/reference/README.md) — look up the CLI, configuration paths, API and gates;
- [Explanation](docs/explanation/README.md) — understand architecture, authority, context, evidence and security;
- [Documentation home](docs/README.md) — complete navigation by reader role and task.

Product [overview](docs/product/overview.md), [capabilities](docs/product/capabilities.md) and
[limitations](docs/product/limitations.md) are also available in Simplified Chinese.

Engineering authority lives in the [authoritative design](docs/design/runtime-v3-authoritative-design.md), executable
[Runtime V3 contracts](docs/runtime-v3-contracts/README.md), [roadmap](docs/design/r0-implementation-roadmap.md), and
[audit closure ledger](docs/audit/runtime-v3-closure-ledger.md), with key decisions indexed in
[Architecture Decisions](docs/decisions/README.md).

## Build and Verify

```bash
python scripts/build_runtime_v3_distributions.py --output .tmp/wheels
python -m pytest tests/unit/test_docs_layout.py -q
python -m pytest tests/unit/test_runtime_v3_distribution_boundaries.py -q
python tests/gates/runtime_v3_fast_gate.py
python tests/gates/release_regression_gate.py --output artifacts/release-regression-gate.json
python tests/gates/holdout_gate.py --output artifacts/release-holdout-gate.json
```

## Contributing and Security

- [Contributing guide](CONTRIBUTING.md)
- [Repository maintenance](docs/how-to/maintain-repository.md)
- [Security policy](SECURITY.md)
- [AI development invariants](AGENTS.md)

## License

NetSec-owned source code and documentation are licensed under the
[Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for attribution.

Vendored third-party Skill packages keep their own licenses: `skills/cyberstrike/` is
[AGPL-3.0-only](skills/cyberstrike/LICENSE), and three Trail of Bits Skill packages are CC BY-SA 4.0;
see [skills/TRAILOFBITS_NOTICE.md](skills/TRAILOFBITS_NOTICE.md).

