# NetSec Agent Runtime V3 deployment assets

For a clean checkout, the cross-platform product entrypoint is:

```text
netsec init
netsec doctor --probe
netsec serve
```

See [Runtime V3 Getting Started](../docs/guides/getting-started.md) for durable
home layout, SSH/Docker/Remote MCP environment setup, background workers and
portable operation. The Kali scripts below remain deployment automation over
the same services.

Runtime V3 reads immutable product configuration from `configs/runtime-v3/` and
reviewed operational data (`model-pricing.json`, `provider-probes.yaml`) from
`configs/shared/`. Web-managed operator settings live under `runtime/config/`,
write-only secrets under `runtime/secrets/`, and runtime state under
`runtime/state/`; these runtime directories are not committed.

| File | Purpose |
| --- | --- |
| `scripts/kali/bootstrap-control-plane.sh` | Create the Python environment, install dependencies, build the React Web app, run focused smoke checks and print the `/app/` URL |

The control-plane bootstrap defaults to the `full` profile for compatibility.
Set `NETSEC_INSTALL_PROFILE` to `core`, `control-plane`, `production` or `full`
to install only the dependency layer required by the target host. `core` starts
the Agent Runtime with Pydantic/PyYAML; `control-plane` adds FastAPI/SQLAlchemy
without Knowledge, LLM, browser or heavy capability packages; `production` adds
those runtime profiles without the development test dependency.
| `scripts/kali/bootstrap-kali-product.sh` | Run the control-plane, Knowledge stack and pinned MCP preparation in the required order |
| `compose/knowledge-stack.yaml` | Loopback-only PostgreSQL/pgvector, OpenSearch, Neo4j and TEI services |
| `scripts/kali/bootstrap-knowledge-stack.sh` | Generate local service secrets, start/inspect/stop the Knowledge stack, persist connection settings and apply the idempotent pgvector/HNSW migration |
| `scripts/kali/bootstrap-mcp-connectors.sh` | Install pinned stdio MCP packages locally, enable runtime connectors and probe/import concrete schemas through the running control plane |
| `scripts/kali/run-mcp-connector.sh` | Start a managed MCP server with a minimal environment and that connector's allowlisted local credentials only |
| `scripts/kali/import-cyberstrike-knowledge.sh` | Idempotently queue prepared CyberStrike MITRE/NIST bundles through the product Knowledge ingestion API |
| `scripts/kali/check-tooling.sh` | Inspect native Kali tool availability in text or JSON form |
| `scripts/kali/verify-package.sh` | Verify a tracked-source release package before bootstrap |
| `scripts/host/prepare-runtime-v3-kali-release.ps1` | Windows compile/test/Web build/package preflight |
| `scripts/host/package-runtime-v3-for-kali.ps1` | Optional clean-HEAD archive with manifest, SBOM and SHA256 sidecars |

Generated state such as `.venv`, `.tmp`, `runtime`, `artifacts`, `output`,
`apps/web/node_modules`, `apps/web/dist` and `ref/` must not be copied into a
release transfer.

## Normal Kali preparation

```bash
bash deploy/scripts/kali/bootstrap-kali-product.sh
export PATH="$HOME/.local/bin:$HOME/go/bin:$HOME/.cargo/bin:/usr/local/bin:$PATH"
source .venv/bin/activate
bash deploy/scripts/kali/start-control-plane.sh
```

## Capability dependency stages

Runtime capability availability is reported by `preflight`; installing a
capability pack never implies that its external tool or solver is present.
V4.7 Kali environments stage the following before acceptance:

- Python provider modules: `ldap3` and `z3-solver` (included in
  `requirements.txt`, installed into `.venv`).
- Binary/compute binaries: `checksec` and `qjs` (QuickJS), exposed under
  `~/.local/bin` when the operator cannot use system apt privileges.
- Cloud CLI binaries: `aws`, `az`, `gcloud` and `kubectl`, with an explicit
  `cloud.cli.run` preflight result naming any missing provider executable.
- SageMath remains a separate heavy solver prerequisite when its package is not
  available in the Kali distribution. It must stay `unavailable` in preflight
  rather than being replaced by an unverified emulation.

After staging dependencies, start the control plane with `~/.local/bin` and
`.venv/bin` on `PATH`, then verify `/tool-inventory` before starting an Agent
Run. The control plane never installs packages inside a solve loop.

Open `http://127.0.0.1:8000/app/`. Configure model providers, Role model
routes, MCP connectors and Knowledge services from Web Settings.

The production-shaped Knowledge and MCP preparation path is:

```bash
bash deploy/scripts/kali/bootstrap-knowledge-stack.sh bootstrap
bash deploy/scripts/kali/bootstrap-mcp-connectors.sh bootstrap
bash deploy/scripts/kali/bootstrap-mcp-connectors.sh probe
```

The Kali profile enables connectors, but discovered tools stay hidden from the
model until their concrete schemas are reviewed in Web Settings. Optional MCP
credentials belong in the ignored `runtime/secrets/mcp-connectors.env` file.
Database, Embedding, search, graph and model-route changes made later in Web
Settings remain restart-bound; the initial PostgreSQL/pgvector migration is
already applied by bootstrap.

### Isolated competition target image

The `competition-isolated` profile requires an operator-verified Docker image.
The checked-in baseline Dockerfile contains a non-root Python/binutils shell
surface and never receives the host Docker socket or model secret paths:

```bash
docker build -t netsec-runtime-v3-sandbox:latest \
  -f deploy/runtime-v3/sandbox/Dockerfile .
```

Alternatively set `NETSEC_RUNTIME_V3_SANDBOX_IMAGE` to a locally reviewed image
built for the target deployment. A missing image or engine is fail-closed; the
Host process runner is never used as a fallback for an ephemeral target.

## Release package

On Windows, build Web, run the relevant gates, then package the exact commit:

```powershell
npm --prefix apps/web run build
powershell -ExecutionPolicy Bypass -File deploy/scripts/host/prepare-runtime-v3-kali-release.ps1
powershell -ExecutionPolicy Bypass -File deploy/scripts/host/package-runtime-v3-for-kali.ps1
```

On Kali, verify the archive before installing or starting anything:

```bash
unzip <package>.zip -d netsec-agent-runtime-v3
cd netsec-agent-runtime-v3
bash deploy/scripts/kali/verify-package.sh --strict-clean
```

`verify-package.sh` is read-only and does not install packages, start services,
call models, or run tools.
