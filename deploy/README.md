# NetSec Agent Runtime V3 deployment assets

Runtime V3 reads immutable product configuration from `configs/runtime-v3/` and
reviewed operational data (`model-pricing.json`, `provider-probes.yaml`) from
`configs/shared/`. Web-managed operator settings live under `runtime/config/`,
write-only secrets under `runtime/secrets/`, and runtime state under
`runtime/state/`; these runtime directories are not committed.

| File | Purpose |
| --- | --- |
| `scripts/kali/bootstrap-control-plane.sh` | Create the Python environment, install dependencies, build the React Web app, run focused smoke checks and print the `/app/` URL |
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
