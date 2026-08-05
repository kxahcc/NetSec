# NetSec V2 deployment assets

The product starts from immutable defaults in `configs/runtime.defaults.yaml`. Web-managed operator settings are persisted under `runtime/config`, and write-only secrets under `runtime/secrets`; neither directory is committed.

| File | Purpose |
| --- | --- |
| `scripts/kali/bootstrap-v2-control-plane.sh` | Create the Python environment, install full Agent dependencies, install/build the React Web app, run focused smoke tests and print the `/app/` URL |
| `scripts/kali/bootstrap-kali-product.sh` | Run the control-plane, Knowledge stack and pinned MCP preparation in the required order |
| `compose/knowledge-stack.yaml` | Loopback-only PostgreSQL/pgvector, OpenSearch and Neo4j services |
| `scripts/kali/bootstrap-knowledge-stack.sh` | Generate local service secrets, start/inspect/stop the Knowledge stack, persist its connection settings and apply the idempotent pgvector/HNSW migration |
| `scripts/kali/bootstrap-mcp-connectors.sh` | Install three pinned stdio MCP packages locally, enable their runtime connectors, and probe/import concrete schemas through the running control plane |
| `scripts/kali/run-mcp-connector.sh` | Start a managed MCP server with a minimal environment and only that connector's allowlisted local credentials |
| `scripts/kali/import-cyberstrike-knowledge.sh` | Idempotently queue the prepared CyberStrike MITRE/NIST bundles through the product Knowledge ingestion API |
| `scripts/kali/check-tooling.sh` | Inspect native Kali tool availability in text or JSON form |
| `scripts/kali/verify-v2-package.sh` | Verify an optional tracked-source release package before bootstrap |
| `scripts/kali/install-agent-worker-user-service.sh` | Install an external Agent Worker user service when the embedded single-node worker is not desired |
| `scripts/kali/install-worker-pool-user-service.sh` | Install the maintenance Worker Pool user service |
| `scripts/host/prepare-v2-kali-release.ps1` | Windows compile/test/Web build/package preflight |
| `scripts/host/package-v2-for-kali.ps1` | Optional clean-HEAD archive with manifest, SBOM and SHA256 sidecars |

For the user's direct-folder transfer workflow, copy the repository while excluding generated state such as `.venv`, `.tmp`, `runtime`, `artifacts`, `output`, `apps/web/node_modules` and `apps/web/dist`. Do not delete `ref/`; simply omit it from the transfer when it is not needed on Kali.

The normal full Kali preparation path is:

```bash
bash deploy/scripts/kali/bootstrap-kali-product.sh
export PATH="$HOME/.local/bin:$HOME/go/bin:$HOME/.cargo/bin:/usr/local/bin:$PATH"
source .venv/bin/activate
python -m netsec_control_plane --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000/app/`. Configure models, secrets, MCP connectors and Knowledge services from Web Settings. A production-shaped Knowledge setup can then be prepared with:

```bash
bash deploy/scripts/kali/bootstrap-knowledge-stack.sh bootstrap
bash deploy/scripts/kali/bootstrap-mcp-connectors.sh bootstrap
```

Start the control plane, then discover and import MCP schemas with:

```bash
bash deploy/scripts/kali/bootstrap-mcp-connectors.sh probe
```

The Kali profile enables the connectors, but discovered tools stay hidden from the LLM until their concrete schemas are reviewed in Web Settings. Optional MCP credentials are stored in the ignored `runtime/secrets/mcp-connectors.env` file instead of requiring shell exports. Database/embedding/search/graph changes made later in Web Settings remain restart-bound; the initial PostgreSQL/pgvector migration is already applied by the bootstrap. After restart, test each connection, import the prepared Knowledge bundles and review graph candidates.
