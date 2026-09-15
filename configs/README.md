# NetSec V2 configuration model

`configs/` contains committed, read-only product definitions. The Web console does not modify files in this directory.

| File | Purpose | Mutability |
| --- | --- | --- |
| `runtime.defaults.yaml` | Bootstrap defaults, runtime store locations, Agent budgets, risk defaults, Knowledge defaults, MCP policy, and integration defaults. | Read-only product default |
| `tool-registry.yaml` | Reviewed native Tool Runtime manifest: tool IDs, input contracts, phases, risk metadata, parsers, retries, and local binary dependencies. | Read-only product manifest |
| `lab-module-profiles.yaml` | Per-project lab module-index profile (module sub-paths + default credentials). NOT loaded by default; selected/uploaded per engagement at task creation (Strix-style optional instruction file). This is the only file in `configs/` allowed to name a target shape; everything else must stay target-neutral. | Reviewed seed (operator selects/loads per project) |
| ~~`completion-classes.yaml`~~ | Removed (see commit `b2c1b277`): it was a "recognise class X from response text" table that could confirm on its own -- an index page merely listing a directory name became a confirmed blind-SQLi row. Judgements now come only from the evidence ledger, and class recognition is structural plus the model. | Deleted |
| `probe-specs.yaml` | Spec-driven deterministic capability probes (class / VERDICT markers / evidence standard). | Read-only product default |
| `hint-vocabulary.yaml` | Naming-convention hints that may only **rank or group** observed paths / proof references / probe tokens -- never derive a class, never create a coverage unit, never confirm anything. Every entry declares its `source` (OWASP WSTG / CWE / common HTTP naming), a class still has to be confirmed structurally, and `NETSEC_HINT_VOCABULARY=0` disables the whole layer: inputs, coverage units and the structural class floor must stay identical with it off. Read only through `netsec_control_plane/hint_vocabulary.py`. **Retention review (design review 02 §1.2 P1–P5 / review 09 §4.1 action 2):** this layer is optional, so at a stage gate an on/off comparison is run -- if findings, coverage units and per-class results are identical with it off, the file *and* its loader are deleted rather than kept "just in case". | Read-only product default (hint-only, optional; retention is evidence-gated) |
| `provider-probes.yaml` | Declared usability probes for credential services (endpoint + auth shape). A service with no declaration is reported as `unknown`, never green. | Read-only product default (operator override in `runtime/config/provider-probes.yaml`) |
| `benchmark-profiles.yaml` | Optional submission hints for a declared proof channel (endpoint / method / where the answer goes / success criterion). Empty by default: the platform discovers the contract from the service itself, so no profile is required. | Reviewed seed (operator override in `runtime/config/benchmark-profiles.yaml`) |
| `subagent-profiles.yaml` | Sub-agent role profiles (role, tools, input/output contracts, model hints). | Read-only product default |
| `passive-commands.yaml` | Declarative allowlist for the deterministic passive-discovery bootstrap channel (subfinder/amass/dns_resolver command shapes, timeouts, fallback hints). | Read-only product default |
| `recon/` | Wordlists for the deterministic DNS/passive-recon channel: `resolvers.txt` (resolver pool) and `subdomains-common.txt` (common label seed). | Read-only product seed |
| ~~`regression-suite.yaml`~~ | Moved to `tests/fixtures/regression-suite.yaml`: the manifest names concrete lab targets, so it is a validation fixture rather than a product definition. Operators point `NETSEC_REGRESSION_SUITE` at their own manifest. | Validation fixture |
| `playbooks.json` | Seed playbook library (parameterized step templates with tool ids, argument templates, evidence/gate flags) merged with operator playbooks in `runtime/state/playbooks.json`. | Read-only seed |
| `payload-library.json` | Reviewed per-class payload baseline (SQLi/XSS/command injection/SSTI/traversal/XXE/SSRF/redirect/upload/IDOR/JWT); learned candidates are merged here on admin approval. | Reviewed baseline (admin approval writes back) |
| `cve-curated.json` | Reviewed component→version→CVE baseline used by `cve_lookup`; learned external mappings are merged here on admin approval. | Reviewed baseline (admin approval writes back) |
| `tool-policy.yaml` | Tool catalog policy: direct-preferred tool order, per-node blocked tool prefixes, Host common tool order, readiness tool hints. | Read-only product default |
| `model-hints.yaml` | Node-level model hint policy (fast vs strong routes) used by the run-agent bridge. | Read-only product default |
| `skill-family-rules.yaml` | Keyword→Skill family recommendation rules (data-driven, not code). | Read-only product default |
| `stage-gates.yaml` | Stage quality gate requirements (evidence/coverage thresholds per stage). | Read-only product default |
| `host-state-machine.yaml` | Data-driven Host state-machine definition (phase skeleton, transitions, gate requirements) read by the state-machine engine; declarative only, no per-target or code rules. | Read-only product default |
| `model-pricing.json` | Active LLM pricing catalog (current models only, Web picker source). Explicit prices in this file are authoritative; LiteLLM's bundled cost map (updated via `pip install -U litellm`, offline) only fills in models without an explicit price, and `runtime/config/model-pricing.json` deep-merges operator overrides on top. | Reviewed baseline (operator override in runtime) |
| ~~`replay/*.json`~~ | Moved to `tests/fixtures/replay/`: recorded LLM replay fixtures for demo/dry-run mode (`demo-full-flow.json` includes `stage1-flow.json` + `host-proof-loop.json`). They are test artifacts, not product configuration. | Validation fixture |

Everything under `configs/` is target-neutral on purpose. A concrete lab or
customer target belongs in `runtime/` (operator-managed), in
`lab-module-profiles.yaml` (selected per engagement), or in a test fixture --
never in a product definition file.

Both documents are versioned contracts:

- `runtime.defaults.yaml` declares `netsec.runtime_defaults/2`; `system_defaults` is validated by `netsec.system_config/1` before it becomes a Web-managed runtime document.
- `tool-registry.yaml` declares `netsec.tool_registry/2`; startup rejects missing versions, duplicate IDs, invalid risk metadata, and deprecated parameter aliases.

Actual operator configuration is persisted outside Git:

| Runtime path | Managed data |
| --- | --- |
| `runtime/config/system.json` | Database, Embedding, vector index, reranker, search index, graph database, and object storage |
| `runtime/config/model-provider.json` | Default model route and per-role model routes |
| `runtime/config/mcp-connectors.yaml` | External MCP servers, server approval state, and read-only discovered tool catalogs |
| `runtime/state/payload-learned.json` | Auto-learned payload candidates (from confirmed channel validations and operator submissions) awaiting approval |
| `runtime/state/cve-learned.json` | Auto-learned component→CVE candidates (from external intel lookups) awaiting approval |
| `runtime/secrets/system.env` | Database/RAG/backend credentials |
| `runtime/secrets/model-provider.env` | Model provider credentials |

The Web settings API writes only these runtime files. Saving a database, Embedding, model, or MCP setting never rewrites `runtime.defaults.yaml` or `tool-registry.yaml`.

Tool layers are intentionally separate:

1. Agent built-ins such as `tool_search`, `tool_detail`, `resource_read`, `online_search`, and `tool_call` are implemented in code.
2. Native adapters are declared in `tool-registry.yaml` and executed through ScopeGuard, PolicyEngine, Human Gate, parsers, and evidence envelopes.
3. Kali binaries are discovered from `PATH` and known installation locations; an installed binary is not automatically treated as a reviewed callable adapter.
4. External MCP servers are user-managed runtime integrations. `tools/list` is a read-only catalog; approval applies to the complete server, so all current and newly discovered tools inherit the same trust decision.
5. Skills are context packages, not Kali binaries or MCP tools. Knowledge retrieval is a platform service and its output remains distinct from target observations.

## Maintenance rules

Add a runtime default only when a named consumer reads it. Web-editable values belong in one of the runtime stores above and must have a typed API document, connection check, persistence test, and restart/reindex semantics where applicable. Provider, database, and remote-service secrets are represented by `*_env` references. The loopback-only bundled Metasploit RPC service keeps a documented local bootstrap credential so a single-user Kali deployment works without extra shell setup; `MSF_RPC_PASS` always takes precedence and must replace it for shared or non-local deployments.

Adding a native tool requires all of the following:

1. A reviewed entry in `tool-registry.yaml` with a stable ID, phases, risk metadata, semantic input schema, parser, and execution notes.
2. A native executor/adapter implementation. Presence of a Kali binary alone never makes it callable.
3. Dynamic Scope/Policy/Human Gate handling appropriate to the operation. The manifest must not hide capability merely because it can be risky.
4. A structured observation parser and artifact/evidence behavior.
5. Registry schema, dry-run command construction, redaction, and policy tests.

External MCP tools follow server configuration, probe, catalog refresh, and server approval instead. They must not be copied into `tool-registry.yaml` or managed as individual approval records.
