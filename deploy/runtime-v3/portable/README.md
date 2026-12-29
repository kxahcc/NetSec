# NetSec Runtime V3 Portable Bundle

This archive contains the headless Runtime V3 contracts, Agent kernel,
capability/provider runtime and CLI. It intentionally excludes the Web UI,
control-plane service, PostgreSQL requirement, full Kali image, development
skills library and repository artifacts.

This archive is the default packaging boundary for external headless benchmark
runners. Build its `Dockerfile` when the benchmark platform expects a container
image, inject model/benchmark credentials through the container environment, and
mount only task inputs plus the durable session directory. See the repository
[first headless benchmark tutorial](../../../docs/tutorials/run-first-headless-benchmark.md)
and [TSecBench evaluation guide](../../../docs/how-to/run-tsecbench-evaluation.md).

## Run

```sh
./entrypoint.sh run --task challenge.yaml
```

The portable CLI can also create and inspect a self-contained durable home:

```sh
./entrypoint.sh init --home /var/lib/netsec
./entrypoint.sh doctor --home /var/lib/netsec --probe
./entrypoint.sh env add local local-dev --home /var/lib/netsec
./entrypoint.sh env check local-dev --home /var/lib/netsec
```

The portable archive intentionally excludes the control plane. `serve`,
`worker` and MCP connector management remain available in the full
control-plane distribution and report an actionable install message here.

The archive also contains a minimal `Dockerfile`:

```sh
docker build -t netsec-runtime-v3 .
docker run --rm -v "$PWD:/work" netsec-runtime-v3 run --task challenge.yaml
```

Runtime state is SQLite plus filesystem artifacts/workspace paths declared by
the challenge. The acceptance environment pins Python 3.13,
`pydantic==2.12.4` and `PyYAML==6.0.3`.

## Supported environment modes

- local/container process providers when those binaries exist in the image;
- platform API and QuickJS-style provider adapters supplied by the host;
- remote MCP tools supplied as challenge/provider data;
- pure Python/QuickJS tasks without Kali-only binaries.

Missing tools are capability observations, not import/startup failures.
Challenge files may declare `scope_targets` for the authorized API/container
network scope and `tool_env_allowlist` for explicitly selected task-level
environment variables that local tools may read. Provider credentials are never
included in that allowlist by default.

For a hosted competition, the challenge manifest can use the built-in
OpenAI-compatible provider without adding a Python plugin:

```yaml
provider:
  type: openai_compatible
  base_url: "https://model-endpoint.example/v1"
  api_path: "/chat/completions"
  model: "your-model"
  api_key_env: "MODEL_API_KEY"
  auto_approve: true
```

The API key is read from the process environment and is never written into the
run database or result files.

For a cost-bounded hosted run, add reviewed per-million-token prices and finite
execution ceilings:

```yaml
provider:
  type: openai_compatible
  provider_name: chat
  base_url: "https://model-endpoint.example/v1"
  api_path: "/chat/completions"
  model: "your-model"
  api_key_env: "MODEL_API_KEY"
  pricing:
    input_usd_per_million: 0.30
    output_usd_per_million: 1.20
    cached_input_usd_per_million: 0.006
limits:
  max_steps: 96
  wall_time_seconds: 3600
  max_cost_usd: 0.12
  max_uncached_tokens: 1000000
  max_total_tokens: 6000000
  max_tool_calls: 256
```

When `max_cost_usd` is set, an unknown model without `provider.pricing` fails
closed instead of being treated as free. Each competition task is a separate
durable session with isolated workspace, SQLite, artifacts and limits; a
ceiling exhaustion or timeout in one task ends only that task.

The same portable CLI can schedule a bounded multi-task campaign with
`netsec competition --campaign campaign.yaml --sessions-dir runtime/competitions`.
Aggregate campaign ceilings are checked against the sum of per-task ceilings
before any task starts, so a single task cannot starve later tasks.
Campaign execution uses bounded parallelism plus round-robin
`time_slice_seconds`: a slice pause is a resumable `paused` checkpoint, not a
failed submission, and its paused duration is compensated against the per-task
active wall budget. Only real terminal conditions remove a task from later
rounds; `pending_retry_seconds` spaces retries for evaluator-pending pauses.
After each wave, ordering uses the Agent's durable progress signals (evidence,
artifacts, claims, verdicts and evaluator feedback) while preserving one slice
per unfinished task per wave; no benchmark-specific or hidden-answer heuristic
is used. A campaign can enable a bounded model scheduling director with
`scheduler: {mode: model}`. It sees only opaque task IDs, progress counters,
attempt/active-time and evaluator status; it chooses fair-wave order and a
bounded slice length but cannot change scope, permissions, models, budgets or
terminal state. Unknown/omitted task IDs and out-of-range slices are corrected
by the platform, and model errors or budget exhaustion fall back to the
deterministic order. Scheduler calls have their own finite decision/token/cost
budget and are included in campaign aggregate reservation preflight.

`PORTABLE_MANIFEST.json` records the exact file hashes, dependencies, exclusions
and expected runtime modes. The build is deterministic; rebuilding identical
sources produces byte-identical archives.
