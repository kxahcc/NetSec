# Runtime V3 Getting Started

This guide is the supported clean-checkout startup path for a local operator
installation. Commands are cross-platform Python entrypoints; shell activation
syntax differs between POSIX and PowerShell.

## 1. Install the required distribution layer

Create a Python 3.13+ virtual environment, then install the layer needed for the
features you will run:

```text
pip install -e .                              # core + CLI + capabilities
pip install -e ".[control-plane]"             # product API and Web console host
pip install -e ".[control-plane,browser]"     # add local Playwright support
pip install -e ".[control-plane,model-litellm,browser,capabilities]"
```

Knowledge, model gateway and capability parsers remain optional extras. Missing
optional dependencies are reported as unavailable instead of falling back to a
different runtime.

Build the Web console when using the product API:

```text
npm --prefix apps/web ci
npm --prefix apps/web run build
```

## 2. Initialize a durable home

`netsec init` creates a versioned durable layout without overwriting existing
configuration, secrets, state or artifacts:

```text
netsec init
netsec doctor --probe
```

The default home is `<repository>/runtime`. Use `NETSEC_HOME` or `--home` for a
self-contained installation elsewhere:

```text
netsec init --home /srv/netsec
netsec doctor --home /srv/netsec --probe
```

For a custom `--home`, the durable layout is:

```text
<home>/netsec-home.json              layout manifest
<home>/config/                       operator overlays and product settings
<home>/secrets/                      write-only secret files, mode 0700 on POSIX
<home>/state/                        SQLite, memory and audit state
<home>/artifacts/                    immutable run/evidence artifacts
<home>/workspaces/                   task workspaces and staging
<home>/packages/                     declarative task packages
<home>/materials/                    project input material store
<home>/knowledge/inbox/              optional Knowledge ingress
<home>/logs/                         operational logs
```

In a repository checkout, initialization preserves the existing
`artifacts/runtime-v3`, `knowledge/inbox` and
`runtime/runtime-v3-{workspaces,packages,project-materials}` locations so it
does not detach durable data. A custom `--home` keeps every durable path inside
that home.

## 3. Run the product

```text
netsec serve --home /srv/netsec
```

The default listener is `127.0.0.1:8000`. Non-loopback binding requires `--auth`.
`netsec serve --check` validates settings and constructs the product surface
without starting the listener.

Run background recovery, sustained-operation ticks and trigger dispatch in a
separate process when the Web host is not responsible for them:

```text
netsec worker --home /srv/netsec
netsec worker --home /srv/netsec --once
```

`--once` is a bounded maintenance pass suitable for health checks and
scheduled execution. Both `serve` and `worker` use the same durable SQLite and
lease tables.

## 4. Configure execution environments

Environment profiles describe the execution boundary, not the target context.
Local VM, SSH VM, Docker and Remote MCP profiles are stored in the home's
`config/environment-profiles.yaml` overlay.

```text
netsec env list
netsec env show kali-full
netsec env check kali-full --probe
```

Examples:

```text
# Local process and browser boundary
netsec env add local local-dev --browser --pack exec-whitebox

# Organizer-provided SSH VM
netsec env add ssh competition-vm ^
  --host 10.20.30.40 --user competitor ^
  --known-hosts /home/kali/.ssh/organizer_known_hosts ^
  --remote-workspace /home/competitor/netsec ^
  --capability-worker --browser-worker --browser-executable /usr/bin/chromium ^
  --pack exec-whitebox

# Docker challenge boundary
netsec env add docker challenge-container ^
  --image registry.example/challenge:1 --network-mode none ^
  --pack exec-whitebox

# Remote MCP boundary using approved connectors
netsec env add mcp remote-tools --pack mcp
```

The caret form is PowerShell. On POSIX shells use `\` line continuations.
Remote SSH environments only advertise browser support when
`browser_worker=true` and `python_runtime` is in `available_providers`; the host
browser is never used as a fallback.

Run a live readiness check after editing a profile:

```text
netsec env check competition-vm --probe
```

`available`, `unverified`, `unavailable` and `disabled` are distinct states.
`--probe` performs only bounded checks: a no-op process command, a Chromium
launch/close, or an import of the remote capability worker.

## 5. Configure external MCP connectors

MCP connectors are separate from execution profiles. Connector metadata is
stored in `<home>/config/mcp-connectors.yaml`; credentials stay in the secret
store or explicitly named environment variables.

```text
netsec env mcp add organizer-tools ^
  --transport http --url https://mcp.example.internal/mcp ^
  --credential-env ORGANIZER_MCP_TOKEN --approved

netsec env mcp probe organizer-tools
netsec env mcp list
```

For stdio servers, `--command-json '["npx","-y","server-package"]'` supplies an
argv array without shell interpolation. A probe performs only MCP
`initialize` and `tools/list`; it never calls discovered tools. Approval is a
server-level trust decision and is never inferred from a successful probe.

## 6. Headless and portable operation

The same CLI runs a declarative challenge without the control plane:

```text
netsec run --task challenge.yaml
netsec status --task challenge.yaml
netsec resume --task challenge.yaml
```

The portable archive includes `init`, `doctor`, `env list/show/add/check` and
headless commands. `serve`, `worker` and MCP connector management report an
actionable dependency message when the control-plane distribution is not
installed.

## 7. Optional domain toolchains

Core Runtime and the control plane start without optional security toolchains;
missing tools remain visible as `unavailable` in readiness and tool inventory.
Install only the depth needed by the selected execution environment:

- Reverse/mobile depth: put `analyzeHeadless` from Ghidra and `jadx` on the
  selected environment's `PATH`. `NETSEC_GHIDRA_ANALYZE_HEADLESS` may point to a
  non-PATH Ghidra launcher. Bounded reports and source archives are written to
  the task workspace under `.netsec-output/`.
- Active vulnerability depth: install `semgrep` and `afl-fuzz`. Semgrep may live
  in an isolated virtual environment whose executable is linked into `PATH` so
  its Python dependency constraints do not downgrade the product environment.
  `vuln.afl.fuzz` expects a binary instrumented by an AFL-compatible compiler
  matching the installed compiler ABI; it runs for 1–60 seconds, records
  `fuzzer_stats`, and archives bounded crashes, hangs and queue entries.
- Generic forensic, binary and supply-chain helpers: `readelf`, `gdb`,
  `volatility3`/`vol` and `osv-scanner` are discovered through the execution
  environment and can be used directly or declared as external CLI tools. They
  remain operator-installed dependencies and are not required to import Kernel,
  Harness or the core Runtime.

Verify the effective boundary rather than assuming host discovery equals
availability:

```text
netsec doctor --probe --environment <profile-id>
```

The same truth is exposed by `/tool-inventory?environment_profile=<profile-id>`
and `/runtime-v3/operator/environment-profiles/<profile-id>/readiness?probe=true`.

## Diagnostics

- `netsec doctor` checks Python, core dependencies, durable layout, profile
  loading, default browser configuration, control-plane availability, Web build,
  SSH and Docker discovery.
- `netsec doctor --probe` additionally checks SSH/Docker executables and any
  explicitly selected `--environment` profile, and launches Chromium for the
  default browser-capable profile.
- `netsec serve --check` verifies that the product application can be built
  from the selected home without binding a port.
- `netsec worker --once` verifies recovery, sustained-operation and trigger
  dispatch paths without entering an infinite loop.

Repository design rules remain in
[repository-architecture.md](../design/repository-architecture.md); generated
and durable path ownership is documented in
[repository-lifecycle.md](repository-lifecycle.md).
