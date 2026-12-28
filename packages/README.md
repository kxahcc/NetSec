# Runtime V3 Distribution Units

Runtime V3 is developed in one repository but built as independently versioned
distribution units at the product version in root `VERSION` (3.1.0 on the V3.1
release-candidate line). The root `pyproject.toml` remains the development and
all-in-one compatibility package; release builds use the subprojects here so
that the minimal Runtime core does not acquire control-plane, capability-pack,
browser, knowledge or CLI dependencies.

Release wheel builds include the current `configs/runtime-v3/` and
`configs/shared/` resources in the core distribution and the built
`apps/web/dist/` console in the control-plane distribution. Building the
control-plane wheel therefore requires the Web console build first; the root
source checkout remains the editable-development default.

## Dependency graph

```text
netsec-runtime-v3-core
├── netsec-runtime-v3-capabilities
├── netsec-runtime-v3-execution
├── netsec-web-intel-service
├── netsec-skill-service
├── netsec-knowledge-service
├── netsec-control-plane
│   ├── capabilities
│   ├── execution
│   ├── web-intel
│   ├── skill
│   └── knowledge
└── netsec-runtime-v3-cli
    ├── capabilities
    └── execution
```

`netsec-runtime-v3-core` contains only `agent/{kernel,harness,runtime,providers,verification}`
and the shared V3 contracts; its runtime dependencies remain Pydantic and PyYAML. It
includes the environment-aware Capability Registry and standard ToolRuntime, so a
core-only install can execute declared providers without domain packs. `agent/tools`
contains the declarative pack registry and concrete security packs and is built by the
capabilities project. Platform services are split by
responsibility and never become reverse dependencies of the core.

Third-party capability distributions can register through
`netsec.runtime_v3.capability_packs`; see
`docs/design/capability-pack-sdk.md` for the stable factory contract.

## Building release wheels

Build all units into one directory, then install the selected units and their
behavioural extras from that directory:

```bash
python scripts/build_runtime_v3_distributions.py --output .tmp/wheels
python -m pip install --find-links .tmp/wheels \
  'netsec-control-plane[browser,model-litellm]==3.1.0'
python -m pip install --find-links .tmp/wheels \
  'netsec-runtime-v3-capabilities[parsers,solvers,external]==3.1.0'
```

The build script uses only standard setuptools build metadata and `pip wheel`;
it does not implement a custom wheel format. The core-only deployment installs
`netsec-runtime-v3-core` without any of the other units or optional extras.
For an air-gapped host, place every third-party dependency wheel in the same
wheelhouse and add `--no-index`. The root repository package remains supported
for local source development and compatibility tests.
