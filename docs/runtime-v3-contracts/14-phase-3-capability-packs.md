# Phase 3: Capability Packs

Authority: root `最终改进方案.md`, Phase 3 and Chapter 12.

## Scope

Capability packs add domain tools without changing AgentKernel, Judge,
termination, frontend or release semantics. Each pack is declarative metadata
plus provider handlers.

Pack order:

1. web/API;
2. generic exec/white-box;
3. crypto;
4. binary/reverse;
5. forensics;
6. host/AD.

## Discovery contract

- a run starts with only core capabilities plus explicitly preloaded packs;
- `capability.search` is a normal semantic tool action;
- search matches pack/domain/capability descriptions against an observed gap;
- the selected pack becomes active for subsequent kernel steps;
- the next model context exposes the new capability IDs;
- no target name, benchmark name, fixed URL or payload can trigger activation.

## Environment catalog and reviewed ToolSpec bridge

An environment profile supplies `allowed_packs`, not the active task set. Task
type and adapter pack selection are intersected with that ceiling. Dynamic
activation and restoration are restricted to the same ceiling. The catalog does
not enlarge the stable prompt prefix or expose inactive tools to the model.

`services/api/netsec_control_plane/runtime_v3_tool_bridge.py` converts reviewed
`configs/tool-registry.yaml` entries into ordinary V3 capability descriptors and
packs under `native.<tool_id>` IDs. This is a capability-layer adapter, not a
benchmark branch:

- a reviewed ToolSpec contributes its semantic input schema, risk, timeout,
  binary metadata, parser and evidence shapes;
- command-template or reviewed native builders execute through the existing
  reviewed `ToolExecutor`;
- V3 still owns scope, policy, approval, effect classification, artifacts,
  evidence and terminal state;
- the V2 audit-only `reason` envelope field is represented by the V3 action's
  `reason`, not duplicated as a provider argument;
- support detection uses the public `ToolExecutor.supported_tool_ids` contract;
  an injected test executor is not filtered by private builder internals.
- reviewed HTTP adapters receive the same method-driven effect policy as native
  V3 HTTP capabilities; reviewed command, browser-execution, credential,
  notification and exploit adapters are external side effects even when the
  legacy ToolSpec omitted `mutates_target_state`.

Reviewed tools are grouped into declarative network, web, offense, credentials,
host, platform and analysis packs. Adding another reviewed registry entry does
not require changing the kernel.

## Reviewed-tool disposition ledger

`configs/runtime-v3-tool-migration.yaml` classifies every reviewed ToolSpec that
is not directly bridged. The allowed dispositions are:

- `bridged` - executable through `ReviewedToolBridge`;
- `platform_internal` - lifecycle, graph, contract, knowledge or governance
  action that must not appear as a target-security capability;
- `v3_equivalent` - represented by one or more first-class V3 capabilities;
- `provider_mediated` - available through an explicitly configured MCP or
  process provider.

The migration test requires every registry ID to have exactly one disposition
and verifies that every `v3_equivalent` target exists in the runtime catalog.
Adding or removing a ToolSpec without updating the disposition fails the holdout
gate.

## Domain acceptance

Each domain has an independent toy task using the same AgentKernel and
ToolRuntime. New domains are introduced by pack metadata and adapters only.
Their raw outputs remain untrusted observations and pass through the same
artifact/evidence, scope, approval and cleanup boundaries as core tools.

## Exit gate

Phase 3 is `passed` only when search/activation is dynamic, six domain packs
complete toy tasks through the same core, no domain-specific branch exists in
kernel/termination/frontend, and the clean-commit release regression passes.
