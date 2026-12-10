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

## Domain acceptance

Each domain has an independent toy task using the same AgentKernel and
ToolRuntime. New domains are introduced by pack metadata and adapters only.
Their raw outputs remain untrusted observations and pass through the same
artifact/evidence, scope, approval and cleanup boundaries as core tools.

## Exit gate

Phase 3 is `passed` only when search/activation is dynamic, six domain packs
complete toy tasks through the same core, no domain-specific branch exists in
kernel/termination/frontend, and the clean-commit release regression passes.
