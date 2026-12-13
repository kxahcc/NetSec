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
6. CTF/challenge primitives;
7. host/AD.

## Discovery contract

- task type is an evaluation/report classification and never chooses the tool catalog;
- every V3 run starts with the same installed domain-pack catalog allowed by its environment;
- `capability.search` is a normal semantic tool action;
- search matches pack/domain/capability descriptions against an observed gap;
- the selected pack becomes active for subsequent kernel steps;
- the next model context exposes the new capability IDs;
- no target name, benchmark name, fixed URL or payload can trigger activation.

## Environment catalog and native capability boundary

An environment profile supplies `allowed_packs`, not the active task set. Task
type and adapter pack selection are intersected with that ceiling. Dynamic
activation and restoration are restricted to the same ceiling. The catalog does
not enlarge the stable prompt prefix or expose inactive tools to the model.

Runtime V3 has exactly one capability catalog. The former V2 ToolSpec bridge,
`native.*` aliases and the migration disposition ledger were deleted because
they created a second model-visible tool system and repeatedly pulled V2 parser,
cleanup and workflow state back into V3.

Professional local tools are reached through `shell.exec` and discovered from
the stable command catalog plus their normal `--help` output. Reusable programmatic
tool families are declared directly as V3 capability descriptors with provider
handlers. Remote tools enter only through configured MCP adapters. V2 ToolSpecs
are not imported by V3 and cannot become model-facing capabilities by adding a
migration entry.

Adding a native capability requires:

- a V3 capability descriptor with a real input schema;
- an environment/provider handler;
- policy and effect classification owned by V3;
- a domain task that uses the same AgentKernel and ToolRuntime.

No V2 registry classification or YAML migration ledger is required or allowed.

Current first-party pack depth includes:

- encoding/hash/classical transforms and bounded number-theory operations in `crypto`;
- binary identity, hashes, entropy, ELF metadata and bounded ASCII/UTF-16 strings in `binary-re`;
- media identity, filesystem metadata and embedded-signature offsets in `forensics`;
- fixed-argv external analysis for binary disassembly/symbols/mitigations and forensic metadata/PCAP
  protocol hierarchy. Missing binaries remain explicit observation errors and do not crash the run;
- safe ZIP/TAR listing and generic flag-candidate discovery in `ctf`. A flag candidate is an
  observation only and never an accepted result without an evaluator or verifier.

## Domain acceptance

Each domain has an independent toy task using the same AgentKernel and
ToolRuntime. New domains are introduced by pack metadata and adapters only.
Their raw outputs remain untrusted observations and pass through the same
artifact/evidence, scope, approval and cleanup boundaries as core tools.

Cross-domain regression is executable in
`tests/unit/test_runtime_v3_real_domain_holdout.py`: web, API, white-box,
cryptography, reverse, forensics, CTF and host tasks all run through the same
AgentKernel, ToolRuntime, evidence ledger, Judge and report chain. Capability
selection is supplied as data; task type does not add a kernel branch.

## Exit gate

Phase 3 is `passed` only when search/activation is dynamic, seven domain packs
complete toy tasks through the same core, no domain-specific branch exists in
kernel/termination/frontend, and the clean-commit release regression passes.
