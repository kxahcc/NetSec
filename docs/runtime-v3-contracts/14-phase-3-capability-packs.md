# Phase 3: Capability Packs

Authority: `docs/design/runtime-v3-authoritative-design.md`, Phase 3 and Chapter 12.

Implementation blueprint:
[22-phase-3-implementation-blueprint.md](22-phase-3-implementation-blueprint.md).
That document fixes slice order, ownership, state transitions, failure
semantics and acceptance evidence for implementation. This contract remains
the normative capability boundary.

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
- active packs are always a subset of the environment ceiling and installed
  catalog;
- activation records explicit roots and atomically adds their dependency
  closure; deactivation removes a root and prunes only dependencies that are no
  longer required by another active root;
- disabling a dependency still required by an active root fails closed without
  partial catalog mutation;
- activation/deactivation observations restore in event order;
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

Professional local tools are reached through `shell.exec`/`exec.process.run` and
discovered from the stable command catalog plus their normal `--help` output.
Reusable programmatic tool families are declared directly as V3 capability
descriptors with provider handlers; `web-api` includes the generic persistent
browser form-login capability `web.session.login`. Remote tools enter only
through configured MCP adapters. V2 ToolSpecs
are not imported by V3 and cannot become model-facing capabilities by adding a
migration entry.

Adding a native capability requires:

- a V3 capability descriptor with a real input schema;
- an environment/provider handler;
- policy and effect classification owned by V3;
- a domain task that uses the same AgentKernel and ToolRuntime.

No V2 registry classification or YAML migration ledger is required or allowed.

Current first-party pack depth includes:

- deterministic pack manifest identity bound to version, owner, source,
  dependencies, capability descriptors and provider chains; duplicate pack or
  capability identities and missing/cyclic dependencies fail closed;
- encoding/hash/classical transforms and bounded number-theory operations in `crypto`;
- binary identity, hashes, entropy, ELF metadata and bounded ASCII/UTF-16 strings in `binary-re`;
- media identity, filesystem metadata and embedded-signature offsets in `forensics`;
- fixed-argv external analysis for binary disassembly/symbols/mitigations and forensic metadata/PCAP
  protocol hierarchy. Missing binaries remain explicit observation errors and do not crash the run;
- safe ZIP/TAR listing and generic flag-candidate discovery in `ctf`. A flag candidate is an
  observation only and never an accepted result without an evaluator or verifier.
- GraphQL SDL and introspection JSON analysis in `api-graphql`, including root
  operations, arguments, input/enum types, directive definitions/uses, schema
  extensions and deprecation metadata. Output truncation at any projection layer
  must set `truncated=true`; directives must not be silently discarded;
- bounded Python/JavaScript/TypeScript symbol, import and call graph
  projection in `whitebox-sourcegraph`. Python imports include nested scopes;
  JavaScript/TypeScript use Tree-sitter grammar parsing when the optional
  capabilities profile is present, including imports, aliases, classes,
  methods, functions, calls and type declarations. If the grammar package is
  absent, the capability records `javascript_lexical_heuristic` and
  `analysis_complete=false` with explicit limitations instead of implying full
  grammar coverage. Processing is bounded by per-file and aggregate-byte ceilings
  and by graph-node/tree-node limits;
- PE and Mach-O structural inspection in `binary-formats`, including headers,
  sections/segments, dylibs, UUID and code-signature metadata. Inline base64 is
  bounded before decode, and every structural cap reports `truncated=true`;
- SQLite schema, pragma and bounded row inspection in `forensics-sqlite` through
  a consistent SQLite backup snapshot. All related `-wal`, `-shm` and `-journal`
  paths must resolve inside the workspace; byte-copying a main database and WAL
  sidecars independently is not a valid snapshot;
- bounded, cooperatively interruptible RSA modulus/public-exponent analysis in
  `crypto-rsa`, using deterministic trial division, Fermat, Pollard-rho and
  Wiener bounds. Long loops must observe the platform deadline rather than only
  checking after handler return;
- Terraform JSON plan/state inspection in `cloud-iac`, projecting actions,
  changed/sensitive attribute names and output sensitivity without raw values.
  Wrong collection types fail as invalid input instead of becoming empty plans;
- declarative project manifest, dependency, script/target and test-surface
  inspection in `repair-projectgraph`, without executing discovered commands.
  Each test surface belongs only to the nearest containing project directory;
- LDIF directory export parsing in `host-ad-ldif`, preserving bounded directory
  attributes while redacting password, key and token-like values in text,
  base64 and URL forms. Common AD password-history/LAPS attributes are covered,
  every value/depth truncation is explicit, and malformed records with
  attributes but no DN produce a parse error rather than silent field loss.
- dependency lockfile and SBOM inspection in `supply-chain`, projecting resolved
  npm/yarn/pnpm, Poetry/uv, Cargo, Go and Pipfile components plus CycloneDX/SPDX
  SBOM records. Resolved URLs are stripped of credentials, output is deduplicated
  and bounded, and no vulnerability verdict is fabricated without an external
  advisory oracle;
- Dockerfile and Docker Compose inspection in `container-config`, projecting
  multi-stage build instructions, image pinning, users, exposed ports, mounts,
  capabilities, namespaces, environment key sensitivity and mount/mode facts.
  Secret-like values are redacted, YAML/JSON types fail closed, and security
  hints remain observations for the model rather than accepted findings;
- APK structural and manifest inspection in `mobile-apk`, reading ZIP metadata
  without extraction and supporting plain or Android binary XML manifests to
  project package/SDK identity, permissions, declared/de-facto exported state,
  intent filters/deep links, DEX/native ABI inventory and v1 signature-file
  presence. The capability does not claim cryptographic signature validity
  without an explicit verifier;
- disk-image layout inspection in `forensics-disk`, validating MBR/GPT tables
  and optional CRC/range invariants, then projecting bounded ext2/3/4, NTFS,
  FAT32, XFS and Btrfs superblock metadata at partition starts. Images are
  opened read-only with bounded seeks; no partition is mounted and no image byte
  is modified.
- API contract inspection in `api-contract`: OpenAPI/Swagger baseline-versus-
  candidate diff with structural change facts, AsyncAPI servers/channels/
  operations/messages/security, and gRPC `.proto` services/RPC streaming/message
  fields/imports. Parsing is bounded and does not declare a breaking-change or
  vulnerability verdict without model/evaluator reasoning;
- browser-history forensics in `forensics-browser`: Chromium and Firefox history
  SQLite databases are copied through the consistent read-only SQLite snapshot
  path, projecting URL/host/visit/download/search summaries while exposing only
  counts/domains for cookies and logins and never cookie, password or login
  secret values;
- Linux host baseline inspection in `host-baseline`: sshd configuration
  directives, sudoers entries and privilege tags, authorized_keys fingerprints/
  options, passwd accounts and shadow hash-presence/algorithm metadata without
  hash disclosure. File parsing is workspace-confined and bounded; absent files
  are reported as facts, not crashes;
- ELF core-dump inspection in `pwn-core`: bounded ELF program/note parsing for
  PRSTATUS registers, SIGINFO signal/code/fault address and NT_FILE mappings.
  Unsupported architectures or note formats remain explicit limitations; no
  exploitability verdict is fabricated.
- Nmap XML result normalization in `recon-results`: hosts, addresses, hostnames,
  ports, service metadata and script output are projected with bounded counts,
  explicit truncation and secret/URL redaction. DOCTYPE/ENTITY declarations and
  structural-depth excess fail closed; the provider reports scan facts without a
  vulnerability verdict;
- SARIF/OSV result normalization in `vuln-reports`: SARIF 2.1.0 rules,
  locations, code-flow steps, suppressions and fingerprints, plus OSV aliases,
  affected ranges/versions, severity and references, are projected with honest
  counts, truncation and secret redaction. Scanner/advisory output remains an
  observation and never becomes an accepted finding by itself;
- memory and registry export inspection in `forensics-artifacts`: Volatility
  JSON/NDJSON rows and Windows Registry Editor text exports are projected with
  bounded fields, typed values, nested-value truncation markers, malformed-line
  observations and sensitive-key redaction. Memory/heap conclusions are not
  fabricated from an export;
- JUnit result inspection in `repair-evidence`: suites and testcases are
  projected as passed/failed/error/skipped facts with bounded redacted
  diagnostics. A green or failed test report is evidence for model reasoning,
  not an automatic repair-success verdict.

`capability.search` returns the manifest hash and provenance for each match and
records the full active manifests in its observation. Activation includes the
pack's dependency closure inside the environment allow-list; a disallowed or
missing dependency cannot be partially activated.

These domain primitives are regression fixtures for the capability-pack
boundary. Later capability waves add declarative packs and provider handlers
without modifying Kernel, Judge, termination, settlement or command parsing.

Wave 8 (V4.6) adds RDAP/ASN reconnaissance, bounded active Nmap scanning,
operator source-registry matching, WebSocket receive/exchange, gRPC Health/Check
and descriptor-driven unary invoke, cryptanalysis and optional Z3/Sage solvers,
and live LDAP/SMB2/Kerberos-preflight/WinRM providers. Missing optional
dependencies are excluded by preflight; side-effect transport capabilities use
the existing baseline, approval, compensating-rollback and readback contract.

Every Wave 3 through Wave 8 capability is also exercised through the product run manager,
model-visible capability catalog, ToolRuntime, evidence ledger and model
observation tail. Unit-level handler checks alone cannot close the capability
requirements.

## Implementation sequence

Phase 3 work is admitted as complete vertical slices. Each slice must finish its
contract test, fake/held-out provider test, preflight behavior, context
projection and cleanup/terminal behavior before the next slice starts.

1. **Capability manifest and provenance**
   - versioned pack manifest; owner, provider, dependency and trust metadata;
   - deterministic manifest hash independent of active task and prompt history;
   - invalid or unsupported manifests fail closed with an observation.
2. **Execution environment and provider chains**
   - one `ExecutionEnvironment` contract for local VM, container, platform sandbox,
     remote MCP and hybrid;
   - provider resolution requires both an environment advertisement and a
     registered handler;
   - missing capabilities produce bounded observations, never an import/startup
     crash.
3. **Pack discovery and activation**
   - installed catalog, environment ceiling and active pack set are distinct;
   - `capability.search` activates only packs inside the ceiling;
   - activation changes the next stable context tail without rewriting history.
4. **Domain packs**
   - web/API, generic exec/white-box, crypto, binary/RE, forensics, CTF and host/AD;
   - every pack uses the same AgentKernel, ToolRuntime, evidence, Judge and
     terminal path;
   - domain-specific code is limited to descriptors and provider handlers.
5. **Remote/MCP and portable execution**
   - native process, platform API, remote MCP and Python-runtime providers share
     one capability identity;
   - fake platform/MCP providers prove that no local Kali binary is required for
     HTTP, script, file and evaluator tasks;
   - SQLite, filesystem artifacts and ordinary process I/O are sufficient for the
     portable profile.
6. **Competition/challenge session**
   - `ChallengeSession` owns task prompt, attachments, isolation, deadline,
     cancellation, retry and artifact/log retention;
   - benchmark adapters declare target, evaluator and submission schema only;
   - adding or changing an adapter cannot modify Kernel, Judge, settlement or
     model-command parsing.

## Required regressions

- provider-chain resolution with advertised-but-unhandled, missing-binary,
  timeout, read-only fallback and mutation-no-fallback cases;
- dynamic search and activation under `kali-full`, `container-portable`,
  `competition-sandbox` and `mcp-only` profiles;
- eight-domain holdout on one Kernel with task type used only for classification;
- portable fake-platform run with no UI, PostgreSQL, Docker or Kali-only binary;
- terminal/cancel/restart cleanup for persistent shell, browser and remote
  session providers;
- `capability_health` and missing-capability observations remain visible in the
  next model context without entering the stable prefix;
- a new declarative adapter run requires zero edits to control-plane kernel,
  Judge, settlement or command parsing.

## Admission rule

Phase 3 cannot resume implementation unless the control-plane ownership gate,
release unit suite and holdout suite are green on a clean commit. A phase slice
that requires a new Host claim contract, settlement branch, benchmark-name
branch or model-command parser is an architecture regression and is rejected.

## Capability projection audit closure

A capability pack or provider requirement cannot be marked `verified` from
product-path success alone. Before verification, every projection must also
pass an adversarial audit-closure matrix:

- every structural cap has a fail-first projection test; the exact-limit case
  must not false-truncate, the over-limit case must set the relevant and
  top-level `truncated` flags, and source/projected counts must agree;
- wrong collection types, corrupt containers and malformed records fail as
  typed `invalid_argument` or an explicit issue, never as `tool_crashed` or a
  silently empty result;
- the redaction corpus covers URL userinfo/query, ordinary key/value forms,
  quoted and escaped JSON, long CLI secret flags and authorization schemes;
  serialized observations must not contain any corpus secret;
- semantic countercases such as `NONE`, empty, disabled and deletion markers
  are distinguished from missing fields and must not produce inverted facts;
- flattening list caps must inspect all source entries needed to preserve
  identity (for example SPDX PURLs) or explicitly report incomplete inspection;
- after implementation tests pass, an independent read-only re-audit must
  attempt counterexamples outside the checked-in happy paths. A green full
  release gate does not close an open audit finding.

Any failed item reopens all affected capability-wave ledger entries, blocks the
next wave and blocks live acceptance until fixed and re-audited.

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

## Domain Agent surfaces

The checked-in `configs/runtime-v3/domain-agents.yaml` is declarative profile
data, not a workflow:

- web, API, whitebox, cryptography, reverse, forensics, CTF and host each select
  a role, mission brief, Skills, domain tool policy, context/reflection limits,
  memory policy and expected capability-pack association;
- profiles and Skills contribute methodology, trust rules and success semantics;
- they do not contain fixed tool order, target routing, payload rules or
  mandatory solve stages;
- the control-plane run manager applies a surface only when the task/adapter did
  not already provide its own profile and Skill data;
- the headless runner applies the same shared registry, and the portable bundle
  includes the domain Agent config;
- surface association does not override the task/adapter/environment pack-set
  contract;
- the portable Runtime core has no dependency on this config and remains
  functional when it is absent.

Capability-floor tests verify each surface projects its expected role, Skill and
at least one real capability from its pack. The same Kernel/Judge/terminal path
still executes all domain fixtures.

## Exit gate

Phase 3 is `passed` only when search/activation is dynamic, seven domain packs
complete toy tasks through the same core, no domain-specific branch exists in
kernel/termination/frontend, and the clean-commit release regression passes.
