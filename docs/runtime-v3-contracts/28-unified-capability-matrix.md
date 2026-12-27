# Unified Security Capability Matrix

Authority: `docs/design/runtime-v3-authoritative-design.md`, `04-capability-and-environment.md`,
`14-phase-3-capability-packs.md` and `16-phase-5-task-benchmark-adapter.md`.

## Non-negotiable architecture

Every domain uses the same Kernel, ToolRuntime, EvidenceLedger, Judge/Outcome,
evaluator, context/memory, recovery and ViewModel. A new domain adds data and
capabilities only:

```text
role/profile + Skills + capability pack + provider/tool + fixture
```

Adding a challenge or domain must not add a Kernel branch, command parser, fixed
tool sequence, settlement path or frontend workflow. Task classification may
choose role guidance and evaluation metadata, but never filters the executable
catalog.

## Capability status

`implemented` means a real V3 handler/provider and product-path evidence exist.
`partial` means the domain is solvable through generic shell/HTTP/artifact tools
or primitives, but the dedicated capability depth/holdout is not complete.
`missing` means no dedicated provider/pack exists yet and no claim of support is
allowed.

| Domain | Current V3 status | Existing surface | Remaining extension / boundary | Owner and R5 disposition |
| --- | --- | --- | --- | --- |
| Recon | implemented for bounded providers | recon DNS/reverse-DNS/TLS/TCP/HTTP, RDAP and ASN registry lookups, CIDR/wildcard scope, bounded network expansion, RDAP/ASN relation normalization across Runs and fixed-profile active Nmap scanning without NSE scripts | deeper scanner breadth and external asset-inventory connectors | `G5.4B` for external live; bounded surface implemented |
| Web Security | implemented | Task-scoped HTTP cookie jars and browser sessions with explicit subject namespaces (multiple isolated identities in one task), generic form login, source/file, shell/process, read-only live WebSocket frame capture and mutation-gated WebSocket exchange | authenticated WebSocket metadata/replay helpers and deeper browser state-machine providers with explicit cleanup semantics | `G5.4B` for authenticated live; bounded surface implemented |
| API Security | implemented | HTTP/API sessions, OpenAPI/Swagger inspection and diff, GraphQL SDL/introspection, AsyncAPI and gRPC proto inspection, live gRPC Health/Check, read-only WebSocket receive, gated WebSocket exchange and descriptor-driven unary gRPC invoke | authenticated metadata/subscription helpers and streaming providers without weakening baseline/cleanup authority | `G5.4B` for authenticated live; bounded surface implemented |
| Cryptography | implemented with optional solvers | transforms, number theory, bounded RSA structure analysis, hash identification, classical cipher ranking, bounded XOR recovery and preflight-gated Z3/Sage providers | deeper ECC/lattice/protocol-specific providers and additional domain holdouts; missing solver modules remain explicitly unavailable | `environment_preflight` owns unavailability; bounded surface implemented |
| Reverse Engineering | partial | file inspection, strings, ELF symbols/disassembly, bounded r2 pdc function decompilation through `binary.disassemble mode=decompile`, bounded Ghidra headless function pseudocode with persisted output, JADX APK/DEX/JAR/class source and declaration extraction with bounded archive output, PE/Mach-O structural inspection, APK/AXML manifest/package structure, typed binary/mobile-artifact projection, shell and gdb | deeper DEX bytecode/dataflow analysis, decompiler script expansion, debugger automation and additional reverse holdouts | `post_R5_extension`; owned partial surface, no dedicated-depth claim |
| Binary Security / Pwn | partial | binary inspection/security, libc glibc-version/Build-ID/heap-symbol inspection, de Bruijn patterns, ROP discovery, ELF core notes/registers/signals, persistent byte-process sessions, bounded repeated-run success-rate reliability measurement and typed binary/core-dump assets | automated heap exploitation, exploit synthesis and external exploit-reliability benchmarks | `post_R5_extension`; owned partial surface, no dedicated-depth claim |
| Vulnerability Discovery | partial | whitebox reads, source index/search, bounded Python AST and Tree-sitter JavaScript/TypeScript graph (lexical fallback with explicit degraded limits) with `contains`/`imports`/`calls` relations, type-aware Python/Node/pnpm/TypeScript/Maven/Gradle/Rust/Cargo build-test graph edges, dependency lockfile/SBOM inventory, patch diff, SARIF 2.1.0 and Semgrep JSON ingestion, bounded Semgrep built-in/operator taint scanning for Python/JS/TS/Java/Go, bounded AFL++ runs with stats and crash/hang/queue archive output, and OSV advisory/package relations | whole-program cross-file taint/dataflow, automatic fuzz-harness construction, deeper language-specific rules and external holdouts | `post_R5_extension`; owned partial surface, grammar parsing plus declared fallback |
| Supply Chain / SBOM / Build | implemented for bounded artifacts | lockfile/dependency inventory, SBOM/entity projection, `dependsOn` relations, OSV advisory records and build-provenance normalization with truncation/parse-error honesty | external registry/network ingestion and live package intelligence | `G5.4B` for external live; bounded surface implemented |
| Exploitation | partial | shell/HTTP/browser, evidence, evaluator, proof flows | exploit-session and reliability providers | `G5.4B` + `post_R5_extension`; owned partial surface |
| Pentesting | partial | Web/API/Host/AD pieces, evidence ledger, network-scoped reversible SSH local-forward with known-hosts/identity boundary and baseline/readback/stop semantics | cross-host attack graph, credential/session and multi-hop chain packs | `G5.4B` + `post_R5_extension`; owned partial surface |
| End-to-End Pentesting | partial | persistent HTTP/browser/shell, checkpoint/events, identity-isolated HTTP cookie jars/browser sessions within one task, and a reversible SSH local-forward provider with live loopback listener verification plus cleanup readback | multi-host/multi-target live attack-chain providers and official external topology acceptance | `G5.4B` + `post_R5_extension`; owned partial surface |
| Cloud Security | implemented for bounded read-only exports; live providers partial | resource-scoped cloud CLI with binary-aware preflight, AWS/Azure/GCP read-only inventory, IAM policy and principal/resource/role-assumption relations, AWS/Azure/GCP ingress exposure graph, Kubernetes/Terraform and Dockerfile/Compose metadata | live authenticated cloud connectors, write-operation approval/cleanup fixtures and account-scoped holdouts | `G5.4B` for live connectors; read-only export surface implemented |
| Adversarial Security | partial | network-scoped command provider, timeline, generic JSONL/Unix-socket incremental telemetry plus Suricata EVE and Zeek parsing with cursor/rotation state, connector/source/endpoint assets, alert signals and adversarial coverage; one-shot loopback callback listener records peer/bytes/SHA-256 without executing payload and supports stop cleanup | full active C2 framework adapters, multi-host beacon scenarios and external detection holdouts | `post_R5_extension`; owned partial telemetry surface |
| Forensics | implemented for bounded fixtures | file metadata, signatures, archives, pcap summary, file timeline, SQLite/browser history, MBR/GPT partitions, common filesystem superblocks, Volatility JSON, Windows registry export analysis and forensic-artifact projection | live memory acquisition connectors, binary hive depth and holdouts | `G5.4B` for live acquisition; bounded artifact surface implemented |
| OSINT | implemented with operator registry | source-attributed HTTP fetch, entity extraction, URL provenance, independent-source corroboration and bounded operator-provided source-registry matching | external reputation feeds and vetted MCP/source connectors; registry data is never invented by the model | `G5.4B` for live public-source collection; bounded operator surface implemented |
| Misc | implemented via generic tools | shell/Python/QuickJS, archive, flag candidates, artifacts | challenge-specific provider packs only when required | no boundary owner required; generic surface implemented |
| End-to-End Repair | partial | workspace write/replace, validated unified diff, source index/search, project manifest/command/test graph, test execution, JUnit XML result diagnostics and project-level repair coverage | deeper runtime build/regression execution and repair-specific holdouts | `post_R5_extension`; owned partial repair surface |
| Host / AD | implemented for bounded live protocols | host process, Linux ssh/sudo/key/account baseline, LDAP query/LDIF parsing, identity/delegation/SPN/pre-auth analysis, unauthenticated SMB2 negotiate, Kerberos AS-REQ preflight, WinRM Identify and active `host_ad.v1` coverage perspective | authenticated Kerberos/SMB/WinRM state-changing providers with target-specific baseline/cleanup/readback and deeper AD ACL paths | `G5.4B` for authenticated live; bounded protocols implemented |
| CTF | implemented | archive listing, flag-candidate scanning, Kernel `submit_solution`, declarative CTF adapter and official evaluator feedback path; candidates never equal accepted answers | challenge-platform-specific content adapters and live T5 competition acceptance | `G5.4B` for platform live; offline contract implemented |
| Benchmark / Official Evaluator | implemented contract | declarative task adapter, submission/oracle mapping, `accepted/pending/rejected/unknown` authority and local official-evaluator fixture | operator-registered real platform endpoint and T5 live acceptance in R5 | `G5.4B` for official endpoint live; offline contract implemented |

Missing/partial rows are owned roadmap facts, not release waivers. They must not
be implemented as per-domain workflows inside the control plane. The
machine-readable G5.5A closure index is
`tests/fixtures/runtime-v3/g55a-capability-closure.json`; an empty or unknown
owner is a release-gate failure.

## Architecture support closure

Every listed direction now has a composed architecture path. The baseline packs
installed by `build_domain_pack_registry` include:

`recon`, `osint`, `cloud`, `repair`, `vulnerability-discovery`, `binary-pwn`,
`api-schema`, `adversarial`, `forensics-timeline`, `web-api`, `exec-whitebox`,
`crypto`, `binary-re`, `forensics`, `host-ad`, `ctf` and approved remote-MCP
tool packs.

Wave 2 adds `osint-corroboration`, `pwn-interactive`,
`adversarial-telemetry` and `host-ad-deep`. These expose task-scoped process
operations, provenance correlation, telemetry summarization and directory
identity analysis as ordinary model-selected tools. They do not import the
Kernel, branch on `task_type`, or prescribe a tool sequence.

Wave 3 adds `api-graphql`, `whitebox-sourcegraph`, `binary-formats` and
`forensics-sqlite`. These provide structured GraphQL schema/directive analysis,
bounded Python/JavaScript/TypeScript source relationship graphs with explicit
analysis method and safe lexical exclusion of comments/literals, PE/Mach-O
metadata with honest truncation flags, and consistent SQLite backup snapshots
with workspace-confined sidecar handling. Every capability is read-only,
bounded and automatically captured by the same ToolRuntime/evidence path; no
Agent core or domain workflow branch is added.

Wave 4 adds `crypto-rsa`, `cloud-iac`, `repair-projectgraph` and
`host-ad-ldif`. They provide deadline-interruptible RSA parameter computation,
strictly typed Terraform JSON plan/state metadata projection with raw-value
suppression, declarative project manifest/command/test surfaces with nearest-project
ownership and LDIF directory parsing with text/base64/URL sensitive
attribute redaction and explicit truncation/error reporting. They preserve the
same read-only capability-pack boundary and add no Kernel, Judge, termination
or frontend workflow branching.

Wave 5 adds `supply-chain`, `container-config`, `mobile-apk` and
`forensics-disk`. They expose bounded read-only structural analysis for resolved
dependency/SBOM inventories, Dockerfile/Compose security metadata, APK/AXML
manifest and package structure, and disk partition/filesystem metadata. These
packs are model-selected observations, not vulnerability verdicts, workflows or
target-specific branches.

Wave 6 adds `api-contract`, `forensics-browser`, `host-baseline` and `pwn-core`.
They provide structural API contract diff/async/gRPC analysis, consistent-copy
browser history/download projections, Linux host security configuration facts
and ELF core-dump register/signal/mapping inspection. They remain read-only
model-selected capabilities and add no Kernel, Judge, termination or workflow
branching.

Wave 7 adds `recon-results`, `vuln-reports`, `forensics-artifacts` and
`repair-evidence`. They normalize Nmap XML, SARIF 2.1.0 and OSV reports,
Volatility JSON/NDJSON and Windows `.reg` exports, and JUnit XML results into
bounded, redacted, model-selected observations. Truncation, malformed records
and unsupported shapes remain visible; scanner/advisory/test output never
automatically becomes a vulnerability, exploitability or repair-success verdict.

Wave 8 (V4.6) adds `recon-intel`, `recon-active`, `osint-registry`,
`api-transports`, `crypto-analysis`, `crypto-solvers` and
`host-ad-protocols`. At Wave 8 close the registry contained 47 packs / 104
pack-declared capabilities and 108 unique capability IDs. The non-pack portion
is four builtin IDs, not four resident base IDs: 16 IDs are in
`RESIDENT_BASE_CAPABILITY_IDS`, 13 of them also occur in packs, and the four
non-pack IDs are `artifact.read`, `capability.search`, `skill.search` and
`mutation.verify_cleanup`.
Every added capability has a real handler, bounded inputs/outputs, scope and
effect semantics, a shared normalizer, a preflight dependency check where
applicable, and local fixture/holdout coverage. Optional Python modules report
unavailability honestly through preflight. WebSocket exchange and gRPC unary
invoke are declared external-side-effect capabilities and require explicit
approval, baseline, compensating rollback and same-path readback; socket/RPC
success alone never proves restoration.
Wave 8 closed as **VERIFIED** on clean commit `9f2a0b09a` with Kali readback and
bilingual browser acceptance; exact tests, dependency states and remaining R5
live boundaries are recorded in `docs/audit/v4.6-implementation-audit-2026-12-21.md`.

Wave 9 (V4.7) adds `cloud.readonly.inventory`,
`cloud.iam.relationship.analyze`, `cloud.exposure.graph`,
`supply_chain.entity.project`, `supply_chain.relation.dependsOn` and
`supply_chain.build.provenance`. V3.0 stabilization wave W3 adds `reverse-depth`,
`vulnerability-active`, `adversarial-live` and `network-pivot`, with bounded
producer output persisted under the task workspace `.netsec-output/` and
canonical normalizers into shared assets, coverage, signals and relations.
The production registry now contains 51 packs / 119 pack-declared capabilities
and 123 unique capability IDs: 119 pack-declared IDs plus four non-pack builtin
IDs. The 16-ID resident base
surface overlaps 13 pack IDs and contributes three non-pack IDs; the fourth
non-pack builtin is `mutation.verify_cleanup`. G5.1B corrected the earlier
"four resident base capabilities" wording and verified every pack output kind
through the structured normalizer. The new producers project typed cloud scope/resource/
policy/exposure assets, package/manifest/SBOM/build-provenance entities and
only input-supported containment, IAM, ingress, dependency and build relations.
Source graph, SARIF/OSV, binary/pwn/forensics and adversarial telemetry outputs
also project through the same normalizer and project read model; `ProjectAsset`
and `ProjectRelationRecord` carry `result_kinds` so the shared Assets view can
switch typed perspectives without frontend domain branches.

W3 runtime outputs remain bounded and evidence-oriented: Ghidra exports and
JADX source archives are retained in `.netsec-output/`; Semgrep stores its raw
JSON report and scans with reviewed built-in or operator-supplied rules; AFL++
runs are limited to 1–60 seconds, require an instrumented workspace binary and
store sample hashes plus a bounded archive of stats, crashes, hangs and queue
entries. The SSH forward provider requires network scope, workspace-resident
known-hosts/identity files, `StrictHostKeyChecking=yes` and
`ExitOnForwardFailure=yes`, verifies the loopback listener when the execution
provider supports probing, and reports unverified when a provider cannot verify
it. None of these providers adds a domain workflow to Kernel or settlement.
Wave 9 closed as **VERIFIED** on clean commit `104725093` with the full release gate,
Kali API readback and bilingual browser matrix; exact evidence and remaining R5 live
boundaries are recorded in `docs/audit/v4.7-implementation-audit-2026-12-22.md`.

Wave 5-7 audit closure adds the shared evidence-redaction corpus and fail-first
tests for structural cap propagation, source/projected count consistency,
malformed-input classification, semantic negation cases and exact-limit
boundaries. Provider-level happy-path tests and release gates do not by
themselves satisfy capability verification; the projection audit-closure
matrix in `08-testing-and-release-gates.md` and
`14-phase-3-capability-packs.md` is also mandatory.

Role selection is likewise model-owned. The stable context prefix projects the
delegation-eligible Role catalog and current Skills; the model may delegate to
a specialist or continue itself. Platform policy only validates allowed roles,
depth and budgets. Roles and Skills inform reasoning and prompt-cache reuse;
they never encode a fixed tool workflow.

This closes the previous "task type exists but no pack" gap. It does not upgrade
every partial row to full production depth. The distinction is intentional:
architecture support means a real handler/provider, schema and evidence path
exist; production maturity additionally requires domain-specific depth,
fixtures, holdouts and real model end-to-end evidence.

Cloud resources use the `resource` scope type rather than borrowing URL scope.
Resource authorization is exact or hierarchical prefix match and fails closed
when no resource scope is declared. The model-visible contract remains semantic
(`resource`, `provider`, `argv`); it never receives internal obligation or
settlement identifiers.

The V3 task taxonomy now also accepts `recon`, `binary`, `pwn`,
`vulnerability_discovery`, `exploitation`, `pentesting`,
`end_to_end_pentesting`, `cloud`, `adversarial`, `osint`, `misc` and `repair`.
These values select only declarative role/Skill guidance and outcome
classification. They do not filter the executable capability catalog and do not
add a domain workflow. Several task types intentionally share one Agent surface
when their evidence model is the same.

Adding a task type is therefore not a support claim. The status table remains
authoritative: for example, a Recon role can use generic discovery tools today,
but the dedicated recon provider/holdout depth is still `partial`.

## Required capability contract

Every new domain capability declares:

- stable capability ID, domains, description and real input schema;
- provider chain and actual handler for every advertised provider;
- scope type, effect class, risk and approval behavior;
- mutation/cleanup and readback semantics when state can change;
- artifact/evidence behavior and bounded output;
- preflight dependency checks and observable unavailable reasons;
- at least one real fixture/holdout and, when live support is claimed, one real
  model end-to-end run.

## Shared agent surfaces

All domains reuse:

- task/role/Skill selection as guidance, never as a fixed workflow;
- append-only action/observation transcript and bounded current state;
- `artifact.ref` and `artifact.read` paging for large evidence;
- durable action/observation/evidence/claim/verdict/finding identities;
- `submit_solution` plus declarative evaluator/oracle feedback;
- execution environments: local VM, container, platform sandbox, remote MCP and
  Python/QuickJS;
- pause/resume/cancel, leases, checkpoints and terminal reporting.

## Architecture regression rule

Stop the line if supporting a new benchmark or domain requires editing any of:

- Agent Kernel action loop;
- command/argv/HTTP payload parser;
- Judge/finding identity;
- terminal/settlement logic;
- frontend business branches.

The required change is then a capability pack, provider/tool, role/Skill or
adapter contract, not another workflow.

The architecture guard in `test_runtime_v3_architecture_contract.py` mechanically
rejects security-domain literals in `task_type` comparisons inside Kernel,
Context, ToolRuntime, termination and evidence modules, and rejects fixed
tool-sequence keys. Capability provider modules are also checked to ensure they
do not import `AgentKernel` or inspect `task_type`. Provider-side parsing of
target data (IAM JSON, Kubernetes YAML, unified diff, telemetry JSONL) remains a
tool operation, not a harness workflow.
