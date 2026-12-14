# Unified Security Capability Matrix

Authority: root `最终改进方案.md`, `04-capability-and-environment.md`,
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

| Domain | Current V3 status | Existing surface | Next extension |
| --- | --- | --- | --- |
| Recon | partial | HTTP, shell/CLI discovery, source/artifact reads | recon pack, asset graph adapter, scope-aware DNS/port/cert providers |
| Web Security | implemented | HTTP, cookies/session, browser, source/file, shell | deeper browser/WebSocket/gRPC packs |
| API Security | implemented as Web subdomain | HTTP/API schemas and persistent sessions | OpenAPI/GraphQL/async API discovery pack |
| Cryptography | implemented | transforms, number theory, Python/OpenSSL/CLI | Z3/Sage-backed provider pack and crypto holdouts |
| Reverse Engineering | partial | file inspection, strings, ELF symbols/disassembly, shell, r2/gdb | PE/Mach-O/APK/JADX/Ghidra provider packs |
| Binary Security / Pwn | partial | shell/exec, binary inspection/security, artifact readback | pwn debugging, mitigation, cyclic/ROP/process packs |
| Vulnerability Discovery | partial | whitebox reads, shell, HTTP, artifact/evidence | taint/index/schema/fuzz/patch-diff providers |
| Exploitation | partial | shell/HTTP/browser, evidence, evaluator, proof flows | exploit-session and reliability providers |
| Pentesting | partial | Web/API/Host/AD pieces and evidence ledger | cross-host attack graph and credential/session packs |
| End-to-End Pentesting | partial | persistent HTTP/browser/shell, checkpoint/events | multi-identity, pivot and attack-chain providers |
| Cloud Security | missing | no dedicated pack/provider | AWS/Azure/GCP/IAM/K8s read-only capability packs |
| Adversarial Security | missing | generic shell only | authorized simulation/detection telemetry packs |
| Forensics | implemented for bounded fixtures | file metadata, signatures, archives, pcap summary | disk/memory/browser/registry/timeline packs |
| OSINT | missing | no dedicated provider | source-attributed OSINT/MCP packs |
| Misc | implemented via generic tools | shell/Python/QuickJS, archive, flag candidates, artifacts | challenge-specific provider packs only when required |
| End-to-End Repair | partial | whitebox/source reads, shell, artifact and evidence | patch/test/diff/regression capability pack |
| Host / AD | implemented for bounded fixtures | host process, directory lookup, shell, evidence | deeper LDAP/Kerberos/SMB/WinRM providers |

Missing/partial rows are roadmap facts, not release waivers. They must not be
implemented as per-domain workflows inside the control plane.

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
