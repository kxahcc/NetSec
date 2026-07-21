# Host Pentest Agent Adapter

This service will wrap the existing V1 NetSec Agent as an isolated Host Pentest capability.

Current implementation:

| Component | Status |
| --- | --- |
| `netsec_host_agent_adapter.adapter` | Builds validated V1 CLI invocations from `PentestHandoff` |
| Direct execution | Not implemented in the adapter; the future control plane scheduler will launch queued invocations |
| V1 runtime changes | None |

Adapter responsibilities:

| Responsibility | Notes |
| --- | --- |
| Accept `PentestHandoff` | Input must include approved target, scope snapshot, evidence references, candidate services, hypotheses, risk mode, and optional Skill references |
| Map to V1 runtime | Convert handoff into current direct target, authorized scope, service findings, hypotheses, and run config |
| Preserve V1 semantics | ScopeGuard, PolicyEngine, EvidenceStore, SessionStore, checkpoint, L1-L5, Metasploit, PoC, proof-loop, and Human Gate remain V1-owned |
| Isolate runs | Each selected target gets independent run directory, evidence, checkpoint, budget, approval state, and event stream |
| Preserve `present` | `present` continues to use frozen legacy runtime behavior |

V2 first-release hard endpoint is verifiable Command Primitive. Feedback L4 and L5 remain available through existing V1 gates.
