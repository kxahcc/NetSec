# NetSec V2 Contracts

This package will hold the versioned schemas shared by the control plane, Web Asset Intelligence Agent, Host Pentest Agent adapter, Knowledge, Skill, Evidence Judge, and Web UI.

Initial contract set:

| Contract | Purpose |
| --- | --- |
| `ScopePolicySnapshot` | Immutable authorization, denylist, risk mode, quota, time window, and credential-reference snapshot |
| `Asset` | Domain, subdomain, IP, CIDR, ASN, URL, certificate, service, and Web endpoint identity |
| `AssetRelation` | Graph edges such as `resolves_to`, `cname_to`, `belongs_to_asn`, `redirects_to`, and `hosts_service` |
| `EvidenceReference` | Target-bound pointer to raw artifact, callback, readback, session, screenshot, report fragment, or tool output |
| `AssetAssessmentPackage` | Stage 1 output consumed by target selection and handoff generation |
| `PentestHandoff` | Versioned handoff from Web Asset Agent/control plane into isolated V1 Host Pentest runs |
| `HostRunRecord` | Prepared or executing Host Pentest run state with handoff, invocation command, status, and timing |
| `ApprovalDecision` | Human approval, rejection, quota adjustment, branch choice, or high-risk action decision |
| `AgentEvent` | Append-only event envelope for UI, audit, restore, and reporting |

Rules:

- Contracts are versioned before implementation code depends on them.
- Contract tests must cover candidate-to-approved transitions, quota enforcement, cross-domain redirects, evidence target binding, and Host run isolation.
- Agent-to-Agent exchange uses these schemas and evidence references, not unlimited raw context.
