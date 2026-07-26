# NetSec V2 Contracts

This package will hold the versioned schemas shared by the control plane, Web Asset Intelligence Agent, Host Pentest Agent adapter, Knowledge, Skill, Evidence Judge, and Web UI.

Initial contract set:

| Contract | Purpose |
| --- | --- |
| `ScopePolicySnapshot` | Immutable authorization, denylist, risk mode, quota, time window, and credential-reference snapshot |
| `Asset` | Domain, subdomain, IP, CIDR, ASN, URL, certificate, service, and Web endpoint identity |
| `AssetRelation` | Graph edges such as `resolves_to`, `cname_to`, `belongs_to_asn`, `redirects_to`, and `hosts_service` |
| `EvidenceReference` | Target-bound pointer to raw artifact, callback, readback, session, screenshot, report fragment, or tool output |
| `WebServiceObservation` | Stable Web service identity and observed host/port/service/url/status/technology/evidence context |
| `WebSurface` | Stage 1 Web/API surface summary: URLs, observed paths, API endpoints, admin/login interfaces, exposure signals, technologies, WAF/CDN, services, service observations, and screenshots |
| `AssetAssessmentPackage` | Stage 1 output consumed by target selection and handoff generation |
| `PentestHandoff` | Versioned handoff from Web Asset Agent/control plane into unified V2 Host Pentest runs |
| `HostRunRecord` | Prepared or executing Host Pentest run state with handoff, invocation command, status, and timing |
| `ApprovalDecision` | Human approval, rejection, quota adjustment, branch choice, or high-risk action decision |
| `AgentEvent` | Append-only event envelope for UI, audit, restore, and reporting |

Rules:

- Contracts are versioned before implementation code depends on them.
- Contract tests must cover candidate-to-approved transitions, quota enforcement, cross-domain redirects, evidence target binding, and Host run isolation.
- Default V2 Stage 2 handoff requires Web/domain/URL targets to be approved and covered by the latest Web surface assessment. Explicit user-supplied IP, IP:port, or concrete service targets may enter the Stage 2 Host path directly after scope locking.
- Agent-to-Agent exchange uses these schemas and evidence references, not unlimited raw context.
