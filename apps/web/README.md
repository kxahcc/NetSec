# NetSec V2 Web UI

Current stack: React + Vite + TypeScript. Shared contract generation from `packages/contracts` remains planned; the current alpha keeps explicit TypeScript API types in `src/types.ts`.

Current bootstrap:

| Component | Status |
| --- | --- |
| React/Vite app | Primary alpha operator console in `src/app.tsx`; covers Engagement, Flow State, Readiness, Assets, Asset Graph, Web Assessment, Knowledge, Skills, Evidence, Host runs/recovery and Reports |
| `operator-console.html` | Legacy static first-party console mounted by the FastAPI control plane at `/console/operator-console.html`; kept as a lightweight fallback while React matures |
| `operator-console.js` | Legacy static console controller; avoid expanding it unless needed for compatibility |

First screen should be the operator console, not a landing page. Planned views:

| View | Purpose |
| --- | --- |
| Engagement | Create authorized root domain/CIDR/ASN tasks and scope policy snapshots |
| Flow State | Supervisor guidance with current phase, stage gates, blockers, metrics and recommended next actions |
| Model Provider | Configure provider/model/base URL/API path/auth env/key for Host Agent runs without returning secrets to the browser |
| Assets | Table, multi-select approval/rejection, Asset Graph alpha, source trace, ownership confidence |
| Web Surface | Approved-only dry-run/executed safe probe commands, HTTP liveness, redirects, optional katana/Nuclei safe/naabu/Nmap probes, URL/path/API/admin/login/exposure classification, Web service observations, `hosts_service` relations, technology stack, WAF/CDN, Web Security Candidates, safe findings, latest Web Agent context fingerprint, worker reports, command failure attribution, repair plan, Agent Actions approve/reject/complete queue, retry preview and explicit safe retry; screenshots remain a planned worker |
| Runs | Two-stage flow, Host Pentest run isolation, checkpoint and branch management |
| Approvals | Scope, quota, target selection, high-risk action gates |
| Evidence | Evidence Explorer with Stage 1 target-bound references, artifact URI/hash, confidence and raw artifact pointers; Host evidence sync remains planned |
| Knowledge | Reviewed source browsing, contextual search, runtime catalog import/update/status changes, and reindex snapshots with citations, TTL and trust level; writable pgvector-backed semantic import UI remains planned |
| Skills | Skill recommendation, draft generation, draft review, approve, reject, deprecate, version, import/export |
| Reports | Unified asset discovery and Host attack-chain report preview with report ID, source/markdown hashes, remediation guidance, audit trail, and Markdown download |

Default deployment must bind to `127.0.0.1`; non-loopback access requires authentication.

The V2 UI should preserve the two-stage product flow: assets become Host Agent targets only after operator approval and Web surface assessment coverage. The console should show blocking errors as useful next-step guidance rather than treating them as generic failures.
