# NetSec V2 Web UI

Planned stack: React + Vite + TypeScript + TanStack Query, using shared contracts generated from `packages/contracts`.

Current bootstrap:

| Component | Status |
| --- | --- |
| `operator-console.html` | Static first-party console mounted by the FastAPI control plane at `/console/operator-console.html` |
| `operator-console.js` | Drives Engagement creation, Flow State guidance, model provider/key configuration, candidate asset ingestion, multi-asset approval/rejection, Asset Graph review, Knowledge Gateway search and runtime catalog management, Web Security Candidates review, approved-only Web surface probe with optional katana/Nuclei safe/naabu/Nmap switches, Skill recommendation/draft review/approval, Web-assessment-gated handoff preview, Host run prepare/start, Report Preview/Markdown download, and event refresh through the API |
| React/Vite app | Planned next step; this static console keeps the human-in-the-loop flow testable before the full frontend build pipeline lands |

First screen should be the operator console, not a landing page. Planned views:

| View | Purpose |
| --- | --- |
| Engagement | Create authorized root domain/CIDR/ASN tasks and scope policy snapshots |
| Flow State | Supervisor guidance with current phase, stage gates, blockers, metrics and recommended next actions |
| Model Provider | Configure provider/model/base URL/API path/auth env/key for Host Agent runs without returning secrets to the browser |
| Assets | Table, multi-select approval/rejection, Asset Graph alpha, source trace, ownership confidence |
| Web Surface | Approved-only dry-run/executed safe probe commands, HTTP liveness, redirects, optional katana/Nuclei safe/naabu/Nmap probes, URL/path/API/admin/login/exposure classification, Web service observations, `hosts_service` relations, technology stack, WAF/CDN, Web Security Candidates, safe findings; screenshots remain a planned worker |
| Runs | Two-stage flow, Host Pentest run isolation, checkpoint and branch management |
| Approvals | Scope, quota, target selection, high-risk action gates |
| Evidence | Evidence Explorer with Stage 1 target-bound references, artifact URI/hash, confidence and raw artifact pointers; Host evidence sync remains planned |
| Knowledge | Reviewed source browsing, contextual search, runtime catalog import/update/status changes, and reindex snapshots with citations, TTL and trust level; writable pgvector-backed semantic import UI remains planned |
| Skills | Skill recommendation, draft generation, draft review, approve, reject, deprecate, version, import/export |
| Reports | Unified asset discovery and Host attack-chain report preview with report ID, source/markdown hashes, remediation guidance, audit trail, and Markdown download |

Default deployment must bind to `127.0.0.1`; non-loopback access requires authentication.

The V2 UI should preserve the two-stage product flow: assets become Host Agent targets only after operator approval and Web surface assessment coverage. The console should show blocking errors as useful next-step guidance rather than treating them as generic failures.
