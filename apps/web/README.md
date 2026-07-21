# NetSec V2 Web UI

Planned stack: React + Vite + TypeScript + TanStack Query, using shared contracts generated from `packages/contracts`.

Current bootstrap:

| Component | Status |
| --- | --- |
| `operator-console.html` | Static first-party console mounted by the FastAPI control plane at `/console/operator-console.html` |
| `operator-console.js` | Drives Engagement creation, model provider/key configuration, candidate asset ingestion, approval, handoff preview, Host run prepare/start, and event refresh through the API |
| React/Vite app | Planned next step; this static console keeps the human-in-the-loop flow testable before the full frontend build pipeline lands |

First screen should be the operator console, not a landing page. Planned views:

| View | Purpose |
| --- | --- |
| Engagement | Create authorized root domain/CIDR/ASN tasks and scope policy snapshots |
| Model Provider | Configure provider/model/base URL/API path/auth env/key for Host Agent runs without returning secrets to the browser |
| Assets | Table, relationship graph, source trace, ownership confidence, approval |
| Web Surface | HTTP liveness, redirects, screenshots, technology stack, WAF/CDN, safe findings |
| Runs | Two-stage flow, Host Pentest run isolation, checkpoint and branch management |
| Approvals | Scope, quota, target selection, high-risk action gates |
| Evidence | Evidence Explorer with target-bound references and raw artifact pointers |
| Knowledge | Import, update, disable, rebuild index, compare, rollback |
| Skills | Draft review, approve, reject, deprecate, version, import/export |
| Reports | Unified asset discovery and Host attack-chain reports |

Default deployment must bind to `127.0.0.1`; non-loopback access requires authentication.
