# Frontend Run ViewModel

The frontend consumes stable projections only:

```
RunSummary
RunTimelineEvent
CapabilityCallView
ObservationView
EvidenceView
ClaimView
VerdictView
FindingView
ArtifactView
ApprovalView
EvaluatorFeedbackView
ReportView
```

The UI must not import obligation/debt/settlement/repair types or infer success
from model text.

## Compatibility matrix

| Legacy API field | V3 projection | Compatibility rule |
| --- | --- | --- |
| task/run status | `RunSummary.status` | server enum only; no client inference |
| task title/objective | `RunSummary.objective` | redacted immutable task snapshot |
| action history | `RunViewModel.timeline` and `actions` | append-only event cursor |
| tool invocation | `CapabilityCallView` | provider-neutral; provider is display metadata |
| observation list | `RunViewModel.observations` | trust and status are explicit |
| findings/evidence | `RunViewModel.evidence`, `claims`, `verdicts`, `findings` | one replayed canonical chain; display dedup never removes evidence, verdict or alias identity |
| artifact link | `RunViewModel.artifacts` | controlled download URI and hash |
| approval state | `RunViewModel.approvals` | bound to action hash and scope hash |
| benchmark verdict | `RunViewModel.evaluator_feedback` | official verdict only |
| report | `RunViewModel.report` | pending/final is explicit |
| reconnect cursor | `RunSummary.revision` | equal to the latest durable sequence |

Runtime V3 is the sole active execution and read projection. There is no V2
compatibility execution or read facade; historical records never become a
second write authority and cannot manufacture successful V3 terminal state.

Controls:

- pause/resume/cancel are idempotent;
- approvals bind action hash, scope snapshot and expiry;
- SSE/WebSocket reconnect uses event cursor;
- secret values never enter UI projections;
- report pending/final is explicit;
- resume marks the historical report pending until a new settlement snapshot is
  completed;
- terminal/report source hashes, report content hash and event lineage must agree;
- legacy execution/read routes are physically absent rather than hidden behind
  a compatibility switch.

