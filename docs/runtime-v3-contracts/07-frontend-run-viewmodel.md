# Frontend Run ViewModel

The frontend consumes stable projections only:

```
RunSummary
RunTimelineEvent
CapabilityCallView
ObservationView
EvidenceView
ArtifactView
ApprovalView
EvaluatorFeedbackView
ReportView
```

The UI must not import obligation/debt/settlement/repair types or infer success
from model text.

Controls:

- pause/resume/cancel are idempotent;
- approvals bind action hash, scope snapshot and expiry;
- SSE/WebSocket reconnect uses event cursor;
- secret values never enter UI projections;
- report pending/final is explicit;
- old V2 API is a compatibility projection, not dual authority.

