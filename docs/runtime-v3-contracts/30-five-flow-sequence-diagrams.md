# Runtime V3 Five-Flow Sequence Diagrams

Authority: `docs/design/runtime-v3-authoritative-design.md`, Chapter 4 and Phase 0.5. These diagrams are the
normative sequence view of the shared Runtime V3 execution path; they are not
domain workflows.

## Flow 1: Task Intake and Authorization

```mermaid
sequenceDiagram
    actor Operator
    participant Adapter as Task Adapter
    participant API as Control Plane API
    participant Manager as Runtime V3 Manager
    participant Store as Event Store
    Operator->>API: objective + task package / adapter choice
    API->>Manager: authorize engagement, scope, environment and packs
    Manager->>Adapter: compile TaskSpec
    Adapter-->>Manager: immutable TaskSpec + evaluator binding
    Manager->>Store: create_run + RUN_CREATED
    Store-->>Manager: durable run identity
    Manager-->>API: run_id + task_id
```

## Flow 2: Observe and Act

```mermaid
sequenceDiagram
    participant Model
    participant Kernel as AgentKernel
    participant Context as Context Builder
    participant Runtime as ToolRuntime
    participant Provider as Capability Provider
    Model->>Kernel: semantic action
    Kernel->>Context: compact workboard + append-only history
    Context-->>Model: bounded model-visible context
    Kernel->>Runtime: capability_id + declared arguments
    Runtime->>Runtime: schema, scope, policy, approval, timeout
    Runtime->>Provider: execute with resolved environment
    Provider-->>Runtime: raw observation / artifact content
    Runtime-->>Kernel: normalized Observation
    Kernel->>Kernel: append ACTION_ACCEPTED / TOOL_* / OBSERVATION_RECORDED
```

## Flow 3: Evidence and Side Effects

```mermaid
sequenceDiagram
    participant Runtime as ToolRuntime
    participant Artifact as ArtifactStore
    participant Evidence as EvidenceLedger
    participant Kernel as AgentKernel
    participant Store as Event Store
    Runtime->>Artifact: persist bounded content by sha256
    Artifact-->>Runtime: ArtifactRef + readback verification
    Runtime->>Evidence: bind target + observation + artifact
    Runtime-->>Kernel: observation with artifact/evidence refs
    Kernel->>Store: ARTIFACT_CREATED + EVIDENCE_BOUND
    alt state-changing effect
        Runtime->>Runtime: require baseline; attach cleanup lifecycle
        Kernel->>Store: MUTATION_STARTED
        Runtime->>Runtime: compensating same-target action
        Runtime->>Runtime: fresh read-only readback
        Kernel->>Store: MUTATION_READBACK + MUTATION_CLEANED
    end
```

## Flow 4: Claim, Verdict and Evaluator

```mermaid
sequenceDiagram
    participant Model
    participant Kernel as AgentKernel
    participant Judge as JudgePort
    participant Verifier as VerifierPort
    participant Evaluator as EvaluatorPort
    participant Store as Event Store
    Model->>Kernel: claim / submit_solution
    Kernel->>Judge: claim + canonical evidence records
    Judge-->>Kernel: JudgeDecision
    Kernel->>Store: CLAIM_SUBMITTED + VERDICT_RECORDED
    Kernel->>Verifier: objective + accepted facts
    Verifier-->>Kernel: accepted / pending / rejected
    Kernel->>Evaluator: official submission
    Evaluator-->>Kernel: accepted / rejected / pending / unknown
    Kernel->>Store: EVALUATOR_FEEDBACK
```

## Flow 5: Report, Terminal State and Recovery

```mermaid
sequenceDiagram
    participant Kernel as AgentKernel
    participant Report as Report Runtime
    participant Evaluator as TerminationEvaluator
    participant Store as Event Store
    participant View as ViewModel/API
    Kernel->>Kernel: verify no pending mutation or required verdict
    Kernel->>Report: build report from canonical snapshot
    Report-->>Kernel: ReportView + source/content hashes
    Kernel->>Evaluator: classify terminal decision
    Evaluator-->>Kernel: status + reason + next action
    Kernel->>Store: REPORT_* + RUN_FINISHED/CANCELLED
    Store-->>View: snapshot + ordered event stream
    View-->>View: deterministic RunViewModel projection
```
