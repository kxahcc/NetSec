# Benchmark Adapter Boundary

Runtime V3 is one autonomous security Agent platform. Benchmark and competition
support is a declarative delivery/verification adapter, not a second Kernel,
workflow engine or model-facing command DSL.

## Ownership

| Layer | Owns | Must not own |
| --- | --- | --- |
| Agent Kernel / Harness | Model decisions, tool use, observations, context, delegation and truthful termination | Benchmark names, fixed challenge URLs, oracle payload schemas, target-specific branches |
| Tool Runtime and capability packs | HTTP, browser, shell, Python, reverse engineering, forensics and other reusable security capabilities | One competition's submit protocol |
| Declarative Adapter | Task type, objective/metadata, allowed capability packs, environment constraints, submission/oracle contract and evaluator endpoints | Vulnerability reasoning, tool sequences, finding identity or hidden judge logic |
| Evaluator port | External `accepted / pending / rejected / unknown / unreachable` response | Model-authored success or report authorship |
| Product Project / WorkSession | Authorization, RoE, quotas, frozen delivery contract and durable provenance | A second execution truth |

Adding a benchmark, CTF or lab submission flow must be a data/adapter change in
`configs/runtime-v3/adapters.yaml` and its evaluator adapter. It must not modify
Agent Kernel, Harness context rules, Judge authority, project storage or
frontend domain workflows.

## Run contract

A benchmark Run carries the normal `TaskSpec` plus an `OutcomeContract` and
adapter identity. The adapter may declare submission encoding and oracle
response mapping, but the model only sees normal tools and natural evaluator
feedback. Platform-internal submission IDs, oracle headers and settlement
handles never enter model-authored fields.

Target scope and evaluator-control scope are separate authorities:

- project scope authorizes the target environment;
- the adapter declares and validates its own evaluator/submission control
  endpoint scope;
- official evaluator acceptance is the only external success authority when
  `evaluator_required=true`.

## Submission and feedback

Submission goes through a platform-controlled evaluator path, not through an
unrestricted target tool. It may use synchronous flag checking or asynchronous
submission polling. Pending, rejected, unknown and unreachable outcomes are
preserved honestly and fed back to the Run without declaring success.

Accepted submission evidence and supporting findings remain bound to the same
canonical event chain and final report snapshot as every other Runtime V3 task.

## Non-regression boundary

Production code under `agent/` must contain no benchmark-name or
target-specific branch. Port, CLI, evaluator and frontend changes may compose
the existing Agent/Tool/Evidence/Run APIs; they do not add task-specific
command parsing or workflow state machines.
