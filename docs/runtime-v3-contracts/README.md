# Runtime V3 Executable Contracts

The authoritative design is the root `最终改进方案.md`, especially Chapter 12
(Phase 0.5 mandatory design specification). This directory will contain the
executable companion specifications:

- ownership and single-writer rules;
- five-flow lifecycle;
- action, observation and error taxonomy;
- RunEvent and checkpoint schema;
- outcome contract;
- verifier/Judge/evaluator boundary;
- context and memory policy;
- frontend RunViewModel;
- capability and adapter manifests;
- environment/provider contracts.

Phase 0.5 is complete only when these documents are backed by schemas, fail-first
tests, fault injection and a fake-provider vertical slice.

