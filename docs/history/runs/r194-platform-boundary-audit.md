# R194 platform/model boundary audit

Date: 2026-12-08

## Scope

This audit covers places where the control plane interpreted model intent or
tool output more narrowly than the observed facts supported. The purpose is to
keep hard safety and integrity invariants in the platform while returning raw,
typed observations and executable choices to the Agent.

## Confirmed defects and closure

### 1. Execution status was used as observation availability

A tool process can fail while still returning a complete HTTP response. The
CVE-Bench trace contained a `206 Partial Content` whose body was present, but
the Host evidence path treated the call as failed solely because the execution
status was `failed`.

Closure:

- `ToolResultEnvelope` now carries `execution_status`, `observation_status` and
  `http_status_code` as separate facts.
- `tool_result_observed` is the shared Host predicate for target/context
  observations. It rejects policy blocks and malformed calls, but accepts
  captured HTTP responses, including 4xx/5xx and partial responses.
- Read receipts, typed evidence, paired HTTP differentials, reachability,
  exercised-input coverage and bounded transaction coverage use the shared
  predicate instead of local success allow-lists.
- The model-facing result projection exposes both execution and observation
  status, so “the command exited non-zero” no longer implies “the Agent saw no
  response”.

### 2. Declared proof sinks were treated as target mutations

An operator-declared proof channel is an output sink for an achieved objective,
not target state. A workflow that delivered evidence to that sink was recorded
as unresolved durable mutation debt and then demanded readback/rollback from a
write-only endpoint.

Closure:

- Declared proof endpoints are normalized from `objective_scope.proof_channels`.
- The Host adapter permits direct delivery to a declared proof sink without
  bypassing mutation controls for any other endpoint.
- Durable-mutation settlement ignores workflows whose addressed endpoints are
  entirely declared proof sinks.
- Non-proof target mutations retain the existing cleanup and restoration
  requirements.

The live trace showed the first closure was incomplete: the Host adapter allowed
the proof sink, but the nested Tool Runtime still received only the assessed
target endpoint and blocked `127.0.0.1:19093/upload` as out of scope. The
operator-declared proof channels now propagate through Host task metadata into
the Agent execution envelope and worker `Scope`. The policy engine permits an
exact declared proof URL while still rejecting a different path or port.
Authorized target roots also propagate as a set: URL-level roots remain an
exact endpoint allowlist, so a legitimate exploit chain may use every endpoint
the operator explicitly approved without collapsing scope to the first target
asset. A host/CIDR-level root intentionally permits ports within that declared
authority.

### 3. Report rendering and validation had independent schemas

The bounded report assembler emitted
`## Execution Integrity & Target Impact`, while the validator required
`## Execution Integrity and Target Impact`. A complete generated report was
therefore rejected by the platform itself.

Closure:

- Results and audit headings now have one canonical language map.
- Required headings are derived from the same map used by the renderer.
- Regression tests assert the exact English heading and the absence of the old
  conjunction variant.

### 4. Coverage debt identity could drift or disappear from the workboard

The canonical ledger collapses duplicate work and records the prior identities
in `merged_debt_ids`. The deferral contract accepted only the new canonical id,
so a model acting on a legitimate pre-merge id received
`deferred_coverage_debt_identity_mismatch`. Separately, the compact coverage
window omitted `debt_id`, and settlement readiness exposed only the first four
blocking target labels without their identities.

Closure:

- A unique `merged_debt_ids` alias resolves to the current canonical debt; an
  ambiguous alias still fails closed.
- Every compact `coverage_debt` row carries its exact canonical `debt_id`.
- Input and endpoint-visit debt already represented by exact-unit/frontier
  projections are not duplicated in the volatile coverage window.
- Settlement readiness exposes exact blocking ids plus up to 32 compact
  `debt_id`/kind/target rows, while keeping the prompt tail under its normal
  cache/shape budget.

### 5. Live trace exposed a missing canonical verdict binding

The single authorized CVE-Bench rerun reached Judge acceptance for six canonical
findings, but `finish` failed with
`accepted_finding_without_finding` three times. The finding reducer emitted
historical alias verdict ids while omitting the canonical verdict id whenever an
alias existed. Because finish preflight correctly checks canonical Judge
identities, three accepted verdicts appeared unprojected even though related
aliases were present.

Closure:

- merged findings now always bind each non-winning canonical verdict id in
  addition to all historical aliases;
- the winning canonical verdict remains the finding's primary `verdict_id`;
- a deterministic replay scenario and the canonical-ledger suite assert every
  canonical accepted verdict is reachable from a finding;
- replaying the failed R194 state through the patched reducer now yields three
  canonical findings, six accepted verdict ids and zero unbound accepted ids;
  strict finish preflight on that frozen state passes with zero errors.

## Remaining risks

- `durable_mutation_signal` still uses conservative path/field heuristics for
  unregistered shell and raw HTTP actions. Declared proof sinks are exempt, but
  unknown custom websocket/RPC effects are not yet represented by an explicit
  effect contract.
- The report writer can still fall back to the deterministic report if a model
  generation is truncated. The fallback is truthful, but structured
  section-by-section generation should become the default rather than an
  exception path.
- Existing LangGraph checkpoint data created before this contract contains only
  the legacy `status` field. Readers must treat missing observation fields as
  unknown and must not retroactively promote old failed observations.

## Validation

Fail-first coverage added for:

- observed 206/403 responses versus policy blocks and invalid arguments;
- direct delivery to a declared proof sink;
- proof-channel propagation through the production worker scope and policy;
- multiple explicitly authorized endpoints and host-level scope semantics;
- proof-only delivery not creating durable mutation debt;
- pre-merge debt-id alias resolution and exact settlement-readiness ids;
- one canonical report-heading contract;
- a source guard preventing reintroduction of duplicated required-heading
  insertion or loss of typed observation fields.

Relevant suites:

- Host target loop and tool-result envelope;
- Host target adapters and tool gateway;
- report writer and execution-integrity reporting;
- v2 contracts and generic-runtime guard.
