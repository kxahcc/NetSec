# Phase 8: Runtime V3 Cutover

Authority: `docs/design/runtime-v3-authoritative-design.md`, Phase 8.

## Default execution

New Web/API and Direct Host product work now starts through `RuntimeV3RunManager`:

- operator intake creates the Engagement/Mission/Conversation root;
- the primary runtime task is linked through `metadata.runtime_v3_run_id`;
- the task execution owner is `runtime_v3`, so the legacy agent worker does not claim it;
- `/runtime-v3/runs` is the new execution API;
- V3 approvals are decided through the explicit approval route;
- Task Center and Cockpit select the linked task and poll its V3 projection while running.

The V3 manager uses the existing model-provider configuration, capability packs,
SQLite event store, scope policy, approval gate, artifact store, evidence ledger,
Judge and report chain. It does not maintain a second execution database.

## Compatibility boundary

The transitional V2 compatibility facade and its frontend type/API method have
been deleted. `/runtime-v3` now has one ViewModel authority and no second
`runtime_v3_compat` projection. Only explicit V3 run and approval mutations are
allowed; no compatibility read switch is retained.

## Cutover closure

Product mode deletes the historical V2 execution entrypoints. Graph run,
Host-run preparation, legacy worker-task creation, claim-next, scheduler ticks,
dispatch loops and worker-pool ticks are not registered routes and have no
compatibility switch. The embedded Agent Worker is disabled and legacy worker
modes are not valid server settings. Historical records remain available only
through read-only data projections; no V2 execution path can be re-opened by an
environment variable or CLI flag.

The active frontend uses engagement-scoped V3 runs, V3 canonical reports and the
same Run Panel/Composer surface. Legacy execution API strings are absent from
`apps/web/src/api.ts`; Reports retains only historical read-only report data.

Kali release packages embed the verified prebuilt `apps/web/dist` bundle. The
package verifier requires `apps/web/dist/index.html` and every referenced
`/app/assets/*` file, so a backend-only or symlink-dependent release cannot be
accepted as the deployed product.

The active V3 model/API/frontend path has no legacy debt/repair/proof DSL. The
control plane persists model binding, environment, approvals and lifecycle
intent; acquires a single-writer lease; rehydrates nonterminal runs; and exposes
pause/resume/cancel through the stable ViewModel. Approval expiry is derived from
the original durable request and cannot be extended by repeated reads.

The requirement ledger assigns every requirement an explicit `verification_scope`.
Phase 8 blocking requirements must be verified by `product` or `live` evidence;
kernel and adapter tests cannot close them. Release admission now consumes this
ledger together with the closure ledger, runtime ownership, holdout, full
regression and exact-package provenance.

## Remaining acceptance boundary

Offline cutover and exact-package checks can authorize a live acceptance run, but
they cannot certify live capability. The only remaining external step is one
operator-authorized acceptance run on the exact package. Its findings, terminal
state, evidence binding and runtime metrics must pass the post-run gate before a
release is accepted.
