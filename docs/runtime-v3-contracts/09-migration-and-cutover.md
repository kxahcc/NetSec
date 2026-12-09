# Migration and Cutover

Use the strangler pattern:

1. V2 accepts no new execution;
2. V2 history remains read-only;
3. V3 writes additive run/event tables;
4. old APIs become compatibility projections;
5. frontend pages migrate one by one using RunViewModel;
6. new runs default to V3 only after cross-domain gates pass;
7. delete legacy model-facing DSL after parity and rollback rehearsal.

No V2/V3 dual write of the same execution fact. Rollback changes the execution
entry point only; it never rewrites V3 events. Schema migrations require forward
and rollback reasoning, and every cutover page needs a compatibility test.

