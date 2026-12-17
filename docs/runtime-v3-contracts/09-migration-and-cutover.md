# Migration and Cutover

The strangler migration is complete:

1. V2 execution and compatibility read routes are physically removed;
2. historical records remain inert data and never define an execution surface;
3. V3 writes additive run/event tables and is the sole runtime authority;
4. the frontend consumes only canonical `RunViewModel` projections and explicit
   V3 run/approval mutations;
5. the legacy model-facing DSL has been deleted from active product paths.

No V2/V3 dual write of the same execution fact exists. Schema migrations keep
forward and rollback reasoning, but rollback cannot recreate a legacy runtime
or turn old data into executable state. Every product page consumes the same V3
projection contract.

