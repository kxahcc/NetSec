# Testing and Release Gates

## Required test layers

- unit contracts and schema roundtrips;
- provider/capability fault injection;
- event idempotency and crash recovery;
- fake-provider end-to-end vertical slice;
- golden trace replay;
- cross-domain holdouts;
- frontend ViewModel compatibility;
- package/headless smoke tests.

## Non-negotiable checks

- zero false success;
- zero unclassified runtime failure;
- zero active task/lease after terminal;
- 100% mutation cleanup verification;
- 100% evidence binding for accepted findings;
- zero target/benchmark literals in Agent core;
- new unknown scenario requires no Agent/Judge/frontend core edits;
- cache/turn/call/cost must meet or improve the frozen ratchet;
- repeated stochastic runs use median/worst-case, not one best run.

No live full run is an integration debugger. A failure first becomes a frozen
trace, offline regression/fault test, then a new live acceptance only after all
affected gates pass.

