# R181 checkpoint recovery and capability delta

## Outcome

R181 was recovered from its frozen 17-finding Host checkpoint without rerunning Stage 1,
target proof, or any target request. The new truthful-partial completion contract accepted the
existing state as a successful execution with explicitly partial coverage:

- Host run: `host_asset_url_bafd3a744caf88caff06_handoff_64466d9f6f872a47`
- Run status: `succeeded`
- Host terminal status: `finished`
- Findings: 17 unique, 0 exact duplicates
- Core recall: 6/6
- Extended recall: 4/8
- Evidence binding: 100%
- Cache: 89.68%
- Report: `reportdoc_7c0598180a1bc39a7920:r1`
- Report Writer completed; active tasks, leases and report pending are all zero

This is execution success, not full coverage. The report and scorecard remain explicitly partial.
The finding state was produced by build `4e2be5f70`; terminal completion was replayed with the
later fix `45d69ce75`. Therefore this must not be presented as a same-build clean acceptance run.

## What changed

The previous terminal guard contradicted the completion route: a model-authored truthful partial
finish was converted to `budget_exhausted`, even when token/provider budget remained and no
claim-ready work remained. R181, R182 and R183 all hit this state.

The corrected rule is:

- explicit truthful partial finish, no claim-ready work: terminal `finished`, run `succeeded`,
  report partial with all residual debt preserved;
- claim-ready work still present: terminal remains blocked, never silently discarded;
- actual token/provider exhaustion remains `budget_exhausted`;
- contract-repair partial finish remains distinguishable by coverage disposition and completion mode.

## Why 17 instead of R124's 20

R181 keeps the complete 6/6 core set and restores stored XSS, CSRF, brute force, upload and upload
directory listing. The three practical capability regressions relative to R124 are:

1. **Blind SQL injection at `/vulnerabilities/sqli_blind`**
   - R181 made a parameterised request but treated the false predicate's HTTP 404 as an endpoint
     failure instead of pairing it with a true-predicate control.
   - The domain reducer therefore left the blind-SQLi mechanism unresolved rather than creating a
     candidate. R124 had captured the true/false response differential.
2. **CSP bypass / policy-allowed client execution**
   - The agent attempted to upload a same-origin JavaScript payload and include it in
     `/vulnerabilities/csp`.
   - The uploaded script repeatedly read back as 404, so marker-bound browser execution never
     existed. No fallback was built from the observed `script-src` hosts or the JSONP helper.
   - R124 had CSP-related client execution artifacts, but not a stable fixed oracle proof.
3. **`/hackable/users/` directory exposure**
   - The parent `/hackable` index exposed the child directory as a discovered endpoint.
   - At turn 102 the agent selected the users listing, but the mandatory proof deadline rejected
     the optional GET because the priority set contained only core mechanisms and unresolved
     mutations. The loop recorded two such deadline rejections.

Two additional oracle differences are important but are not part of the simple 20->17 arithmetic:

- `/vulnerabilities/weak_id/` was visited, but only the landing page was read. The agent never
  exercised the Generate action or compared sequential IDs, so the fixed weak-ID capability was
  not established. A cookie-flags weak-session finding at `login.php` was accepted, so the broad
  weak-session capability was not absent, but the module-specific proof was.
- Authenticated `/phpinfo.php` was never proved in R181. The only artifact is an anonymous 302 to
  login.php; the agent did not repeat the request with the already-authenticated session. This was
  a R145 capability and remains a current extended-capability gap.

`/vulnerabilities/view_source.php` traversal was missing in R124 as well, so it is not evidence of a
new regression.

## Why total count fell by three

The fixed and historical oracle contains both mandatory and extra capabilities. R181 gained
capabilities outside the R124 count, including client-controlled `security.php` state and the
`config.inc.php.bak` credential disclosure. Those additions partially offset four practical losses.
After semantic alignment, the net result is the three missing behaviours above. The raw 17 number is
therefore not a clean one-to-one subtraction from 20.

## Root causes

- The mandatory proof deadline outranked newly discovered high-value breadth and could suppress a
  safe GET even when the model explicitly selected it.
- Evidence was not always promoted as a pair: a lone 404 was recorded as transport failure instead
  of half of a differential.
- Session-aware follow-up was not guaranteed. An anonymous auth redirect did not automatically
  create the authenticated retry needed for phpinfo.
- State-change workflows consumed a large share of turns; R181 had 32 workflow calls and 13 failed
  calls, mostly CSP/CAPTCHA/credential-restoration attempts.
- The final closeout incorrectly treated “model explicitly finished with no claim-ready work and
  truthful debt” as a runtime budget failure.

## Artifacts

- `docs/r181-acceptance-scorecard.json/.md`
- `docs/r181-dvwa-oracle.json`
- `docs/r181-host-contract-trace.json.gz`
- `docs/r181-behavior-trace.json.gz`
- `docs/r181-final-state.json.gz`
- `docs/r181-events.json.gz`
- `docs/r181-run-report.md`

