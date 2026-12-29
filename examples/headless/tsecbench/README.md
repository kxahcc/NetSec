# TSecBench Headless Run Template

`challenge.template.yaml` and `task.template.yaml` show the portable Runtime V3
shape for one TSecBench evaluation session. They are templates, not a bundled
TSecBench integration or a claim that a live TSecBench credential is present.

`suite.template.yaml` is the recommended challenge-level entry point. It reads
the TSecBench challenge catalog, expands every `unique_code` into an isolated
competition Run, routes it to a matching specialist Role through declarative
first-match rules and an optional bounded model planner, bounds parallel work to
the issued platform concurrency, and reconciles official completion fields plus
idempotent target close after each Run. The planner can select only declared
route IDs, falls back per challenge on invalid or unavailable output, and its
actual usage is debited from the suite aggregate budget.

1. Copy the official TSecBench SP to `sp.md` beside `task.template.yaml`.
2. Replace the `scope_targets` placeholders in `challenge.template.yaml` with
   the exact TSecBench API origin and VPN target networks issued for the run.
3. Replace limits/provider settings as needed; keep secrets out of
   YAML and Git.
4. Run with the portable CLI:

```bash
./entrypoint.sh competition \
  --benchmark /work/suite.template.yaml \
  --sessions-dir /var/lib/netsec/tsecbench-sessions
```

The older single-session composition remains available when one outer prompt is
intentionally meant to own the whole benchmark:

```bash
./entrypoint.sh competition \
  --task /work/task.template.yaml \
  --sessions-dir /var/lib/netsec/tsecbench-sessions
```

See [运行 TSecBench 托管评测](../../../docs/how-to/run-tsecbench-evaluation.md)
for the full procedure, packaging decision, VPN preflight, budget guidance and
external score reconciliation.
