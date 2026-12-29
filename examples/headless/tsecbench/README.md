# TSecBench Headless Run Template

`challenge.template.yaml` and `task.template.yaml` show the portable Runtime V3
shape for one TSecBench evaluation session. They are templates, not a bundled
TSecBench integration or a claim that a live TSecBench credential is present.

1. Copy the official TSecBench SP to `sp.md` beside `task.template.yaml`.
2. Replace the `scope_targets` placeholders in `challenge.template.yaml` with
   the exact TSecBench API origin and VPN target networks issued for the run.
3. Replace limits/provider settings as needed; keep secrets out of
   YAML and Git.
4. Run with the portable CLI:

```bash
./entrypoint.sh competition \
  --task /work/task.template.yaml \
  --sessions-dir /var/lib/netsec/tsecbench-sessions
```

See [运行 TSecBench 托管评测](../../../docs/how-to/run-tsecbench-evaluation.md)
for the full procedure, packaging decision, VPN preflight, budget guidance and
external score reconciliation.
