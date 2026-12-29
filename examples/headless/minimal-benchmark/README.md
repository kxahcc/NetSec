# Minimal Headless Benchmark

This example exercises the complete headless benchmark path without a control
plane or Web console:

1. a competition task manifest;
2. a workspace-only benchmark adapter with an exact-flag evaluator;
3. durable session isolation and final `competition_bundle.json` generation;
4. either a deterministic scripted provider or a real OpenAI-compatible model.

The benchmark flag is derived from `encoded.txt`; the evaluator stores only its
SHA-256 digest.

## Start the evaluator

```bash
python examples/headless/minimal-benchmark/evaluator.py --port 8765
```

## Run the deterministic smoke test

```bash
python deploy/runtime-v3/build_portable_bundle.py --output .tmp/netsec-runtime-v3-portable.tar.gz
mkdir -p .tmp/portable
tar -xzf .tmp/netsec-runtime-v3-portable.tar.gz -C .tmp/portable
./.tmp/portable/netsec-runtime-v3-portable/entrypoint.sh competition \
  --task examples/headless/minimal-benchmark/task.scripted.yaml \
  --sessions-dir .tmp/headless-sessions
```

The command returns `netsec.runtime_v3_competition_result/1` JSON with
`accepted=true` and writes `competition_bundle.json`, the run report and the
isolated SQLite state under `--sessions-dir`. User-authored Markdown reports
are preserved under `artifacts/user-reports/` before terminal workspace cleanup.

## Run with a real model

Provide the provider key through the environment (or an untracked
`.env.provider` file beside `challenge.live.yaml`):

```bash
export DEEPSEEK_API_KEY='...'
./.tmp/portable/netsec-runtime-v3-portable/entrypoint.sh competition \
  --task examples/headless/minimal-benchmark/task.live.yaml \
  --sessions-dir .tmp/headless-live-sessions
```

The live challenge is capped at 16 steps, 300 seconds, `$0.08`, 240,000 total
tokens, 120,000 uncached tokens and 32 tool calls. Edit the provider block in
`challenge.live.yaml` when using a different OpenAI-compatible endpoint or
model.

## Run the deterministic campaign smoke test

```bash
./.tmp/portable/netsec-runtime-v3-portable/entrypoint.sh competition \
  --campaign examples/headless/minimal-benchmark/campaign.scripted.yaml \
  --sessions-dir .tmp/headless-campaign
```

This exercises two isolated sessions and the `adaptive_shared` budget policy.
Do not commit real API keys, benchmark tokens or `.env.*` files.
