# NetSec Agent Skills

This directory is the operator-managed plugin Skill catalog.

- Put a conventional package at `skills/<name>/SKILL.md`; the Web catalog discovers additions, edits and removals on refresh.
- Enabled plugin metadata is automatically visible to Agents through the lightweight catalog.
- `skill_search`, `skill_suggest` and `skill_chain` search metadata only.
- `skill_load` reads one selected `SKILL.md`; referenced package resources are read separately on demand.
- `skill_unload` removes optional loaded guidance from the active run context.
- Experience Skills distilled from successful runs live under `runtime/approved-skills`; they are visible in Web management but are not automatically searched by Agents. Attach them explicitly to a Mission when reuse is desired.

Curated ordinary packages currently include:

- `fp-check`: evidence-backed false-positive and exploitability verification.
- `insecure-defaults`: fail-open configuration and secret-default review.
- `variant-analysis`: systematic follow-up after a vulnerability pattern is confirmed.

Their source and license are recorded in `TRAILOFBITS_NOTICE.md`. These small
operator packages intentionally use normal directory discovery and do not need
an index file.

Large vendor collections may include `.netsec-skill-index.json` to avoid repeatedly parsing every Markdown file. Rebuild the CyberStrike index after a vendor update with:

```bash
python scripts/build_skill_index.py skills/cyberstrike \
  --source-name CyberStrike \
  --source-version 1.1.15 \
  --source-url https://github.com/CyberStrikeus/CyberStrike \
  --license AGPL-3.0-only \
  --force-plugin
```

Do not place customer data, credentials, target evidence or runtime transcripts in a Skill package.
