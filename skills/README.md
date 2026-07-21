# NetSec V2 Skills

This directory is for approved built-in Skills that are safe to track.

Runtime draft Skills, run-derived raw material, and unreviewed distillation output must stay in runtime storage until approved.
The V2 registry reads `SKILL.md` files from this directory, validates YAML frontmatter, and returns only `approved`
skills to production recommendation APIs by default.

Skill format:

```yaml
---
name: example-skill
version: 1.0.0
status: approved
applies_to:
  technologies: []
  services: []
  vulnerability_families: []
risk: safe_recon
evidence_requirements: []
source_run: null
review:
  sanitized: true
  reviewed_by: operator
---
```

Rules:

- Only `approved` Skills are production-searchable.
- `draft`, `rejected`, and `deprecated` Skills are not automatically loaded.
- `approved` Skills must be sanitized before publication.
- Checkpoint resumes the same run; Skill transfers reviewed experience to new runs.
- Any Skill adapted from upstream content must be recorded in `THIRD_PARTY_NOTICES.md` and `docs/v2/upstream-manifest.md`.
