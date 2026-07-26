# NetSec Agent Skills

This directory is the live catalog for conventional Agent Skill plugins. Put each package under `skills/<name>/` with a required `SKILL.md`; the control plane scans recursively on every catalog refresh, so no import command or database record is required.

The minimum portable format is:

```markdown
---
name: example-skill
description: Describe exactly when the Agent should use this Skill.
---

# Instructions

Give the Agent concrete workflow guidance here.
```

Packages may also contain `references/`, `scripts/`, `assets/`, and `agents/`. The Agent first sees enabled Skill names and descriptions, loads `SKILL.md` when relevant, and reads referenced package resources only when needed. Scripts are not executed merely because a package is discovered or loaded.

NetSec has two product Skill kinds:

- `plugin`: conventional local or downloaded packages in this directory. They are immediately published and can be enabled or disabled without modifying upstream files.
- `experience`: successful task paths distilled under `runtime/skill-drafts/`, reviewed in the Web Skills page, then published under `runtime/approved-skills/` for cross-task reuse.

Task selection also has two modes:

- Enabled but unselected Skills expose only their name and description; the LLM decides whether to call `skill_search` and `skill_load`.
- Skills selected before task creation are persisted on the Mission and their complete `SKILL.md` instructions are injected into `forced_skill_contents`. Referenced package files remain progressively loaded.

Downloaded third-party packages must retain attribution and license information in `THIRD_PARTY_NOTICES.md`, `docs/v2/upstream-manifest.md`, or a package-specific notice.
