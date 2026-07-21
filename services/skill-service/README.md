# NetSec V2 Skill Service

This service owns the V2 Skill metadata model, registry loading, approval-state filtering, recommendation logic, and
Skill Distiller draft/manifest handling.

V2 Skills are reviewed reusable experience packages, not checkpoints and not executable scripts. The registry only
returns `approved` skills by default; `draft`, `rejected`, and `deprecated` entries stay visible only to explicit
administrative queries.

Drafts are written with a Markdown `SKILL.md` plus a `DISTILLATION.json` manifest so the control plane can show
checks, duplicate candidates, and approval readiness before publication.
