# NetSec Runtime V3 Web Console

React + Vite + TypeScript operator console for Runtime V3. The backend serves
the production bundle from `/app/`; `apps/web/src` is the only supported Web UI
implementation and `apps/web/dist` is generated, not tracked.

## Product surfaces

| Surface | Responsibility |
| --- | --- |
| Project Management | Persistent authorized Projects: scope, RoE, quotas, resource policy, snapshots and cumulative results |
| Agent Chat | Free-form main-Agent entry that can create or join a Project, understand the objective and delegate specialized work |
| Professional Mode | Start an explicit Preset/Role/TargetContext/Continuity/delivery Run on an existing Project and track its dedicated WorkSession |
| Project Tasks | Project-scoped Run tracking: frozen configuration, timeline, AgentTree, tools, evidence, Evaluator feedback and reports |
| Assets / Reports / Analytics | Rebuildable project-level Views over canonical Runtime V3 events and artifacts |
| Knowledge / Skills | Global Knowledge and external Skill catalog management; skills remain an independent extensible corpus |
| Settings | Model routing, V3 Role models, MCP connectors, Knowledge backends, execution environment and system status |

## Boundaries

- The frontend consumes typed product and Runtime V3 APIs. It does not infer
  lifecycle, adjudicate evidence, reconstruct obligations or parse model commands.
- Default deployment binds to `127.0.0.1`; non-loopback access requires authentication.
- UI copy must be bilingual Chinese/English and must not reintroduce V2 Engagement,
  stage-gate, worker-pool or fixed-workflow concepts.
- Run `npm --prefix apps/web run build` for the full typecheck, locale, UX contract,
  bundle-budget and production-build gate.
