# Third Party Notices

NetSec Agent V2 may selectively reuse code, implementation patterns, and documentation ideas from third-party open-source projects. The product must remain a first-party NetSec system; entire upstream repositories must not be imported or rebranded as the final system.

Current status: selected Agent Skill packages from Trail of Bits are copied unchanged for local catalog and package-resource testing. Core application code remains first-party.

## Referenced Projects

| Project | URL | Pinned commit | License | Current use |
| --- | --- | --- | --- | --- |
| PentAGI | https://github.com/vxcontrol/pentagi | `879e87c2c2688c4a95eac9c1aaf3cd6f6123ebe3` | MIT | Architecture and implementation reference for control plane, realtime events, knowledge, search, observability, and Docker |
| Strix | https://github.com/usestrix/strix | `f967e6017b9523f5c14b699ebdb64bfadbc288d2` | Apache-2.0 | Architecture and implementation reference for Web security agent tooling, sandboxing, agent graph, and Markdown skills |
| PentestAgent | https://github.com/GH05TCREW/pentestagent | `06c39e7574303d9b1825d6145af024f838b7f60a` | MIT | Architecture and implementation reference for MCP child agents, worker pools, RAG tool selection, and conversation forks |
| Trail of Bits Skills | https://github.com/trailofbits/skills | `cfe5d7b1619e47fb5b38b7e2561dad7e5f1e89af` | CC BY-SA 4.0 | Unmodified security-analysis Skill packages used to exercise standard `SKILL.md`, references, scripts, assets, and Agent metadata |

## File-Level Reuse

The following upstream Skill package trees are copied unchanged:

| Upstream path | Local destination | Use |
| --- | --- | --- |
| `plugins/burpsuite-project-parser/skills/burpsuite-project-parser` | `skills/burpsuite-project-parser` | Burp project analysis Skill and script/resource package test |
| `plugins/fp-check/skills/fp-check` | `skills/fp-check` | Evidence-backed false-positive review Skill and progressive references test |
| `plugins/insecure-defaults/skills/insecure-defaults` | `skills/insecure-defaults` | Insecure-default review Skill and Agent metadata/assets test |

Attribution and license details are retained in `skills/TRAILOFBITS_NOTICE.md`.

When this changes, add an entry with:

- upstream project, URL, commit, license, and original path;
- local destination path;
- whether the file is copied, modified, translated, or API-adapted;
- reason for reuse;
- local patch summary;
- regression surface and upgrade notes.
