# NetSec Agent V2 Upstream Manifest

## 2026-07-26 Skill package import

| Source | Commit | Source paths | Local destinations | Reuse | License | Regression surface |
| --- | --- | --- | --- | --- | --- | --- |
| Trail of Bits Skills, https://github.com/trailofbits/skills | `cfe5d7b1619e47fb5b38b7e2561dad7e5f1e89af` | `plugins/burpsuite-project-parser/skills/burpsuite-project-parser`, `plugins/fp-check/skills/fp-check`, `plugins/insecure-defaults/skills/insecure-defaults` | Matching package names under `skills/` | Copied unchanged | CC BY-SA 4.0; see `skills/TRAILOFBITS_NOTICE.md` | Skill registry parsing, resource indexing/reading, UI Markdown rendering, task selection, and LLM catalog/load behavior |

本文件记录 V2 参考和选择性复用的上游项目。当前阶段仅做参考评估，尚未直接复制或改写任何 upstream 文件。

## 上游项目

| 项目 | URL | 本地参考路径 | 当前本地 commit | License | V2 用途 | 当前引入状态 |
| --- | --- | --- | --- | --- | --- | --- |
| PentAGI | https://github.com/vxcontrol/pentagi | `ref/upstream/pentagi` | `879e87c2c2688c4a95eac9c1aaf3cd6f6123ebe3` | MIT | 控制面、Web UI、GraphQL/实时事件、PostgreSQL/pgvector、Knowledge、联网/引用、观测、Docker 参考 | 仅参考，未复制文件 |
| Strix | https://github.com/usestrix/strix | `ref/upstream/strix` | `f967e6017b9523f5c14b699ebdb64bfadbc288d2` | Apache-2.0 | Web Asset Agent、sandbox、Agent graph、Markdown Skills、Web 工具链参考 | 仅参考，未复制文件 |
| PentestAgent | https://github.com/GH05TCREW/pentestagent | `ref/upstream/pentestagent` | `06c39e7574303d9b1825d6145af024f838b7f60a` | MIT | MCP 子 Agent、worker pool、RAG tool optimizer、conversation fork 参考 | 仅参考，未复制文件 |

## 文件级复用台账

| 来源项目 | 来源 commit | 来源路径 | 目标路径 | 复用方式 | 修改摘要 | License/NOTICE 状态 | 状态 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 无 | 无 | 无 | 无 | 无 | 当前未复制或改写 upstream 文件 | 无 | N/A |

## 复用规则

1. 不引入完整 upstream 仓库作为最终产品主体。
2. 优先复用架构模式、接口思想和独立小模块。
3. 引入文件前先更新本 manifest，再更新 `THIRD_PARTY_NOTICES.md`。
4. 每个本地 patch 必须记录升级冲突面和回归范围。
5. upstream 代码不得覆盖 NetSec 的 Scope、Policy、Evidence、Human Gate 和 V1/present 兼容边界。
