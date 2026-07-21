# Third Party Notices

NetSec Agent V2 may selectively reuse code, implementation patterns, and documentation ideas from third-party open-source projects. The product must remain a first-party NetSec system; entire upstream repositories must not be imported or rebranded as the final system.

Current status: no upstream source files have been copied or adapted into the tracked V2 codebase.

## Referenced Projects

| Project | URL | Pinned commit | License | Current use |
| --- | --- | --- | --- | --- |
| PentAGI | https://github.com/vxcontrol/pentagi | `879e87c2c2688c4a95eac9c1aaf3cd6f6123ebe3` | MIT | Architecture and implementation reference for control plane, realtime events, knowledge, search, observability, and Docker |
| Strix | https://github.com/usestrix/strix | `f967e6017b9523f5c14b699ebdb64bfadbc288d2` | Apache-2.0 | Architecture and implementation reference for Web security agent tooling, sandboxing, agent graph, and Markdown skills |
| PentestAgent | https://github.com/GH05TCREW/pentestagent | `06c39e7574303d9b1825d6145af024f838b7f60a` | MIT | Architecture and implementation reference for MCP child agents, worker pools, RAG tool selection, and conversation forks |

## File-Level Reuse

No third-party source file has been copied or modified in the tracked repository yet.

When this changes, add an entry with:

- upstream project, URL, commit, license, and original path;
- local destination path;
- whether the file is copied, modified, translated, or API-adapted;
- reason for reuse;
- local patch summary;
- regression surface and upgrade notes.

