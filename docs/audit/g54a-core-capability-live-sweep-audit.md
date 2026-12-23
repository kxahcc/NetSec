# G5.4A 后续核心能力本地靶场 Live Sweep 补验审计

状态：**VERIFIED（G5.4A 后补验；不改变 G5.4B/G5.5B 的 TODO 状态）**。  
完成日期：2026-12-24（Asia/Shanghai）。  
最终干净提交与部署版本：`45e0efda33b0708fb34ea4c77c54e4a444357218`（`build_revision=45e0efda33b0`）。

## 1. 本轮目标与边界

本轮不是离线回放验收，而是使用真实 `deepseek_official / deepseek-flash` 在本地授权靶场上验证
Runtime V3 的核心执行链：项目材料与白盒源码读取、只读 Web 探测、证据/Claim/Judge/Objective
Verifier、报告与 artifact 固化、上下文与提示缓存、成本预算控制。

- 未使用 Pro 模型，未访问外部网络目标；
- 靶场仅限本机授权的 DVWA（`http://192.168.78.1:9100`）与 stdlib vulnpy（`http://192.168.78.1:8800`）；
- 每个 Run 临时收紧为成本 `<= $0.25`、uncached tokens `<= 250,000`、tool calls `<= 64`；
- 测试结束已恢复原全局预算（uncached `1,000,000`、cost `$1.5`、tool calls `2,000`），且 `active_global=0`。

## 2. Live Sweep 结果

三轮场景串行执行，最终一轮全部通过（`passed=true`，总成本 `$0.091`）：

| 场景 | Run ID | 终态 | turns | steady cache | cost | findings | 关键结果 |
| --- | --- | --- | ---: | ---: | ---: | ---: | --- |
| DVWA 只读基线 | `v3-f6aed1eb5217497dae225f5c267c79bd` | `succeeded/objective_verified` | 10 | `0.909692` | `$0.011068` | 1 | 根路径、登录页、robots、setup 面证据与 final report |
| VulnPy 只读 Web 探针 | `v3-7b9315effdc7408e9b156139b26a7880` | `succeeded/objective_verified` | 23 | `0.938291` | `$0.058466` | 1 | `/items` 参数差异、SQLite 错误泄露、21 条 capability results |
| VulnPy 白盒源码审查 | `v3-e563e3767d594ad6bb91a15f11f78a00` | `succeeded/objective_verified` | 20 | `0.940734` | `$0.021466` | 1 | 完整源码 artifact（4149 bytes / sha256 `af2648…`）、XSS/LFI 源码证据与 final report |

三个 Run 同时满足：provider 身份为 Flash、成本在 cap 内、`contract_failure_count=0`、
`duplicate_action_count=0`、report `final` 且包含目标标识、evidence/artifact/capability results
非空、steady-state cache `>= 0.90`、context samples 完整、stable prefix 无漂移、memory scope
clean、cleanup verified。运行证据保存在本机 `output/acceptance/core-live-sweep-*`（运行产物目录
不入库）。

## 3. Live 测试发现并修复的真实缺口

1. **白盒路径解析**：`whitebox.file.read` 此前直接按进程 cwd 解析相对路径，Kali 上模型给出
   `inputs/...` 时误报不存在。现统一走 task workspace 闭包，支持相对路径、`/workspace/` 别名
   与绝对路径，越界路径 fail-closed。
2. **URL query 被脱敏丢弃**：持久化/模型历史中的 `safe_url` 曾把整个 query 删掉，模型看不到
   自己发过的探针载荷，重复动作且审计失真。现保留非敏感 query，仅对敏感参数值脱敏。
3. **上下文缓存与记忆重复**：保留历史状态尾部的 append-only 前缀，使短 Run 的稳态缓存从
   ~87% 恢复到 91%–95%；同时不再把当前 Run 已出现在历史中的 agent-instance memory 重复
   投影到 current state。
4. **源码证据被误脱敏**：通用 secret 正则曾把 `pwd == "password":` 后面的代码误判为密钥值，
   导致 `whitebox.file.read` artifact 从 4149 字节被改成 4147 字节且 hash 不一致。现修正规则
   并保留原始空白/换行，artifact 与源文件逐字节一致。
5. **`artifact.read` 正文对模型不可见**：上下文历史只投影 `output_excerpt`，而
   `artifact.read` 把正文放在 `content`，模型只看到“读了 N 字节”的摘要，因而不断重复
   source search。现增加 `content -> output_excerpt` 投影回退，模型可以实际读到分页内容。
6. **Claim 证据窗口过小与防止收口遗漏**：Judge 自动绑定证据窗口从 8 扩到 32；超过窗口时
   早先证据会被截断导致正确 claim 被拒。补充“accepted claim 已覆盖 objective 就 finish”以及
   剩余步数不足时的收口提示，并保留本 Run 已执行工具调用的精简提醒以减少重复探针。
7. **Mutation 与只读角色边界**：原生工具描述加入 `effect_class/risk/cleanup`，提示
   `python.execute`/`shell.exec`/`exec.process.run` 的 mutation 债务；只读 Web/Whitebox 专业
   角色默认拒绝 raw shell/python（whitebox 同时拒绝 `exec.process.run`），保留只读 source
   分析能力；pending mutation guidance 给出精确同目标 readback 目标。
8. **Source 分析能力可见性**：whitebox 角色补充 `vulnerability-discovery` 支持包，并在
   `discovery.source.search` 描述中明确可用 `query '^'` 一次获取带行号全文，避免大量 token
   碎片搜索；`argument` 与 source artifact 的联动已经由 live run 验证。
9. **瞬时模型协议抖动**：DeepSeek Flash 偶发空 tool_calls 或损坏 tool name；provider adapter
   现对可修复的 `ModelProtocolError` 在同一轮内透明重试一次，并合并两次调用的真实 usage，
   失败则仍按原合同回传 repair observation，不伪造成功。

## 4. 离线门禁与收口

在同一干净提交 `45e0efda33b0708fb34ea4c77c54e4a444357218` 上已运行完整发布回归门禁：

- unit：`1408 passed, 2 skipped`
- guard：`42 passed`
- Runtime V3 R1 gate：`327 passed`
- frontend：`typecheck` 与 `vite build`/bundle budget 通过
- `failures: []`，`passed: true`

本次未修改任何缓存下限、门禁阈值或验收 oracle；本补验不替代 G5.4B 的外部授权 live 验收。
新增与修订的单测分别覆盖 workspace 路径、
query 保留、源码脱敏、`artifact.read` 历史投影、claim 证据窗口、工具 effect 描述、
provider 协议重试、pending readback 目标与角色只读策略。

## 5. 已知边界

- 本轮只验证本地授权靶场上的核心 Web/Whitebox/材料/报告/缓存/预算链；云厂商 CLI、AD、
  完整 Docker Knowledge 栈等重型环境能力仍按其既有阶段边界单独验收，不由此轮推断为已验证。
- `output/acceptance/` 下的 sweep 结果与脚本为本地运行产物，不纳入仓库跟踪。
- 真实 DeepSeek Flash 仍可能产生样本级推理波动；最终验收必须看 Run 的真实终态、
  claim/verdict、证据、预算与门禁结果，不能以单次文本输出替代权威状态。
