# 对比Strix

Strix 更像“面向现代应用的 autonomous AppSec pentest agent”；
我们的 NetSec V2 更像“ASM + Web Asset Intelligence + Host Pentest 的红队式两阶段 Agent 平台”。

Strix 公开定位是让 AI agents 动态运行代码、发现漏洞，并用 PoC 验证漏洞；它更强调应用安全测试、漏洞确认、开发者/安全团队快速发现和修复问题。参考：[Strix GitHub](https://github.com/usestrix/strix)、[Strix docs](https://docs.strix.ai/)、[Strix 官网](https://strix.ai/)。

------

## 共通点

| 方向                | Strix                                | 我们                                                         |
| ------------------- | ------------------------------------ | ------------------------------------------------------------ |
| LLM 驱动安全测试    | 由 AI agent 规划、调查、执行、验证   | 由 LLM/Supervisor 辅助阶段决策、工具选择、失败修复、证据判断 |
| 动态工具执行        | 动态运行代码和安全测试工具           | Kali native tools、Web Asset tools、Host Agent tools、Metasploit/PoC |
| 多 Agent / 专业角色 | 多 agent 协作完成发现和验证          | Web Asset Agent、Host Pentest Agent、Knowledge、Skill、Evidence Judge、Worker Pool |
| 技能/经验复用       | 有 skills/tool organization          | 有 Skill registry、approved/draft、distillation、eval、rollback |
| 证据/验证意识       | 强调 validated vulnerabilities / PoC | 强调 Evidence Level、ToolResultEnvelope、Evidence Judge、artifact hash、target binding |
| Web/AppSec 能力     | 核心方向之一                         | V2 新增重点：子域、Web surface、API、后台、弱配置、safe nuclei |
| 自动报告            | 输出发现和修复建议                   | 统一资产发现路径、Web surface、Host attack chain、证据、报告 |

所以共通的底层理念是一样的：不是扫描器，而是让 LLM 像安全工程师一样循环“观察 → 推理 → 执行 → 验证 → 修复路径”。

------

## 我们相对 Strix 的主要增量

我认为我们的增量主要在“红队平台化”和“授权边界/证据治理”上。

### 1. 更完整的外部入口链路

Strix 更偏 app/code/API/cloud/infrastructure 的安全测试入口。

我们额外强调：

```
根域名 / CIDR / ASN
  → 资产发现
  → 资产归一化
  → CDN/WAF/云/SaaS/共享 IP 判断
  → 用户确认 scope
  → Web 攻击面
  → Host Pentest handoff
```

这个链路更接近红队/ASM 场景，不是直接对一个 app 或 repo 开测。

这是我们很重要的差异化。

### 2. Web Agent 与 Host Agent 两阶段分工

Strix 更像一个统一 AppSec agent 系统。

我们明确拆成两段：

- Web Asset Intelligence Agent：外部资产、Web/API 攻击面、非破坏性验证。
- Host Pentest Agent：端口服务、漏洞假设、PoC、Metasploit、Command Primitive、L4/L5。

这个设计的好处是边界清晰：Web 阶段负责“发现和筛选”，Host 阶段负责“深测和证明”。

### 3. Scope 和 Human Gate 更强

我们的系统围绕授权测试设计：

- ScopePolicySnapshot
- candidate → approved
- quota
- high-risk approval
- user decision point
- direct IP/service 可进入 Stage2
- 操作和人工决策审计留痕

这部分比 Strix 的“自动安全测试产品”更偏合规渗透/红队操作台。

### 4. 证据等级和证据裁判更细

我们不是只说“发现漏洞”，而是更强调：

- banner 不等于漏洞成立
- attempted 不等于 succeeded
- callback/readback/session/before-after 才能支撑更高级结论
- ToolResultEnvelope 保存原始输出引用、摘要、hash、生命周期、freshness
- Evidence Judge 统一判断 Stage1/Stage2 证据

这套设计是我们的核心增量。它比较适合渗透测试报告和审计复盘。

### 5. Host Pentest 深测链路

Strix 更偏应用安全漏洞发现与验证。

我们继承了 V1 的 Host Pentest 方向：

- L1/L2/L3
- PoC
- Command Primitive
- L4/L5
- Metasploit RPC
- checkpoint/resume
- present legacy
- Host evidence sync

这使我们不只是 Web/AppSec agent，而是有向主机/服务级渗透延伸的能力。

### 6. Knowledge/Skill 生命周期更“治理化”

Strix 有 skills，但我们的设计更偏平台治理：

- approved/draft/deprecated/rejected
- Skill Distiller
- secret scan
- evidence requirement check
- duplicate check
- offline eval
- version diff
- rollback
- Knowledge source TTL、trust、citation、untrusted web source

这部分如果做实，会比普通 skills 目录更产品化。

------

## Strix 相对我们的优势/我们当前不足

即使不谈实战效果，只看系统完成度，Strix 目前仍有几个明显优势。

### 1. AppSec 深度更集中

Strix 的核心战场就是现代应用安全，它天然会更专注：

- 代码执行分析
- API 测试
- 漏洞验证
- PoC 证明
- 开发者修复路径
- 可能的 CI/CD 集成

我们的 Web Agent 现在更偏 ASM + safe validation，深层 Web 漏洞利用/验证能力还需要后续增强。

### 2. Sandbox/runtime 成熟度可能更高

Strix 强调动态运行代码和 agent 执行环境。我们的 Kali native tool runtime 更适合真实 Kali 工具链，但 sandbox 隔离、容器执行、浏览器自动化、代理流量控制这些还需要继续产品化。

### 3. 开箱即用程度不如 Strix

Strix 更像可以直接安装运行的开源产品。

我们当前还需要：

- 手动拷贝到 Kali
- 安装 Python/Node/npm
- 构建 Web UI
- 安装 Kali 工具链
- 配置模型 key
- 可选配置 Ollama/embedding
- SQLite/未来 PostgreSQL 选择

也就是说，架构完整，但部署体验还不够“产品级丝滑”。

### 4. PostgreSQL/pgvector 还没完全产品化

我们有 Knowledge/embedding/SQL schema 设计，但当前首测推荐 SQLite。

对比成熟平台，我们还缺：

- 一键 Postgres/pgvector compose
- migration
- backup/restore
- indexing job
- knowledge source health
- embedding queue
- ANN 性能调优

### 5. Web UI 还需要真实使用打磨

我们的 Web UI 已经覆盖很多功能，但 Strix 这类项目通常更关注“用户一步启动扫描、查看 finding、看 proof、修复”的直接体验。

我们的 UI 更偏平台控制面，功能多，但还需要减少操作摩擦。

------

## 最关键的定位差异

如果一句话区分：

Strix：
“我给你一个 app/code/API/cloud 目标，AI hacker 自动找并证明漏洞。”

NetSec V2：
“我给你一个授权范围，系统先帮你识别真实攻击面，再把批准目标交给不同阶段的 Agent 做 Web/Host 渗透推进，全程有证据、审计、恢复和用户决策。”

所以我们的增量不是“比 Strix 多一个扫描器”，而是：

```
Strix 式自动安全测试能力
+
ASM/资产归属判断
+
Scope/Human Gate
+
Host Pentest 深测
+
证据等级治理
+
Knowledge/Skill 生命周期
+
红队任务会话/恢复/分叉
```

------

## 我的结论

我们和 Strix 的共通点是 LLM agent + 动态工具 + 验证闭环。
我们的增量是两阶段红队平台化、资产边界确认、Host 深测、证据治理和 Skill/Knowledge 生命周期。
我们的不足是 AppSec 深漏洞能力、sandbox/runtime、开箱部署、pgvector 生产化、UI 打磨和真实生态反馈还不如 Strix。

换个更直观的判断：

- 如果目标是“自动找 Web/App 漏洞”，Strix 现在更强。
- 如果目标是“从外部授权范围出发，做 ASM + Web + Host 的红队式 Agent 平台”，我们的设计更完整、更贴你的目标。
- 真正要追上 Strix，下一步不是继续堆架构，而是把 Kali 实测、Web 漏洞族、真实工具反馈、Skill 命中率和证据裁判反复打磨起来。





# 对比CyberStrike

它真正强的地方不是单独拥有很多 Skill、工具、MCP 或 Agent，而是把这些能力围绕同一套执行内核纵向贯通了。

一句话概括核心差距：

> CyberStrike 已经形成了成熟的“安全执行内核”；我们当前更多是形成了更复杂的“安全任务控制面和目标架构”，但执行内核还没有完全打通、实战校准。

## CyberStrike 的核心组成

CyberStrike 大致是五层结构：

```
OpenCode 成熟 Agent 基础设施
        ↓
安全 Prompt + 方法论 + 专业 Skills
        ↓
原生工具 + Shell + HackBrowser + MCP + Bolt
        ↓
领域 Agent → Orchestrator → 专项测试子 Agent
        ↓
Web Context / Intel / Evidence / Triage / Report
```

它的价值在于这五层使用同一套 Session、消息、工具调用和存储体系，不是几个互相独立的功能页面。

### 1. 大量专业知识与 Skills

你的理解是对的。它为模型注入了大量安全领域知识，包括：

- OWASP WSTG。
- MITRE ATT&CK。
- CIS Benchmark。
- Web 漏洞测试方法。
- AD、Kerberos、云、Kubernetes、CI/CD。
- 后渗透方法。
- Payload、测试步骤、工具命令、CWE 映射。
- 漏洞链组合关系。

但需要区分：

- 真正被注册和结构化索引的官方 Skill 目前约 129 个。
- “7,600+”包含大量 MITRE、CIS、WSTG 技术和方法文件。
- 这些主要是预置的专家知识库，不是系统通过任务成功经验自动学习出的 7,600 个 Skill。
- Skill 检索主要基于名称、标签、技术栈、CWE、分类和关键词，不是高级向量 RAG。

所以，它在“预置专业知识广度”上远强于当前系统；但在“成功路径自动蒸馏、审核、跨任务评测、失败学习”上并没有完全实现你的理想设计。

### 2. 工具体系已经真正能够执行

这是当前最大的实际差距之一。

CyberStrike 的工具分为：

- 通用原生工具：Shell、文件读写、编辑、Patch、grep、glob、Web fetch/search 等。
- 安全原生工具：HackBrowser、代理请求、重放、漏洞上报、triage、攻击脚本、Web Context 读写等。
- 本机命令行安全工具：通过 Shell 或攻击脚本运行。
- MCP 工具：作为 MCP Client 连接外部安全服务。
- Bolt：CyberStrike 自己提供的远程工具执行服务，可在 Kali、VPS、Docker 上运行工具。
- Plugin SDK：在运行时添加工具、拦截消息、修改权限和环境。

它并不是“所有 Kali 工具都做成 MCP”，而是混合模式：

```
适合本地执行的能力        → Native Tool / Shell
适合远程 Kali 执行的能力  → Bolt
外部专业服务              → MCP Client
扩展和定制                → Plugin SDK
```

这和我们后来修正的工具设计方向是一致的，但 CyberStrike 已经产品化了；我们的 Native Tool Runtime、Kali adapters、MCP connector 和 ToolResultEnvelope 目前仍需要真实 Kali 验证。

### 3. 多层角色 Agent

它确实有多层角色代理，但不是 13 个独立 LangGraph 状态机。

主要包括：

- 主 Agent：`cyberstrike`。
- 领域 Agent：Web、移动端、云、内网等。
- 通用子 Agent：general、explore。
- Web Proxy Orchestrator。
- Proxy Analyzer。
- 8 个专项漏洞测试 Agent：IDOR、认证、授权、注入、SSRF、文件攻击、业务逻辑、Mass Assignment。
- 隐藏辅助 Agent：title、summary、compaction、request normalization。

其主要编排模式是：

```
主 Agent
  ├─ 普通领域任务 → 领域子 Agent
  └─ Web 代理流量 → Proxy Orchestrator
                       ├─ Analyzer
                       ├─ IDOR Tester
                       ├─ Authorization Tester
                       ├─ Injection Tester
                       └─ 其他专项 Tester
```

每个子 Agent 有自己的：

- Prompt。
- Skill。
- 工具集合。
- 权限集合。
- 模型/小模型策略。
- 子 Session。
- 最大步骤。
- 可恢复 `task_id`。

这种层级委派没有 LangGraph 那么适合复杂全局状态机，但它的优势是简洁、成熟、已经能真正调工具跑任务。

### 4. Web 测试数据平面很成熟

这是 CyberStrike 对当前系统最明显的“上位”部分。

HackBrowser 和 Proxy Pipeline 会统一维护：

- 原始 HTTP 请求和响应。
- Endpoint。
- Credential。
- Role。
- 页面访问身份。
- 参数及不同凭据观察值。
- Web Object 和 Function。
- 漏洞测试覆盖情况。
- 同一请求由哪些专项 Agent 测试。
- 重复漏洞和攻击链。

例如：

```
用户/Agent 浏览目标
        ↓
捕获真实 HTTP 流量
        ↓
提取 Endpoint、身份、角色、对象、参数
        ↓
Orchestrator 判断测试类型
        ↓
多个专项 Agent 使用同一份请求和凭据上下文
        ↓
基线请求 → 攻击请求 → 响应差异
        ↓
Vulnerability / Coverage / Report
```

当前 NetSec 更关注资产发现和 Host 渗透，但缺少这样成熟的“真实 Web 流量—身份—角色—对象—漏洞验证”数据平面。这是一个此前低估的重大差距。

### 5. 方法论、证据与报告已经连起来

CyberStrike 还实现了：

- 测试阶段和覆盖率。
- VRT 检查。
- 每资产覆盖率。
- 漏洞状态和重复项 triage。
- 证据最低要求。
- 请求可复现性。
- Scope 检查。
- 攻击链识别。
- Markdown 报告生成。

不过，这层大量使用手写确定性规则，例如字符长度、请求次数、覆盖率和正则判断。它已经能用，但还不是完全智能化的 Evidence Judge。

## 我们真正领先或差异化的地方

我们的目标系统不是完全没有价值。其核心差异主要在以下方面。

### 1. 更明确的业务对象和长任务控制面

我们设计的是：

```
Engagement
  └─ Mission
       └─ Conversation
            └─ Graph Run
                 ├─ Stage 1
                 └─ Host Mission
```

CyberStrike 更接近：

```
Project/Directory
  └─ Session
       ├─ Message
       ├─ Sub-session
       ├─ Intel
       └─ Vulnerability
```

CyberStrike 的模型更适合直接对话式渗透；我们的模型更适合管理大量资产、多阶段任务、Host 分叉和审计过程。

### 2. Stage 1 → Host Handoff

我们的理想流程是：

- 域名/组织/CIDR 资产发现。
- Asset Graph。
- Web surface。
- 用户选择资产。
- 每个 Host 建立独立 Mission/Conversation。
- IP:port 可直接进入 Host。
- Host L1～L5 proof-loop。
- Evidence Judge。
- 报告和 Skill。

CyberStrike 没有同等清晰的资产阶段与 Host Mission 分层。它更多依赖主 Agent 根据方法论和当前上下文继续执行。

### 3. Durable Graph 状态和 HITL

我们计划使用 LangGraph 管理：

- 全局 State。
- Node checkpoint。
- interrupt。
- pause/continue。
- fork。
- Human Gate。
- 失败 Reflection。
- 从特定节点恢复。

CyberStrike 有持久 Session、子任务 resume、fork/revert 和权限询问，但不是业务状态图级别的 durable workflow。

### 4. Knowledge/RAG 生命周期

CyberStrike 的 Memory 目前主要是：

- `MEMORY.md`。
- 每日 Markdown。
- 简单文本搜索。
- 最近记忆注入。

我们的目标包含：

- pgvector。
- Embedding。
- Citation。
- Knowledge version。
- TTL。
- 停用、回滚和重建索引。
- 任务级 Knowledge 注入。
- 不可信网络知识隔离。

这部分如果真正完成，会明显比 CyberStrike 更系统化。

### 5. Skill 学习闭环

CyberStrike 强在“预置 Skill 大而全”；我们想做的是：

```
成功执行路径
→ Observation/Evidence Judge 接受
→ Skill Distiller
→ 脱敏与证据审核
→ 草稿
→ 人工审核发布
→ 新任务推荐
→ 跨任务效果评估
→ A/B 和失败学习
```

CyberStrike 当前没有完整做到这一层。

## 当前最核心的现实差距

如果不看规划，只看目前能否真正使用，差距主要是：

| 核心能力         | CyberStrike                    | 当前 NetSec                              |
| ---------------- | ------------------------------ | ---------------------------------------- |
| LLM 真实工具循环 | 已经是主执行内核               | 仍有多套执行语义混杂                     |
| 安全子 Agent     | 已进入真实 Session 和工具调用  | 设计完整，但部分还是 handler/worker 投影 |
| Web 测试         | 真实流量、身份、角色、请求重放 | 资产和 Web surface 为主                  |
| Kali/远程执行    | Bolt/MCP/Shell 已产品化        | 适配器已写，尚待实机验证                 |
| Provider/UI      | 继承成熟通用 Agent             | 仍在逐步收口                             |
| 方法论到报告     | 已经贯通                       | 组件较丰富，但主路径未完全统一           |
| RAG/知识治理     | 相对基础                       | 设计更强，但尚未完成生产验证             |
| 复杂长任务图     | 相对简单                       | 理论设计更强，但尚未完全落地             |

因此最准确的定位是：

> CyberStrike 的核心是“成熟 OpenCode Agent 内核 + 大量安全知识 + 本地/远程工具体系 + 层级安全 Agent + Web 流量上下文 + 方法论验证和报告”。

而当前 NetSec 的核心是：

> “资产到 Host 的两阶段安全任务控制面 + LangGraph 长任务状态 + Evidence/Knowledge/Skill/Report 治理”，但其真实安全执行内核还没有达到 CyberStrike 当前的成熟度。

所以最大的差距不是少了几个工具或 Skill，而是：

> CyberStrike 已经把知识、Agent、工具、真实流量、证据和报告变成了同一个可运行闭环；我们当前各个模块都搭了不少，但这个闭环还没有同等成熟地贯通。
