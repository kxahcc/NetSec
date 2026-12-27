# 能力现状

状态分为：

- **稳定核心**：产品主路径已实现，并有合同、门禁与真实产品面证据；
- **按环境启用**：功能存在，但依赖真实 VMware/SSH/Docker/Playwright/外部服务；缺依赖时明确不可用；
- **部分深度**：可通过通用工具或基础 provider 解决，但专用深度、覆盖率或自动生成仍有限；
- **未实现/规划**：不得在界面或文档中宣称已支持。

权威逐项状态仍是 [统一能力矩阵](../runtime-v3-contracts/28-unified-capability-matrix.md) 和各审计记录。

## 稳定平台核心

| 能力域 | 状态 | 用户可见能力 |
| --- | --- | --- |
| 统一 Agent Runtime | 稳定核心 | Agent 对话、专业模式、Role/Preset、子 Agent、上下文、证据、终态与结算 |
| 项目治理 | 稳定核心 | 项目/授权目标、Scope/RoE、配置快照、Scope 扩展审计、资源/模型策略 |
| 项目材料 | 稳定核心 | 文件/压缩包/Git 材料、私有凭据安全引用、冻结 manifest、失败隔离与重试 |
| WorkSession / Run | 稳定核心 | 多项目、多会话、任务启动、暂停/恢复/取消、预算耗尽后补充并继续同一 Run |
| 模型网关 | 稳定核心 | Provider/模型目录、推理强度、上下文/缓存/价格元数据、全局与任务级预算 |
| 执行环境 | 稳定核心（按环境启用） | 本地、SSH VM、Docker、平台沙箱、Remote MCP、环境 readiness 与工具清单 |
| 统一工具运行时 | 稳定核心 | resident 基础工具、native adapter、外部 CLI、MCP 工具、渐进发现与审批 |
| 证据与报告 | 稳定核心 | Observation/Artifact/Evidence/Claim/Verdict/Finding、ProofChain、项目卷宗与 Run 报告 |
| 持久化与恢复 | 稳定核心 | SQLite 事件流、checkpoint、lease/fencing、重启恢复、审计与 retention |
| Knowledge | 稳定核心（默认 BM25） | 来源/文档/版本、BM25 检索、SQL 图扩展；Hybrid/外部后端按配置启用 |
| 长期记忆 | 稳定核心 | working/session/project/agent 层、单调策略、来源与过期/软删除审计 |
| 单管理员本地认证 | 稳定核心 | 设置 `admin` 密码、Argon2、HttpOnly session、限流与认证审计 |
| Web 控制台 | 稳定核心 | 项目、对话、专业模式、任务、资产/测绘、分析、报告、资源、知识、技能、设置；中英文 |

## 安全能力域

以下状态摘要是当前矩阵的导航，不是替代详细合同：

| 领域 | 当前成熟度摘要 |
| --- | --- |
| Recon | 有界 provider 实现：DNS/TLS/TCP/HTTP、RDAP/ASN、受控 Nmap 基础扫描与关系归一化 |
| Web / API | 有界真实实现：HTTP 会话、Cookie/Browser 隔离、OpenAPI/GraphQL/AsyncAPI/gRPC、WebSocket 观察与门控交换 |
| Cryptography | 有界实现 + 可选 Z3/Sage solver；缺失模块明确 unavailable |
| Reverse / Mobile | 部分深度：文件/符号、r2/Ghidra 摘要、JADX/JAR、PE/Mach-O/APK、gdb 等；完整自动分析仍有边界 |
| Binary / Pwn | 部分深度：格式/安全属性、libc/ROP/Core、持久字节进程与重复可靠性；自动 heap exploit 未实现 |
| Vulnerability Discovery | 部分深度：源码图、构建/测试图、SBOM/SARIF/Semgrep、有界 AFL++；跨文件 taint/fuzz harness 自动生成仍有限 |
| Forensics | 有界实现：文件、SQLite、磁盘/时间线、浏览器/内存等按可用 provider 和依赖 |
| Cloud / IaC | 有界实现：只读云导出、资源与 IAM 关系、IaC/Kubernetes 覆盖；真实云账户 live 依赖操作员配置 |
| Supply Chain / Build | 有界实现：锁文件、SBOM、公告/包关系、构建溯源与项目关系图 |
| Host / AD | 有界实现：主机基线、LDAP/LDIF、身份/委派/SPN、只读协议与关系；真实认证 live 受环境配置限制 |
| OSINT / Intel | 有界实现：实体归一化、证据来源与置信边界；外部源/平台实况需显式配置 |
| CTF / Benchmark | 声明式 Adapter/Evaluator、隔离会话与结果包；能力分数按真实未见集记录，不靠离线 fixture 代替 |

## 运行环境支持

- `kali-full`：本地 Kali 或完整工具环境；
- `container-portable`：可移植容器边界；
- `competition-sandbox`：平台沙箱接口；
- `competition-isolated`：无网络、非 root、独立 workspace 隔离容器；
- `mcp-only`：已批准 MCP 服务边界。

具体 profile、allowed packs 与 provider 由 [环境配置](../reference/capabilities-and-environments.md) 和 `configs/runtime-v3/` 决定。

