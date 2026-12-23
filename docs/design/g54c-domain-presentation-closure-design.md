# G5.4C 领域深度展示收口设计框架

状态：**共享展示框架与逐域小设计卡已落地，G5.4C 已按本框架完成实现、真实 API/浏览器验收与 clean gate（VERIFIED，2026-12-23）**。
R5.0 要求以真实能力结果设计展示，最终收口证据见 `docs/audit/g54c-domain-presentation-closure-audit.md`。
本文件把共享边界、逐域设计输入、状态矩阵和验收门固定下来，避免后续漏域或退回孤立前端页面。

## 1. 目标与边界

G5.4C 在 G5.4A/B 产出真实结果后，把每个承诺能力域从“有 API/通用面板”提高到“专业结果
可读、可下钻、可证伪、可定位限制”的最终展示，同时保持：

- 共享资产/任务/分析/报告工作区；按 typed Perspective/Result kind 注册 renderer，不按领域拆
  工作流，不增加 Kernel/Judge/Evaluator 分支；
- UI 不从文字解析结论、不拼 Finding/Verdict/Evaluator 成功、不伪造指标；
- 数据仍由 `Canonical Result → Project Read Model / ReportBlock → typed API → UI` 供给；
- `skills/`、`knowledge/` 是外部语料；只消费，不修改语料文件来迎合 UI。

## 2. 共享展示层（必须先于各域定制）

| 层 | 责任 | 已有/需复用 |
| --- | --- | --- |
| Perspective registry | 只选择数据切片、覆盖蓝图、默认组织；不启动 workflow | AssetsPage + assessment registry，按 typed perspective 扩展 |
| `ProductResultPanel` | 通用摘要 + structured fields + source/evidence/artifact probe + technical collapse | 复用于 Assets/Reports/Project Tasks/Professional |
| `ReportBlockReader` / `ProofChainViewer` / `EvidenceDrawer` | canonical block、Claim→Evidence→Artifact→Verdict 可追溯阅读与缺失/截断展示 | 直接复用，不为领域复制第二套判定 |
| Operation/Run panels | 统一终态、预算/缓存/上下文、恢复、cleanup/readback、Evaluator 反馈 | 复用 `RuntimeV3RunPanel`、`SustainedOperationPanel`、`ContextInspector` |
| Typed renderer mapping | 将 `result_kind`/`perspective` 映射到共享组件；无特殊映射则用通用 panel | 禁止模块 import 互相分支、禁止按 URL/目标域名特判 |

## 3. 逐域设计卡清单（G5.4C 开工前写完）

每张域级设计卡必须包含 `Model decides / Platform enforces / Business owns / UI reads /
Forbidden`、真实结果样本、字段到 producer/normalizer、默认问题、视觉层级、空/错/截断/缺失矩阵
及浏览器步骤。必须覆盖以下 10 组页面面，并映射回 14 个能力域：

| 设计组 | 能力范围 | 核心专业视图/Inspector | 必须展示的限制/证据 |
| --- | --- | --- | --- |
| Recon / OSINT | Recon、OSINT | DNS/子域/CIDR/ASN/端口/服务/证书/技术栈/公开实体、来源与 first/last seen、关系图/表 | 未分类候选、来源新鲜度、截断/未知覆盖、scope/target 原文 |
| Web / API | Web、API | 端点/参数/认证会话/GraphQL/gRPC/WebSocket 观察、请求响应摘要、Finding/Proof | 响应截断、脱敏、重放边界、审批/readback、未验证结论 |
| Whitebox / Vuln / Repair | Whitebox/Vuln/Repair | 文件/模块/符号/数据流、SARIF/OSV/依赖、patch hunk/前后验证 | 跨语言 taint/AST 缺失、构建/测试边界、修复未验证 |
| Crypto / RE / Pwn | Crypto、RE/Pwn、Pwn Replace/Symbolic/Pwntools | 算法/密钥/证书、二进制/段/反汇编/符号、cyclic/ROP、交互会话记录 | 分析器不可用/依赖缺失、未达深度、bounded output 与 artifact 引用 |
| Forensics / Adversarial | Forensics、Adversarial | 工件/时间线/遥测/核心转储、哈希/大小/截断、遥测覆盖 | 缺失采集、内存/EOI/detectability 未覆盖、只读边界 |
| Host / AD | Host/AD | 主机基线、账号/组/ACL/委派/Kerberos/协议、信任关系与 baseline/readback | 只读/变更边界、WinRM/SMB/Kerberos 不可用原因、清理证据 |
| Cloud / IAM / Exposure | Cloud | 云资源/IAM 策略/网络暴露/IaC/K8s，graph/table 等价面与 export provenance | 只读导出分类、live inventory 缺口、public/unknown 暴露、scope 边界 |
| Supply Chain / SBOM / Build | Supply Chain | package/依赖/SBOM/公告/构建溯源、关系与来源链 | 分类局限、SBOM 截断、漏洞公告匹配置信度、未覆盖 Build 资产 |
| Exploitation / E2E / Sustained | Exploitation、E2E、持续作业 | 身份/主机/状态/攻击路径与 Operation 预算、等待、恢复、cleanup/readback | 未验证 pivot、跨 Run 连续性与清理未完成、依赖/环境阻塞 |
| Competition / Benchmark / Evaluator | CTF/Benchmark/评估 | DeliveryContract/Adapter、submission/attempt chain、官方 Evaluator 状态/分数/反馈、flag/proof/报告与 trace | 官方未配置/unreachable/pending/rejected、无假提交按钮、源数据语言标记 |

## 4. 每域小设计卡的固定模板

1. 用户问题：该域结果最终要回答哪 3 个问题；
2. 结果事实：schema、normalizer、producer、coverage/delivery/finding 关系；
3. 页面布局：默认视图、inspector、图/表/时间线/抽屉与响应式断点；
4. 交互：筛选/排序/分页/键盘/焦点/深链/下载，不触发执行或 workflow；
5. 数据语义：observed/negative/unknown/blocked/unavailable/truncated/partial/error/offline；
6. 权限/边界：project scope、RoE、审批、脱敏与可回读证明；
7. 证据：T0 contract、T1 fixture、T2 API、T3 组件、T4 真实样本/浏览器截图；
8. 验收：1440×1000 与 390×844、zh-CN/en-US、0 溢出/裸 key/console error/失败请求。

## 5. 依赖、顺序与 DoR

1. G5.4A/B 产出真实模型/外部平台结果，或对不可得外部平台诚实标记 `unavailable`；
2. 拿到每域至少一份 canonical producer 输出与一份失败/缺失输出；
3. 完成该域小设计卡并确认不新增 workflow/Kernel/UI 业务分支；
4. 先补 shared renderer/typed contract，再实现域级 inspector；
5. 浏览器验收与 clean gate 后更新能力矩阵和 G5.4C 台账。

G5.4C 退出时必须做到：14 域 Capability Ready 与 Presentation Ready 的每项均有证据；没有
无归属 DESIGN TODO；无可用能力被隐藏、无空壳页面充当支持；G5.5A 审计可直接消费本框架与
各域设计卡。
