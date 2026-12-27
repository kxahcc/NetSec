# W4 严格 Unseen、外部 Live 与发布冻结设计卡

状态：**当前有效设计**。实现状态、提交、门禁计数、Kali 回读和阻塞证据只记录在
`docs/design/r0-implementation-roadmap.md`、`docs/audit/runtime-v3-closure-ledger.md`
及其链接的审计文件中。

## 1. 定位

W4 是 W0–W3 之后的最终收口波，不是新的平行路线。它包含两个有先后依赖的门：

```text
W3 clean baseline
  -> 外部授权与严格 unseen 输入冻结
  -> W4 外部 live / unseen gate（对应 G5.4B）
  -> W4 release freeze gate（对应 G5.5B）
```

`G5.5B` 明确依赖 `G5.4B` 与 `G5.5A`。外部输入未提供时，W4 可以完成入口审计、设计冻结和
内部发布资产检查，但不得执行或宣称外部 live、严格 unseen 或发布冻结通过。

## 2. W4 入口条件

进入 W4 必须同时满足：

- W3 已在 clean code commit 上通过完整 release gate、guard、R1 gate、frontend
  typecheck/build，并同步到 Kali、完成 `/health`、tool inventory 与 readiness 回读；
- 仓库与 Kali worktree clean，临时生成物清理完成，durable
  `runtime/{config,secrets,state}` 与 `artifacts/` 保持完整；
- 外部授权、官方 Adapter/Evaluator、云/OSINT 凭据与严格 unseen 目标输入已由操作员提供，
  或对缺失项形成可审计的 `blocked` 记录；
- 不存在无 owner 的 TODO、放宽的 guard、被删除的 oracle 或无法解释的 capability baseline
  退化。

## 3. 严格 Unseen 与外部 Live 门（对应 G5.4B）

### 3.1 必须由操作员冻结的输入

1. **授权与 RoE**：允许访问的平台、域名、组织、账户或靶场，允许的方法、时间窗口和授权依据；
2. **严格 unseen 任务**：至少覆盖本次承诺的 Web/API、仓库/源码、Crypto/RE、CTF/Evaluator、
   外部 MCP 或 capability-missing 场景；任何在开发、调参或历史 live 中使用过的目标不得冒充
   unseen；
3. **官方平台/Evaluator 合同**：非敏感 `adapter_id`、submission/oracle endpoint、方法/编码、
   状态映射和 evaluator scope 写入配置；真实 token 只放 SecretStore 或受控环境变量，配置中只写
   `${ENV:NAME}`；
4. **云与 OSINT 范围（如纳入本轮）**：云厂商、账户/订阅、区域、资源范围、只读角色；外部
   情报源所需凭据名称与授权查询对象；
5. **网络窗口**：控制面访问外部 endpoint 的授权时间与出口边界。

### 3.2 执行规则

- 先完成 affected unit/guard/contract/golden-fault/capability regression 与 holdout 门，再发
  真实外部请求；live 不能作为集成调试器。
- unseen 清单在运行前生成并绑定任务 ID、目标、授权范围、Adapter/capability manifest 摘要、
  真实模型身份、预算和期望评估方式；运行中不得修改代码或依赖。
- 官方 Evaluator/平台反馈是 accepted 的唯一权威；`pending/rejected/unknown/unreachable` 必须
  truthfully terminal，不能由模型自述或本地 fixture 替代。
- 每次外部 live 记录真实模型、端到端运行 ID、证据/artifact、提交 attempt、官方反馈、成本/
  缓存、清理/readback 与不可用原因；密钥不得进入 Git、event、report 或 UI。
- 新目标只允许通过 adapter、capability pack、Role/Skill、preset、provider 或 fixture 扩展。
  若必须修改 Kernel、Judge/Evaluator 权威、settlement 或前端业务分支，立即停止并回到根因修复。

### 3.3 外部扩展边界（操作员已接受）

官方平台、云账户、OSINT/情报源与外部 MCP 连接器属于可选高级扩展能力；普通本地
竞赛/Benchmark/授权靶场不依赖这些外部服务。核心发布的 G5.4B 门只需要：

- Adapter schema、Evaluator 状态映射、凭据占位符解析/脱敏、缺凭据 fail-closed、MCP 工具
  可用性投影通过离线 mock/fixture 合同测试；
- 没有外部配置时，相关能力在 UI、tool inventory 与 readiness 中诚实显示
  `blocked`/`unavailable`，不暴露假调用、不进行外部请求；
- 操作员明确接受“真实官方平台/云/OSINT live 不在本次核心发布范围”，并在审计账本记录边界。

以下情况只阻塞对应外部集成，不阻塞核心竞赛/本地靶场发布：官方 `adapters.yaml` 没有真实
Adapter；外部凭据未保存；云只读范围或 OSINT 授权未提供；网络窗口未授权。若后续配置并宣称
启用某个外部集成，则该集成必须完成真实外部 live 才能标记为 VERIFIED；mock 不能证明外部权威。

以下任一情况仍直接阻塞 W4 发布冻结：

- 离线 mock/fixture 合同门或核心 unit/guard/contract/holdout 门失败；
- 无配置的外部能力被伪装成 available 或产生未授权外部请求；
- 操作员没有明确接受外部 live 边界，却要求把外部 live 计入本次发布完成度；
- 核心任务的严格 unseen 证据缺失，且没有操作员明确接受的范围边界。

公开源和本地靶场可以证明产品离线链路，但不能解除上述真实外部权威阻塞。

## 4. 发布冻结门（对应 G5.5B）

只有在外部 live/unseen gate 通过后，才能执行发布冻结。冻结对象是一个 clean commit；冻结后不得
继续加入新功能，只允许修复阻断发布的缺陷并重新执行受影响门与 frozen artifacts 更新。

### 4.1 冻结检查

- 本地与 Kali HEAD 一致，worktree clean；不存在旧进程、冲突端口、脏数据库、残留隔离目录或
  未同步远端提交；
- 执行并绑定同一 commit 的：
  - `python tests/gates/runtime_v3_fast_gate.py --full`；
  - `python tests/gates/holdout_gate.py`；
  - `python tests/gates/release_regression_gate.py`；
  - 其余 R5/G5 阶段门禁与 capability/architecture closure 门禁；
- 8 个独立发行单元 wheel 构建与依赖方向检查通过；
- portable bundle 构建保持确定性、大小预算与 manifest 校验通过；
- 生成并校验 CycloneDX SBOM、应用依赖与部署包 `NETSEC_PACKAGE_MANIFEST.json`；manifest 绑定
  source commit、artifact hash、构建时间、Python/Node/系统依赖和测试门禁摘要；
- 部署、升级、备份、恢复与回滚指南与当前布局一致；升级不得覆盖
  `runtime/{config,secrets,state}`、`artifacts/` 和 `knowledge/objects/`；
- Kali 同步到最终冻结点，按部署路径重启控制面并回读 `/health`、`/tool-inventory`、
  readiness、Knowledge source 数、应用静态页和关键 API：
  - `build_revision` 必须等于最终 commit；
  - 状态必须如实显示 `available/unverified/unavailable`，不得补成假就绪；
- 执行本机与 Kali 临时产物清理、磁盘阈值巡检和最终无遗留审计；无法删除的 ACL 残余必须登记，
  不得静默忽略；
- 最终报告明确区分：离线 fixture/replay、真实 API/浏览器、真实模型 live、官方外部反馈和未执行
  的 blocked 项。

### 4.2 发布门失败条件

- 任一 clean gate、holdout、capability floor/recall、cleanup、缓存水位或前端合同失败；
- 外部 live/unseen 未执行或未获得真实外部权威；
- SBOM/manifest、wheel、portable bundle 与冻结点源码不一致；
- 新增领域需要修改 Kernel、Judge、settlement、命令解析或前端业务分支；
- 存在未归属的 TODO/PARTIAL、文档与实现漂移、脏工作树或未清理阶段临时产物。

## 5. W4 结论规则

W4 只有在离线/mock 合同门、内外部范围边界记录、发布冻结门和全部最终回读同时具备真实证据后
才可标记 `VERIFIED`。外部 live 未执行时，最终报告必须逐项写明“未验、操作员接受为可选扩展”，
不得把它描述成外部系统已真实验证；G5.5B 发布冻结仍不得跳过 clean gate、资产构建、Kali 回读
与清理。
