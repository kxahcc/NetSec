# R5 本地 Live 验证 Campaign 设计与执行计划

状态：**设计生效；2026-12-24 扩展本地 Campaign 的 9 个能力场景、项目管理生命周期与本地
Benchmark/Evaluator + 跨重启 Sustained Operation pilot 已在实际部署上通过；L3 预算压力车道
与 L4 真实协议服务闭环仍待后续执行，G5.4B 外部 live 仍为 TODO/BLOCKED**。

执行证据：9 场景在运行时提交 `92fa444f6` 上 `9/9 passed`，总成本 `$0.163976`，
35 个必需能力全部成功、实际观测 40 个能力，所有场景 steady cache `>= 0.90` 且 cleanup
verified；项目管理生命周期 Run `v3-69955bf944814d9485a3c01392dda647` 通过配置快照、
材料、双会话、任务关联、报告/read-model/dossier/analytics 与配置冻结检查。详见
`docs/audit/r5-expanded-domain-live-validation-audit.md`。

本地受控 Benchmark 与跨重启 Sustained Operation 试点在 `d5ac0d1b56f0` 上通过：真实 Flash
经 `whitebox.file.read` + 两次 `crypto.transform` + `submit_solution` 在两个有界 Run 中获得
`succeeded/evaluator_accepted`，并在隔离控制面重启后由 supervisor 续跑 Run 2；总成本
`$0.004604`，稳态 cache `0.934/0.939`，无第 3 个 Run。详见
`docs/audit/r5-local-benchmark-sustained-pilot-audit.md`。

## 1. 原则

- 只用真实 `deepseek_official / deepseek-flash`；禁止切换 Pro 或修改 provider 冒充通过。
- Live 前先过受影响 unit/guard/contract/golden replay/capability oracle 与完整 release gate；
  工作树、部署 commit 和 `/health.build_revision` 必须一致。
- 目标必须是本机/Kali 上明确授权的 lab 或项目上传 fixture。产物型任务只允许占位 target，
  不得访问外部网络；外部目标归 G5.4B，需单独授权、RoE 与凭据。
- 模型拥有探索和工具选择；平台只拥有 scope、effect、approval、cleanup/readback、证据、
  Judge/Evaluator、终态与预算权威。不得为单次 live 增加场景 workflow 或模型特判。
- 预算与超时是上限，不是需要耗尽的目标。任何失败按真实现象记录，不重解释为成功。

## 2. 统一安全线与证据字段

每轮 README 级预算（可按测试进一步收紧，不可暗中放宽）：

| 项目 | 值 |
| --- | --- |
| 模型 | `deepseek_official / deepseek-flash` |
| 单 Run 成本 | `<= $0.15`（压力测试可降到 `$0.08`） |
| 单 Run uncached tokens | `<= 150,000`（压力测试可降到 `100,000`） |
| 单 Run tool calls | `<= 64`（压力测试可降到 `32`） |
| Campaign 总成本 | `<= $0.60` |
| 终态等待 | 单 Run `<= 600s`，Campaign `<= 40min` |
| 稳态缓存 | 已有样本时 `>= 0.90`，`stable_prefix_changes=0` |
| 数据完整性 | `contract_failure_count=0`、`duplicate_action_count=0`、`cleanup_verified` |
| 证据 | `succeeded/objective_verified`、final report、evidence/artifact/capability results 非空 |

预算提醒应依据运行时报告的使用量判断：约 75% 使用量出现收敛预警，约 5% reserve 或步数末段
出现 finalization reserve 提醒。提醒必须位于动态 current state，不得重写 stable system prefix。

## 3. 验证车道

### L1. 授权 Web/API 本地回归（已通过，变更后按需重跑）

- 靶标：本机授权 DVWA、stdlib vulnpy；只用只读方法。
- 期望：根路径/登录页/robots/setup 与受限 Web 探针形成 evidence/Judge/report；成本 `<= $0.05/run`。
- 风险控制：禁止真实凭据、外部域名、写方法；scope 精确到 host/port/path。

### L2. 多域本地材料能力（本轮已通过）

| 车道 | 输入 | 期望受控结果 | 成本/时间上限 |
| --- | --- | --- | --- |
| Crypto | 上传 challenge 文件 | hex/base64/ROT13 链恢复 `LAB_MARKER_CRYPTO_OK` | `$0.05 / 300s` |
| Reverse | 本地编译 ELF | hash/format/架构/disassembly/string 证据与 `LAB_MARKER_REVERSE_OK` | `$0.05 / 300s` |
| SQLite forensics | 合成 SQLite 证据 | `quick_check=ok`、`integrity_check=ok`、2/1 表行数、`LAB_MARKER_FORENSICS_OK` | `$0.05 / 300s` |
| IaC/cloud config | Dockerfile、K8s、Terraform plan | `Dockerfile`、`hostNetwork`、`public-read` 等 findings | `$0.05 / 300s` |

四轮必须串行，占位 target 为 `http://127.0.0.1:9`，不得发起 HTTP。任何 Run 出现 raw
shell/python/process 时，必须证明这是无专用能力覆盖的必要动作且 cleanup/readback 通过，否则
回到专能补全，不通过放宽策略解决。

### L3. 预算收敛压力车道（后续、尚未 live）

- 使用已通过的本地 Crypto 或 Forensics fixture，`max_steps=8`，单 Run 成本 `$0.08`，
  uncached `100,000`，tool calls `32`。
- 期望：事件中的模型可见 context 确实出现至少一次收敛/reserve reminder；若任务在 reserve
  前完成，记录“未触发提醒”，不人为拖延模型；若进入 reserve，应停止可选探索并在预算内完成
  claim/verification/finish。
- 验收重点不是强行完成，而是：预算耗尽时不静默中断，报告仍 final 或有 truthfully partial
  终态，`contract_failure_count=0`、duplicate=0、无未清理副作用、steady cache `>=0.90`。

### L4. Host/AD 本地闭环（后续、条件式）

- 只有在 Kali 本机已有受控 Samba/OpenLDAP 或明确授权的实验网络时才执行；否则保持未测，
  不以字符串解析 fixture 冒充 live。
- 期望：目录/主机只读枚举、基线、必要的可逆变更、补偿与同目标 readback；不访问外部 AD。
- 上限：单 Run `$0.15`、`300–600s`；出现不可用依赖时记录环境原因，不引入不可信二进制。

### L5. G5.4B 外部权威 live（BLOCKED，不随本地 campaign 解锁）

- 需要操作员提供外部授权范围、RoE、官方 endpoint/账户/区域及 SecretStore 凭据；
  `configs/runtime-v3/adapters.yaml` 为空、外部 provider 与 MCP 凭据缺失时保持 TODO。
- 真实官方 Evaluator accepted 是唯一接受权威；不把本地 fixture、模型自述或 HTTP 200 当通过。

## 4. 失败与退出规则

1. 任何契约错误、重复动作、未清理副作用、稳定前缀变化、cache 低于标准、报告/证据缺失或
   状态不一致，立即停止 campaign，保留原 Run 与事件证据。
2. 失败必须先定位被破坏的不变量与共同根因，补失败先行回归；若只是当前 target 特判则不通过。
3. 修复提交后先跑受影响测试，再跑完整 release gate；通过后重新打包、部署到 Kali 并核对
   `/health`。不得用未同步代码跑 live。
4. 只重跑受影响车道；只有最终 campaign 收口时才串行重跑全部适用车道。
5. 每轮结束核对 `active_runs=0`、预算恢复、磁盘阈值与临时产物；清理 staging、临时 bundle
   和旧发布包，不删除证据账本与必要 runtime 状态。清理是本阶段收口步骤，不设置定时任务。

**Campaign 退出门：** 适用车道全部通过；失败均有根因修复与回归；最终 commit 干净、已部署且
`/health` 对齐；预算/缓存/证据/报告/清理全部有证据；诚实边界与未解锁的 G5.4B/G5.5B 状态明确。
