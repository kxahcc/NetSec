# G5.4A 多域本地只读能力 Live Sweep 审计

状态：**VERIFIED（本地多域能力补验；不改变 G5.4B / G5.5B 的 TODO/BLOCKED 状态）**。

## 1. 验收边界

本轮使用真实 `deepseek_official / deepseek-flash`，串行验证四个本地授权域：
cryptography、static reverse engineering、SQLite forensics、cloud/IaC configuration review。
所有输入均为项目内上传材料或本地生成的合成 fixture；唯一 target 是
`http://127.0.0.1:9` 占位值，不发起任何网络连接，不使用 Pro 模型，不访问外部靶场、
云账户、官方平台或 OSINT 服务。

每轮运行前将预算收紧为：单 Run 成本 `<= $0.15`、uncached tokens `<= 150,000`、
tool calls `<= 64`，四轮总成本上限 `$0.60`；结束自动恢复全局
`1,000,000 / $1.5 / 2,000`，且确认 `active_global=0`。

四域运行证据来自干净运行时提交
`448e356d64befa7a2024da0f4fff48b304a872ea`（Kali 当时回读
`build_revision=448e356d64be`）；随后只追加审计/路线文档的最终 HEAD 以相同运行时字节重新
打包部署并再次核对 `/health`，不改变本次四域实现与行为。

## 2. 最终四域结果

四轮均 `succeeded / objective_verified`、`passed=true`，总成本 `$0.063449`：

| 域 | Run ID | turns | cost | steady cache | evidence | findings | final report | 关键结果 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| cryptography | `v3-d4b0daaea4f049b280f57ab9ee4b8862` | 9 | `$0.011627` | `0.945868` | 7 | 1 | 3355 chars | `LAB_MARKER_CRYPTO_OK` |
| reverse | `v3-0a44e2474d4b4beb88a99c16becfc2a1` | 12 | `$0.018170` | `0.919680` | 10 | 1 | 5091 chars | `LAB_MARKER_REVERSE_OK` |
| forensics | `v3-707a9ef021f84ff1841f8021ec689b44` | 12 | `$0.014791` | `0.926858` | 10 | 1 | 5073 chars | `LAB_MARKER_FORENSICS_OK` |
| IaC / cloud config | `v3-008fc96938c44f6f83ac624ce7197650` | 13 | `$0.018861` | `0.932428` | 10 | 1 | 6829 chars | `Dockerfile`、`hostNetwork`、`public-read` |

四轮同时满足：Flash 身份、成本在 cap 内、`contract_failure_count=0`、
`duplicate_action_count=0`、报告 final 且包含目标结果、evidence/artifact/capability results
非空、steady-state cache `>= 0.90`、context samples 完整、stable prefix 无变化、memory scope
clean、cleanup verified。证据保存在被 gitignore 的 `output/acceptance/`。

## 3. 失败先行暴露并关闭的真实缺口

1. **Judge 拒绝后证据窗口被错误关闭**：早期实现把任意 verdict 都视为 claim window
   边界，导致被拒 claim 的纠正无法复用先前证据。现在只有 accepted verdict 关闭窗口。
   修复提交 `9ab5c06e0`，单测覆盖 rejected verdict 后继续引用原证据。

2. **未知 SQLite 表被当作能力契约错误**：模型探索不存在的表时旧实现抛
   `invalid_argument`。现在返回结构化 `table_found=false`、请求表和可用表列表，保留
   schema/sample/quick_check，符合只读探索语义。修复提交 `52b063ca5`。

3. **运行时参数边界未进入模型可见 schema**：`forensics.sqlite.inspect.limit` 在 handler 中
   限制为 `1..100`，但模型可见 schema 没有 `minimum/maximum`，导致模型合法地猜错参数并
   计入契约失败。现已统一暴露 15 组同类有界整数输入，并用测试验证最终原生工具 schema
   保留这些边界。修复提交 `5cd6ec735`。

4. **SQLite 只读专能不够完整**：补齐最小版 `quick_check` 后，模型为了取得
   `integrity_check`、确定行数和完整记录，转向 `python.execute`、`shell.exec` 与
   `sqlite3` CLI；后两者被正确识别为未经验证的副作用，产生 cleanup 债务并耗尽 20-step
   预算。现在 `forensics.sqlite.inspect` 在隔离副本上原生支持：
   - 有界 `PRAGMA integrity_check(1)`；
   - 每表/视图最多扫描 10,000 行的确定 `row_count` 与 `row_count_truncated`；
   - 正确传播总 `truncated`、limits 与 schema，保持原数据库只读。
   同时将“常规 SQLite 取证优先使用专用只读能力，泛化进程只用于无专用能力覆盖的任务”
   写入 forensics role/skill guidance。修复提交 `2a7ffa8a6`。

5. **执行预算缺少收口余量提醒**：原上下文只有 `remaining_steps` 与最后 5 步提示，没有
   成本/token/tool-call 的预警与 finalization reserve。现从 `current_state` 动态提示：
   约 75% 使用量时预警，约 5% reserve 及步数末段时要求停止可选探索并收束到
   claim/verification/finish。提醒不进入 stable system prefix 或历史重写，因此不破坏
   prompt cache 前缀。提交 `a2d00456b`，并在 `448e356d6` 将投影组装移入
   `execution_budget.py`，确保 `kernel.py` 保持架构守卫生效的 3500 行上限。

最终 forensics Run 的工具序列只包含 `forensics.sqlite.inspect`（3）、
`forensics.inspect`（1）和 `artifact.read`（6）；没有 raw shell/python/process，
没有重复动作与未清理 mutation。最终短 Run 未进入预算压力区间，因此 reminder 的实时
触发由确定性 Kernel 集成测试验证；后续压力车道属于下一轮 live campaign 的独立项。

## 4. 干净门禁与部署

在最终干净提交 `448e356d64befa7a2024da0f4fff48b304a872ea` 上完整
`release_regression_gate.py` 通过：

- unit：`1416 passed, 2 skipped`
- guard：`42 passed`
- Runtime V3 R1 gate：`328 passed`
- frontend：typecheck、build、bundle budget 通过
- `failures: []`、`dirty: false`、`passed: true`

包经 manifest/SBOM/required-path/shell syntax 校验后部署到 Kali，`/health=ok` 且
`build_revision=448e356d64be`。运行结束后预算恢复为
`1,000,000 / $1.5 / 2,000`，`active_global=0`。

## 5. 诚实边界

- 本审计只证明上述四个本地授权域的 Runtime V3 能力、预算、证据、报告与终态链通过。
- 不代表 G5.4B 外部官方 Evaluator、真实云账户、外部 OSINT/MCP 凭据与实际 CLI live 已通过；
  这些仍为 **TODO/BLOCKED**，因此 G5.5B 发布冻结仍为 **TODO**。
- 不把本地 fixture、单次模型输出或软件声明的成功标识冒充外部权威验收。
