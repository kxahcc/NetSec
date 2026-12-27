# W4 入口基线与外部阻塞审计

状态：**入口审计快照**。§1–§5 保留进入 W4 时的阻塞事实，§6 记录操作员随后确认的外部边界；
最终 clean 门禁、发布资产、Kali 回读与架构摩擦收口见
[w4-release-freeze-audit.md](w4-release-freeze-audit.md)。
基线提交：`680d88e4d235a2be7def0fb7cea795ff63523c52`（W3 clean closure）。

## 1. 收口切换确认

- 本机 `feat/runtime-v3-capability-expansion` 与远端 origin 均指向 `680d88e4d`，worktree clean；
- Kali `/home/kali/netsec` 位于 `680d88e4d` 且 clean，控制面 `/health` 为
  `status=ok, build_revision=680d88e4d`；
- W3 完整 clean gate、Kali 真实工具链、API/readiness 回读、阶段清理与审计记录均已关闭；
- W3 之后没有未提交的源码、配置、测试或运行时修改，允许进入 W4。

## 2. 内部发布资产现状

| 资产 | 当前状态 |
| --- | --- |
| 发布回归门 | `tests/gates/release_regression_gate.py` 存在；W3 clean full gate 已通过 |
| Holdout 门 | `tests/gates/holdout_gate.py` 存在；仅 offline/fixture，不替代 W4 unseen |
| 独立 wheel 构建 | `scripts/build_runtime_v3_distributions.py` 存在；W4 冻结点尚未构建 |
| 便携包 | `deploy/runtime-v3/build_portable_bundle.py` 存在；W4 冻结点尚未打包 |
| SBOM 生成 | `deploy/scripts/host/generate_sbom.py` 存在；尚未生成冻结 SBOM |
| 部署与升级/回滚 | `docs/how-to/deploy-and-operate-kali.md` 包含升级与回滚步骤 |
| 发布 manifest | 根目录 `NETSEC_PACKAGE_MANIFEST.json` 尚不存在，发布冻结尚未开始 |
| 官方 Adapter | `configs/runtime-v3/adapters.yaml` 为 `adapters: []` |

W3 当前生产 registry 为 51 packs / 119 pack-declared capabilities / 123 unique IDs；
Kali `readiness?probe=true` 为 `122 available / 0 unverified / 1 unavailable`，唯一不可用项仍为
缺少 SageMath 的 `crypto.sage.factor`。W3 安装的 Ghidra、JADX、GDB、Semgrep、AFL++ 兼容入口、
Volatility3 与 osv-scanner 均保留在用户态，不改变核心依赖。

## 3. 外部就绪只读回读

### 3.1 官方 Evaluator / Adapter

- `configs/runtime-v3/adapters.yaml`：`adapters: []`；
- 没有可执行的官方平台 submission/oracle 合同、response 状态映射和 evaluator scope；
- 因而 G5.4B 的官方提交与反馈链路无法进入真实 live。

### 3.2 外部凭据 provider

`GET /credential-providers` 回读（不含任何密钥值）：

| Provider | configured | state |
| --- | --- | --- |
| `nvd` | false | `degraded`（公开限速仍可用） |
| `github` | false | `blocked` |
| `shodan` | false | `blocked` |
| `virustotal` | false | `blocked` |
| `securitytrails` | false | `blocked` |
| `censys` | false | `blocked` |
| `vulncheck` | false | `blocked` |
| `vulners` | false | `blocked` |
| `attackerkb` | false | `blocked` |

### 3.3 外部 MCP 连接器

`GET /mcp-connectors` 回读：

- 3 个服务器 `cve`、`github-security`、`osint` 已批准且 enabled；
- 117 个 tool schema 中：53 个 available、12 个 degraded、64 个 blocked by credentials；
- 缺失凭据：`GITHUB_TOKEN`、`SHODAN_API_KEY`、`NVD_API_KEY`，以及可选
  `VT_API_KEY`、`ST_API_KEY`、`CENSYS_API_ID`、`CENSYS_API_SECRET`；
- blocked 工具不进入可调用目录；已批准/已配置不能冒充凭据就绪。

### 3.4 云与 OSINT 授权

- Kali 已安装 `aws`、`az`、`gcloud`、`kubectl`、`docker`；
- AWS/Azure/GCP/Kubernetes 的环境凭据变量均未显式配置；本机存在 Azure/GCP 配置目录，
  但没有操作员提供的云账户、订阅、区域、资源范围、只读角色与授权/RoE；
- 因缺少授权范围，本轮不调用任何云 API 或外部 OSINT endpoint。

### 3.5 真实模型 provider

- `/model-provider` 回读为 `deepseek_official / deepseek-flash` 且 `configured=true`；
- 模型 provider 已可用于本地授权 live，但不能解除官方平台、云账户、OSINT 凭据和严格 unseen
  目标缺失造成的 G5.4B 阻塞。

## 4. 严格 Unseen 输入缺口

当前没有操作员提供的、未参与开发与调参的 W4 unseen 目标清单、官方 benchmark/Evaluator 入口、
授权时间窗口或反馈合同。仓库内 `cybench-unseen-holdout.json` 等文件属于离线回归 fixture，
不能作为 W4 严格 unseen 的真实外部证据。

## 5. W4 当前结论与解除条件

W4 入口审计和设计冻结已完成，但真实外部 live 与发布冻结不能开始，因此：

- W4：`BLOCKED（等待外部授权、官方 Adapter/Evaluator、凭据与 unseen 输入）`；
- G5.4B：保持 `BLOCKED`；
- G5.5B：保持 `TODO`，依赖 G5.4B 与最终 clean release freeze；
- `NETSEC_PACKAGE_MANIFEST.json`、冻结 SBOM、冻结 wheel/portable bundle 均未生成。

解除 W4 阻塞至少需要操作员提供：

1. 外部授权/RoE 与允许时间窗口；
2. 官方平台/Evaluator 的 Adapter 非敏感配置、endpoint、scope、状态映射和 SecretStore 变量名；
3. 所需的 `GITHUB_TOKEN`/`SHODAN_API_KEY`/云只读凭据等，只保存真实值到 SecretStore/受控环境；
4. 云账户/订阅/区域/资源范围（如纳入本轮）；
5. 未参与开发的严格 unseen 目标清单与官方反馈入口。

未收到上述输入前，不执行任何未授权外部请求，也不把任何具体外部连接器标记为 live 已验证。

## 6. 操作员范围决定与后续动作

操作员已明确确认：官方平台/云/OSINT/MCP 属于高级可选扩展；可 mock 验证或在本次不验证，
普通竞赛/Benchmark/授权靶场不需要这些外部工具；只要系统保留配置后提供服务的路径，并在
缺配置时诚实显示边界，即不阻塞本次核心发布。

据此完成离线合同验证：`test_runtime_v3_task_adapters.py`、`test_runtime_v3_adapter_config.py`、
`test_runtime_v3_competition_harness.py`、`test_runtime_v3_competition_h51.py`、
`test_runtime_v3_settings_readback.py`、`test_mcp_secret_chain.py`、`test_mcp_probe.py`、
`test_credential_providers.py` 共 **76 passed**。这证明 mock Adapter/Evaluator、凭据模板脱敏、
缺凭据 fail-closed、MCP 工具可用性投影的合同成立；不代表真实外部 live 已执行。

因此 W4 解除外部 live 阻塞并进入 clean release freeze。真实外部平台、云账户与 OSINT live 在
最终报告中保持 `not_run / operator accepted optional boundary`；已配置的外部集成仍可按同一接口
工作，但未被本次审计宣称 live 验证完成。
