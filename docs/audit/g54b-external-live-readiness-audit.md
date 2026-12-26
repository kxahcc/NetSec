# G5.4B 外部 live 验收与 Adapter 就绪审计

状态：**TODO / BLOCKED（外部授权与真实凭据未提供；未执行外部 live）**。  
审计日期：2026-12-24（Asia/Shanghai）。  
对应设计卡：`docs/design/g54b-external-live-acceptance-design.md`  
最新 Adapter 凭据就绪实现提交：`301d43b95`。

## 1. 本轮完成的离线就绪工作

### 1.1 Evaluator 凭据引用与脱敏

- `SubmissionContract.headers`、`EvaluatorOracleContract.headers` 以及 operator-authored 的
  `body_template`/`raw_body` 支持 `${ENV:NAME}` 占位，在每次 Evaluator 调用时从进程环境解析；
  配置、事件、artifact、反馈和报告中只保留变量名，不落真实密钥。
- 缺失或空环境变量在发出任何 HTTP 请求前 fail-closed，返回
  `unreachable / required evaluator credential environment variable is missing: NAME`。
- 占位符解析仅针对 operator 配置模板，**不会**解析模型 solution 中的 `${ENV:...}`，
  避免模型通过提交内容诱导凭据外发。
- 新增回归覆盖：正确解析提交 header/body；模型 solution 不被展开；缺失 env 时 HTTP 调用次数为 0。
  受影响测试 `31 passed`（`test_runtime_v3_task_adapters.py`、`test_runtime_v3_adapter_config.py`、
  `test_runtime_v3_competition_harness.py`）。

### 1.2 官方 Adapter 机制就绪

- `runtime_v3_adapters.py` 从 `configs/runtime-v3/adapters.yaml` 声明式加载 `TaskAdapterSpec`；
  `AdapterEvaluator` 对 submission/oracle URL 做 evaluator scope 检查，强制 evaluator 为唯一接受权威；
  `accepted/pending/rejected/unknown/unreachable`、超时与响应体状态词汇均已有离线合同测试。
- `configs/runtime-v3/adapters.yaml` 当前内容为 `adapters: []`：**没有任何真实官方平台 Adapter
  配置**，因此 G5.4B 的真实官方平台 live 尚不可执行。

## 2. 当前外部就绪真值（只读回读，不含任何密钥值）

### 2.1 凭据提供方

`GET /credential-providers` 回读：

| Provider | configured | state | 说明 |
| --- | --- | --- | --- |
| `nvd` | false | `degraded` | 无 `NVD_API_KEY`；公开限速可用 |
| `github` | false | `blocked` | 缺 `GITHUB_TOKEN` |
| `shodan` | false | `blocked` | 缺 `SHODAN_API_KEY` |
| `virustotal` | false | `blocked` | 缺 `VT_API_KEY` |
| `securitytrails` | false | `blocked` | 缺 `ST_API_KEY` |
| `censys` | false | `blocked` | 缺 `CENSYS_API_ID`/`CENSYS_API_SECRET` |
| `vulncheck` | false | `blocked` | 缺 `VULNCHECK_API_KEY` |
| `vulners` | false | `blocked` | 缺 `VULNERS_API_KEY` |
| `attackerkb` | false | `blocked` | 缺 `ATTACKERKB_API_KEY` |

公共源（CISA KEV、EPSS、OSV、CWE、CVE 公开检索、ExploitDB、public OSINT）与本地工具
（Kali 的 nmap/sqlmap/nuclei/ffuf 等）存在；公共源不能替代操作员授权的外部目标验收。

### 2.2 外部 MCP 连接器

`GET /mcp-connectors` 回读：3 个连接器 `cve`、`github-security`、`osint` 均
enabled/approved/configured，可用工具 schema 117 个；但 required credential 缺失：

- `cve` / `github-security`：缺 `GITHUB_TOKEN`；
- `osint`：缺 `SHODAN_API_KEY`；
- `cve` 的 `NVD_API_KEY` 仍为可选缺失（degraded）。

按统一的工具级判据，当前 117 个外部 MCP 工具真实状态为：41 个 ready、12 个 degraded、
64 个 blocked（缺少必需凭据）。117 是工具目录规模，不是可调用数量；blocked 工具不会进入
模型可用工具目录，degraded 工具保留可用但明确提示覆盖降级。

### 2.3 云与重型 CLI

Kali 回读（`command -v`）：

- 已安装：`docker`、`nmap`、`sqlmap`、`nuclei`、`ffuf`、`r2`、`sqlite3`、`tshark`，
  以及云 CLI `aws`、`az`、`gcloud`、`kubectl`；
- 缺失：`semgrep`、`osv-scanner`、`afl-fuzz`、`gdb`、`ghidra`、`jadx`、`volatility3`。

因此本轮不执行云 live 的原因不是缺少 CLI，而是没有云账户只读凭据、角色和目标范围。
缺少的重型工具属于能力矩阵已登记的环境/能力深度边界；如后续安装，仍须先检查根盘/临时
目录余量、记录来源/版本/体积/卸载方式，并在 Agent 主循环外完成。

## 3. 未执行的真实外部 live 清单

以下内容**没有执行**，也不得由 fixture、本地 mock 或离线 replay 冒充：

1. 官方平台/官方 Evaluator 的真实提交、pending/rejected/accepted 反馈与 truthful terminal；
2. 云账户的只读 inventory/IAM/资源关系与报告；
3. 授权外部域名/组织/资产的 OSINT/威胁情报源与 MCP 外部工具调用；
4. 任意未授权的第三方目标访问。

## 4. 需要操作员提供的输入

在 G5.4B 可以继续到真实 live 之前，至少需要：

1. **外部授权/RoE**：允许的目标平台/域名/组织/账户、允许的方法与时间窗口，以及授权依据；
2. **官方 Evaluator/平台合同**：adapter_id、submission/oracle URL、method/body 编码、响应状态与字段路径、
   evaluator scope；真实 token 只保存到 Settings > Secrets 或 Kali 受控环境变量，并把变量名告知配置；
3. **云只读范围（如纳入本轮）**：云厂商、账户/订阅、区域/资源范围、只读角色或凭据名称；同意按
   R5.0 空间策略安装必要 CLI；
4. **OSINT/情报源凭据**：按需要配置 `GITHUB_TOKEN`、`SHODAN_API_KEY`、`NVD_API_KEY` 等，并给出授权查询对象；
5. **网络出口确认**：允许控制面/Evaluator 访问指定外部 endpoint 的网络窗口。

## 5. 结论

G5.4B 的离线 Adapter/凭据脱敏就绪已推进，且本审计不把任何未执行的 live 写成通过。
由于官方 Adapter 为空、外部 MCP/情报源/云凭据仍为 blocked 或缺失，且没有操作员外部授权/RoE，
**G5.4B 保持 TODO/BLOCKED**；**G5.5B（发布冻结）依赖 G5.4B，继续保持 TODO**。
