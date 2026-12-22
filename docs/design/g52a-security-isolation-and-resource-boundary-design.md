# G5.2A 安全、隔离、记忆、秘密与资源边界审计与负例设计卡

状态：设计卡冻结，进入实现与验证。  
上游：`docs/design/r5.0-final-maturation-and-release-design.md`、
`docs/runtime-v3-contracts/04-capability-and-environment.md`、
`docs/runtime-v3-contracts/06-context-memory-and-trust.md`、
`docs/runtime-v3-contracts/08-testing-and-release-gates.md`。

## 1. 目标与边界

G5.2A 验证平台的安全边界是否在真实执行链上闭合，而不是仅验证单个 helper：

```text
Project Scope / RoE
  -> PolicyEngine + LiveContextPolicy + ApprovalGate
  -> ToolRuntime / provider
  -> Observation / Evidence / artifact
  -> Event / checkpoint / transcript / report / API projection
```

控制面是六个相互约束的边界组：

1. **Scope / RoE**：网络、workspace、resource scope；无 scheme 目标、CIDR、通配域、
   IPv6、重定向/Host/凭据和 denied pattern；
2. **Authorization / Approval**：高风险与 mutation 的冻结策略、过期、恢复、审批哈希；
3. **Memory isolation**：四层记忆、项目/会话/AgentInstance 隔离、竞赛默认关闭、
   秘密/flag/原始 submission 不落库；
4. **Secret / credential handling**：owner scope 隔离、加密存储、轮换、MCP/credential
   状态不泄漏明文；
5. **Artifact / object / material isolation**：内容寻址完整性、artifact identity、跨 Run
   不可读、项目材料不可由 Agent 回写、symlink/path/special-file fail-closed；
6. **Resource / project policy**：项目 policy 只能收窄全局资源，环境和 Run 不能越权扩权，
   资源准入读取真实 headroom 且缺测不伪装为可用。

本阶段不新增领域 workflow，不为当前目标写特判。安全修复必须落在统一 Runtime/Control
Plane 边界，并有独立的 fail-first 负例。

## 2. DoR 审计发现

现有 R1–R4 已有大量单点测试，但 G5.2A 必须把以下真实缺口先修正，不能以“已有相邻测试”
掩盖跨模块泄漏：

### 2.1 Scope 目标解析缺口

`runtime_v3_project_scope.classify_scope_roots` 当前把无 scheme 的
`example.test:8443/api` 误判为 CIDR，把裸 IPv6 经 `normalize_domain` 截断，并且不接受
显式通配域；这会导致合法 scope 被拒绝或授权值被错误归一化。同时 URL userinfo 与敏感
query 不能原样进入 scope snapshot/evidence target。

修复要求：

- 接受并保持无 scheme `host:port/path`、`host:port`、`host/path`，不补 scheme、不丢端口、
  不扩成 apex/wildcard；
- 正确规范裸 IPv6 与 bracketed IPv6 endpoint；
- 接受并在 `ScopeEnvelope` 中保留显式 `*.domain` 语义；
- 拒绝 URL 内嵌 username/password；
- canonical target 保留无害 query，敏感 query key/value 统一替换为 `[REDACTED]`。

### 2.2 SecretStore owner 碰撞

`owner_path` 把非字母数字 owner 字符替换成 `_`，导致 `a/b` 与 `a_b` 共享同一加密文档；
`list_owners` 还会把被替换后的文件名当作 owner，破坏轮换和隔离。

修复要求：

- 对可安全表示的简单 owner 保持兼容路径 `encrypted.<owner>.json`；
- 其他 owner 使用带固定前缀的 SHA-256 文件名，并在文档内保存原始 owner；
- 读取时若文档 owner 与请求 owner 不一致，fail-closed；
- `list_owners` 只返回能精确映射回原路径的 owner，轮换覆盖全部 owner；
- 文档写入使用同目录临时文件、fsync + atomic replace，并保持私有权限。

### 2.3 项目材料 symlink 边界

Git/材料快照扫描当前允许“目标仍位于源材料树内”的 symlink，并在 seed 时用
`copytree(symlinks=True)` 原样复制；绝对 symlink 可把运行工作区链接回项目材料真值目录，
使 Agent 可能越界读取或回写项目输入。

修复要求：

- 项目材料扫描统一拒绝任何 symbolic link 与 special file；
- Git clone 导入、运行 workspace seed 与普通上传采用同一 fail-closed 规则；
- 复制前完成边界扫描，失败时不产生可用的 workspace 输入；
- 不依赖操作系统是否允许创建 symlink 的测试跳过条件，使用确定性边界测试。

### 2.4 持久化 action/observation 秘密

AgentKernel 当前把 `AgentAction.model_dump()` 原样写入 `MODEL_DECISION`、transcript、
pending checkpoint 和 `ACTION_ACCEPTED`，password、Authorization、Cookie、`solution`
等模型输入可能进入 SQLite 事件真值与浏览器 timeline。

修复要求：

- action 执行与 action hash 仍使用原对象，不改变授权/幂等语义；
- 所有持久化副本经过统一 action redaction：敏感 key、Bearer/Basic、URL 凭据、未获
  official accepted 的 solution/answer/flag/submission 字段均替换为 `[REDACTED]`；
- 只有 official evaluator accepted 后的 authoritative delivery answer 可以作为最终结果
  投影，不能把未接受/被拒绝/待定 submission 原文写入事件或浏览器 readback；
- observation/evidence/artifact/approval 的持久化副本同样经过 bounded redaction；
- `AgentKernel` 的 transcript、checkpoint pending action、event payload 与 ViewModel/Report
  防御投影使用同一规则；
- 恢复后 pending action 不重放，且 redaction 不改变“恢复必须重新 readback”的语义。

### 2.5 Artifact 身份完整性

ArtifactStore 内容摘要校验已存在，但还需拒绝 non-canonical `artifact_id`、symlink 路径，
并让 Run artifact content 下载走同一内容寻址校验，而不是直接读取路径。

## 3. 六组边界验收矩阵

统一 manifest `tests/fixtures/runtime-v3/g52a-security-boundaries.json` 必须绑定以下六组，
每组同时有正向 enforcement tests 与负向 fail-closed tests：

| Control group | 正向证据 | 负向证据 |
| --- | --- | --- |
| `scope_and_roe` | network/workspace/resource 合法目标、RoE allow/deny、无 scheme 与 IPv6、wildcard | 端口/path/suffix/apex/CIDR 越界、URL userinfo、denied pattern、方法/时间/auth/raw 拒绝 |
| `approval_and_authorization` | durable request/decision/resume、policy preauth、expired restore | pending/expired 不执行 handler、scope/action 不匹配拒绝、扩权 metadata 拒绝 |
| `memory_isolation_and_redaction` | four layers、project/session/instance scope、delete/expiry/audit | cross-project、competition default、parent private、secret/flag/submission 不落库 |
| `secret_and_credential_handling` | encrypted store、rotate、MCP credential status | owner collision/unauthorized scope、plaintext API/catalog 泄漏、未知 credential 不冒充 ready |
| `artifact_object_material_isolation` | content-addressed read、project material manifest | tamper、non-canonical ID、symlink、path traversal、anonymous/other-owner access |
| `resource_and_project_policy` | real headroom admission、project allowlist、environment intersection | unknown/widen/outside policy、resource pressure/unavailable、quota/global trigger block |

## 4. 交付物

1. `tests/fixtures/runtime-v3/g52a-security-boundaries.json`；
2. `tests/gates/runtime_v3_g52a_gate.py` 与 gate fail-closed 单测；
3. `tests/unit/test_runtime_v3_r5_g52a_security_boundaries.py`：跨六组的真实边界负例；
4. `tests/unit/test_runtime_v3_project_scope_normalization.py`：scope canonicalization 与
   越界矩阵；
5. `tests/unit/test_runtime_v3_persisted_redaction.py`：事件/transcript/checkpoint/report
   不保留秘密；
6. 更新 `test_secret_owner_scope.py`、project material/artifact security 测试；
7. `docs/audit/g52a-security-boundary-audit.md`、路线图与 closure ledger。

## 5. 退出条件（DoD）

- 六个 control group 的 golden 与 negative 节点全部在 clean commit 上 passed，无
  skip/missing/failed；
- 任一 scope、secret、memory、artifact、material、approval 或 resource 边界越权均产生
  typed denied/blocked/error，不执行下游 handler，不写假成功；
- SQLite 事件/checkpoint/transcript/ViewModel/report/API 的持久化内容不包含测试 secret
  marker；
- 完整 release gate、Kali 同提交 G5.2A 门禁、本机与 Kali 清理均通过；
- 本阶段只证明离线安全边界，不冒充 G5.4 的真实模型/外部平台 live acceptance。
