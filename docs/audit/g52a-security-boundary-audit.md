# G5.2A 安全、隔离、记忆、秘密与资源边界审计（2026-12-22）

状态：**VERIFIED**。  
设计卡：`docs/design/g52a-security-isolation-and-resource-boundary-design.md`。  
实现/测试提交：`c660a003f9d625d509287d40e476d3a1ebc68bd8`。

## 1. 收口结论

G5.2A 已按 R5.0 依赖图收口。六组安全边界均由可执行 manifest、正向 enforcement、
负向 fail-closed 和 clean-commit 门禁绑定：

1. Scope / RoE；
2. Authorization / Approval；
3. Memory isolation / redaction；
4. Secret / credential handling；
5. Artifact / object / material isolation；
6. Resource / project policy。

本阶段没有新增领域 workflow、Task 特判或前端业务分支。生产修改只落在统一安全边界：
scope canonicalizer、SecretStore、项目材料 staging、Kernel/Event 持久化红化、Evidence/
ViewModel/Report 投影和 Artifact identity/integrity 校验。

## 2. 发现并关闭的根因

### 2.1 项目 Scope 规范化缺口

原 `runtime_v3_project_scope.classify_scope_roots` 会把无 scheme 的
`example.test:8443/api` 误判成 CIDR，把裸 IPv6 通过 domain normalizer 截断，也不接受
显式 `*.domain` 根；URL 内嵌凭据和敏感 query 没有统一清洗。

修复后：

- 无 scheme `host:port/path`、`host:port`、`host/path` 保持精确语义，不补 scheme、不丢端口、
  不扩成 apex/wildcard；
- 裸 IPv6、bracketed IPv6 endpoint、CIDR、ASN 与显式 wildcard 正确分类；
- URL userinfo、filesystem path、backslash、parent path reference 和非法端口 fail-closed；
- `ScopeEnvelope` 拒绝 target URL 内嵌 credentials；敏感 query key/Bearer/Basic value 在
  canonical target 中替换为 `[REDACTED]`，无害 query 保持稳定；
- `authorize_product_scope` 返回 canonical/redacted target，避免把原始敏感 query 写入
  product TaskSpec。

### 2.2 SecretStore owner 碰撞

原 `owner_path` 用字符替换生成文件名，导致 `a/b` 与 `a_b` 共享同一文档；`list_owners`
返回替换后的文件名会破坏轮换和 owner isolation。

修复后：

- 简单 owner 保持兼容路径 `encrypted.<owner>.json`；
- 其他 owner 使用 `encrypted.~<sha256>.json`，并在加密文档内保存原始 owner；
- 文档 owner 与请求 scope 不匹配或文档损坏时 fail-closed；
- `list_owners` 只返回能精确映射回原路径的 owner，rotate 覆盖全部 scope；
- 文档使用同目录临时文件、fsync、0600 权限和 atomic replace 写入。

### 2.3 项目材料 symlink 边界

原 Git/材料扫描允许目标位于源材料内部的 symlink，且 seed 使用 `copytree(symlinks=True)`
原样复制。绝对 symlink 可把运行工作区链接回项目材料真值目录，破坏不可变输入边界。

修复后 Git import、普通 directory seed 和扫描统一拒绝任何 symbolic link/special file；
失败发生在复制前，不产生可用 workspace 输入。测试使用确定性 `is_symlink` 边界注入，不依赖
Windows 是否允许创建真实 symlink，也不产生 skip。

### 2.4 持久化 Action / Observation 秘密

AgentKernel 原先把 `AgentAction.model_dump()` 原样写入 `MODEL_DECISION`、ACTION、
transcript 和 pending checkpoint；`invalid`/rejected submission 的原文可能进入 SQLite
事件真值、timeline/API 与报告。

修复后：

- 执行与 action hash 继续使用原对象，不改变授权、幂等和执行语义；
- 新增 `agent/verification/persisted_redaction.py`，统一处理敏感 key、Bearer/Basic、URL 凭据、
  sk/gh/AWS/private-key 形状和未接受 submission 字段；
- `AgentKernel._append_event` 作为唯一持久化入口同时红化 payload 与使用 checkpoint，
  transcript 写入也使用同一红化副本；
- `REPORT_STARTED/REPORT_COMPLETED` 保留原 payload 以维持 report content hash；report
  builder 自身对 objective/finding/evidence/observation/target 做同一安全红化；
- `RUN_FINISHED.answer` 只在 official evaluator accepted 的成功终态保留为交付结果；rejected/
  pending/未接受 submission 不落盘；
- EvidenceLedger、ViewModel 与 Report 对 target/summary 提供防御性投影，避免旧事件或直连
  观察绕过事件红化。

### 2.5 Artifact 身份与路径

ArtifactStore 与 Run artifact download 均检查 canonical `artifact_id = artifact-<digest[:24]>`、
digest 和 SHA-256，拒绝 symlink artifact 路径；下载不再绕过内容寻址完整性校验。

## 3. 六组边界验证矩阵

统一 manifest：`tests/fixtures/runtime-v3/g52a-security-boundaries.json`。70 个 manifest
节点（pytest 参数化展开后 73 个 case）覆盖：

- `scope_and_roe`：network/CIDR/wildcard/schemeless/IPv6、URL credentials、敏感 query、
  denied pattern、method/auth/time/raw 拒绝且不调用 handler；
- `approval_and_authorization`：durable request/decision/resume、preauthorization、
  expiry、restored scope/hash、pending 不执行；
- `memory_isolation_and_redaction`：四层隔离、跨项目/竞赛、父私有记忆、secret/flag/
  submission 不落库、删除/过期/审计；
- `secret_and_credential_handling`：owner 隔离/碰撞/损坏、rotation、MCP credential 状态、
  persisted redaction 与未知 credential 不冒充 ready；
- `artifact_object_material_isolation`：content-addressed identity、tamper、symlink、
  archive escape、Git safety、non-owner/task package 隔离；
- `resource_and_project_policy`：资源型准入、项目 allowlist、environment intersection、
  frozen policy 拒绝 widening、global/project/session quota 与容量阻塞。

## 4. 门禁证据

### 4.1 G5.2A 专项门

```text
python tests/gates/runtime_v3_g52a_gate.py --output output/audit-g52a-gate.json
```

- clean commit `c660a003f9d625d509287d40e476d3a1ebc68bd8`
- `passed=true`、`dirty=false`、`failures=[]`
- pytest：`73 passed, 0 failed, 0 skipped`
- 六个 control group 全部 `passed=true`
- 缺 group、失败、skip、missing node 与 dirty 均由 gate fail-closed 拒绝

### 4.2 完整离线发布门

```text
python tests/gates/release_regression_gate.py --output output/audit-g52a-release-gate.json
```

- 同一 clean commit `c660a003f`
- unit：`1318 passed, 2 skipped`
- guard：`42 passed`
- Runtime V3 R1 gate：`320 passed`
- golden/fault：`19/19 passed`
- frontend typecheck、Vite build、bundle-budget 全部通过
- `failures=[]`

### 4.3 Kali 远端回读

Kali `/home/kali/netsec` 已同步到 `c660a003f`，worktree clean；使用项目
`.venv/bin/python` 执行同一 G5.2A 门禁：

- `passed=true`、`dirty=false`、`failures=[]`
- `73 passed, 0 failed, 0 skipped`
- 六组边界全部通过
- 远端报告已回读至 `output/audit-g52a-kali-gate.json`

### 4.4 临时产物清理

- 首次阶段清理：本机释放 `26,414,427` bytes（约 25.2 MiB）；Kali 释放
  `78,536,223` bytes（约 74.9 MiB）。
- 最终 clean gate、文档提交与远端同步后的复核清理：本机再次释放 `5,310,287` bytes，
  Kali 再次释放 `78,543,094` bytes（其中 `/tmp/netsec-sync.git` 73,232,934 bytes、
  `.pytest-tmp` 5,310,160 bytes）；本机与 Kali 均 `errors=[]`，清理后 Kali 根盘约
  29.06 GB 可用。
- 本机 13 个既有 `.tmp/pytest-*` 0-byte ACL 锁定空目录按策略保留登记，无有效占用。
- 不设置定时清理任务或 daemon；未删除 runtime、`output/`、`skills/`、`knowledge/` 或未知文件。

## 5. 架构与诚实边界

- 没有新增领域 workflow、Kernel task-type 分支、命令解析特判、Judge 特判或前端业务分支；
- Kernel 的唯一生产改动是统一事件/checkpoint/transcript 持久化红化，属于跨领域安全合同；
- 本阶段验证均为 offline deterministic/provider 与本地/远端隔离 fixture，不调用真实外部模型、
  云账户、官方平台或外部 OSINT 服务；
- 官方 evaluator accepted 后的 delivery answer 仍保留为结果；pending/rejected/未授权提交
  不落盘、不进入 browser/API readback；
- G5.2A 已 VERIFIED；G5.2B、G5.3A/B、G5.4A/B/C、G5.5A/B 继续按路线保持未完成状态。

## 6. 进入 G5.3 前复核补记（2026-12-22）

- 复核修复 `ScopeEnvelope` 在 IPv4 scope 对 IPv6 CIDR/address 时调用
  `subnet_of` 抛 `TypeError` 的缺口，现统一 fail-closed 返回 denied；
- 修复 `PolicyEngine.scope_hash` 在默认端口 `None` 与显式端口 `int` 混合时排序崩溃，
  现有可排序 scope 的相对顺序保持稳定；
- 修复 SecretStore 同秒连续 `rotate()` 覆盖归档密钥：归档名加入唯一标识，归档密钥与 master
  key 使用私有权限原子写入；
- G5.2A manifest 更新为 74 个节点，pytest 展开 `77 passed, 0 failed, 0 skipped`；clean commit
  `cd62cba9664201a6403aa7efe7c75b30c5f47f74` 上本机与 Kali 同提交均通过，完整 release gate
  unit `1348 passed, 2 skipped`、guard `42`、R1 `322`、前端全通过。详细记录见
  `docs/audit/r5-g51-g52-recheck-2026-12-22.md`。
