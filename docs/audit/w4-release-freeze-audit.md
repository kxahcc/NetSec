# Runtime V3.1 W4 发布冻结与最终回读审计

状态：**VERIFIED**。代码与发布资产的冻结提交为
`c46c1ad4a1d9471fa250b8dd57230e04ba4d5ac8`；本文件及其关联的路线、台账与入口审计
更新属于后续纯文档闭口提交，不改变运行时代码或发布包内容。

## 1. 范围与边界

W4 按操作员确认的发布边界关闭：官方平台、云账户、OSINT 情报源与外部 MCP 连接器属于
高级可选扩展；本地竞赛、Benchmark 与授权靶场不依赖这些外部服务。离线 Adapter、
Evaluator 状态映射、凭据占位符脱敏、缺凭据 fail-closed、MCP 可用性投影共 `76 passed`。

真实外部平台、云账户与 OSINT live 在本轮保持 `not_run / operator accepted optional
boundary`，不得描述为已真实验证。没有外部配置时，相关能力继续在 inventory、readiness
与 UI 中诚实显示 blocked/unverified/unavailable。

## 2. Clean 门禁

以下结果均绑定冻结提交 `c46c1ad4a` 且 `dirty=false`：

| 门禁 | 结果 |
| --- | --- |
| `release_regression_gate.py` | 通过；unit `1590 passed, 5 skipped`；guard `48 passed`；R1 `358 passed`；前端 typecheck/build 与 bundle budget 通过 |
| `holdout_gate.py` | 通过；`153 passed` |
| 清理工具回归 | 新增 CLI fail-first 断言后 `4 passed`；修复 `--no-system-temp` 不再扫描系统临时目录 |

完整结果保存在 `artifacts/final-release/release-regression-gate.json` 与
`artifacts/final-release/release-holdout-gate.json`。

## 3. 冻结发布资产

所有资产均由 clean 提交 `c46c1ad4a` 重建：

- 独立发行单元：8 个 wheel；
- portable bundle：`531,962` bytes，SHA-256
  `a6105710a7f1935632a50921bb986695f5bf1039fb5222b6fe1385e8895225e9`；
- Kali release zip：`22,467,927` bytes，SHA-256
  `c442a7abacdd884f006a4ee0c06bff45d66f96e03e87e8d1b09f5abf10c49177`；
- 嵌入 manifest：source commit `c46c1ad4a...`，64 条 required paths；
- CycloneDX SBOM：408 个 components。

8 个 wheel 为 `runtime-core`、`capabilities`、`execution`、`web-intel`、`skills`、
`knowledge`、`control-plane` 与 `cli`。Kali 上执行 `verify-package.sh --strict-clean`
通过 zip hash、manifest、required paths、SBOM 与 shell entrypoint 语法检查。

## 4. Kali 最终回读

Kali `/home/kali/netsec` 是 clean Git 检出并同步到 `c46c1ad4a`；标准启动脚本完成前端
合同检查并重启控制面。实际 API 回读：

- `/health`：`status=ok`、`build_revision=c46c1ad4a`；
- `/app/`：HTTP 200；
- `/knowledge/sources`：25 个 source；
- `/tool-inventory?environment_profile=kali-full`：builtin `17/17`、adapter `106/107`、
  `missing_count=1`；
- 九项 W3 capability（Ghidra、JADX、libc、Semgrep、AFL++、文件/Unix-socket 遥测、
  callback listener、SSH local-forward、项目修复检查）全部 `callable=true` 且依赖
  `available`；
- `readiness?probe=true`：`121 available / 1 unverified / 1 unavailable`。不可用项为
  缺少 SageMath 的 `crypto.sage.factor`；未核验项为可选云 CLI `cloud.cli.run` 缺少
  `gcloud`。两项均未被伪装为 ready，且不阻塞本地竞赛/靶场核心发布。

## 5. 三项架构摩擦的收口结论

1. **ToolRuntime 与领域能力包分离**：已收口。平台级 `ToolRuntime`、
   `CapabilityRegistry`、审批、证据与执行合同位于 `agent/runtime`；Web、Reverse、
   Forensics、Cloud、Repair 等领域实现位于 `agent/tools` 的能力包。能力包通过声明式
   manifest 与 `netsec.capability_packs` entry-point 扩展，核心单元不反向依赖
   `agent.tools`、FastAPI、Playwright、Docker、知识库或浏览器栈；对应架构边界 guard
   通过。
2. **统一环境 readiness**：已收口。`environment_readiness.py`、`/tool-inventory`、
   `/runtime-v3/operator/environment-profiles/{id}/readiness` 和前端 readiness 面板共享
   available/unverified/unavailable/disabled 与 ready/unverified/degraded/blocked 语义，
   显示原因、受影响能力与修复提示；远端 Python/browser 不允许静默回退到控制面本机。
   本次 Kali 真实回读已确认该模型按实际依赖工作。
3. **首次使用配置分散**：已收敛为可操作的引导链路。已有 `netsec init/doctor/env/serve/worker`、
   `docs/tutorials/first-local-run.md`、环境 profile 表单与远端 SSH 字段、readiness 修复提示、
   工具设置中的配置顺序入口，以及新建项目默认执行环境回填。该结论不等同于“零配置全自动
   wizard”；目前没有把 environment、MCP、凭据和项目材料串成单页自动向导，也不将其冒充为
   已存在。

## 6. 清理与剩余边界

- 本机使用 `cleanup_dev_tmp.py --no-system-temp --older-than-hours 0 --apply`；三轮分别
  回收 `78,385,554`、`6,190,295` 与 `1,021` bytes，合计 `84,576,870` bytes；末次验证
  输出 `system_temp=""`。`skills/`、`knowledge/`、`runtime/` 与最终
  `artifacts/final-release/` 未清理。
- 本机 `.tmp/` 仍保留 13 个零字节且 Windows ACL 拒绝删除的旧测试目录；清理工具已如实
  列入 `protected` 且 `errors=[]`，不影响仓库跟踪状态或运行。
- Kali 清理工具修复后执行 `--no-system-temp --runtime-generated`：`system_temp=""`、
  `freed_bytes=0`、`errors=[]`；另删除已替换的旧部署目录与发布验证临时文件
  `669,892,232` bytes。较早被旧清理语义删除的传输 bundle 为 `72,195,446` bytes。
  `runtime/{config,secrets,state}`、已安装工具、`skills/` 与 `knowledge/` 保持完整。
