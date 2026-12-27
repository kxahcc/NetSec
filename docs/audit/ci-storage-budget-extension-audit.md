# Runtime V3 预算接续、CI 干净检出与 UI 密度审计

状态：**VERIFIED**。本文件记录本轮四个问题的实现证据、浏览器实测与 Kali 存储清理结果；提交哈希、门禁计数和机器回读只记录于本审计与收口账本。

## 1. 干净 checkout 的 CI 测试临时目录

GitHub Actions 失败根因已从运行日志确认：干净 checkout 不包含被 Git 忽略的 `.tmp/`，而 `pyproject.toml` 将 pytest basetemp 配置为 `.tmp/pytest`，导致大量测试在创建临时目录前报 `FileNotFoundError`。本机历史残留 `.tmp/` 掩盖了该缺陷。

修复：

- 根 `conftest.py` 在 pytest 配置阶段自动创建 `.tmp/pytest` 与 `.tmp/pytest-cache`，并把相对 basetemp 解析为仓库绝对路径；
- `tests/unit/test_pytest_bootstrap.py` 在临时模拟的干净仓库中执行 pytest，验证不依赖本机遗留目录也能正常创建临时目录；
- 修复是通用测试启动边界，不依赖 CI 脚本手工 `mkdir`，不修改任何测试断言或验收 oracle。

## 2. 预算耗尽后的同 Run 补充与接续

预算接续实现提交包含在 `a96d876c6` 中；后续 Windows 目录发布修复为 `311f5d13b`，最终 CI 兼容与干净门禁提交为 `73977ad5bff99064f5afd7cc9f35034547fe769b`。

运行时不变量：

- `RuntimeV3SQLiteStore.extend_run_budget` 在一个事务内提高 `max_cost_usd`、`max_uncached_tokens`、`max_tool_calls`、`max_total_tokens` 或 `max_steps`，保留原任务身份、事件序列与所有已完成步骤；
- 扩展从 manifest run limit、根角色 limit 与 `run_budget_policy` 的紧致交集计算当前上限，只允许单调提高有限正数；零、负数、非有限数、不提高和 unlimited 扩展均拒绝；
- 每次扩展记录 `previous`/`effective` 前后值到 `budget_extensions`，并写入 `execution_budget`、根角色限制与 policy；单 Run 补充不改写项目、会话或系统默认；
- `RUN_RESUMED` 事件中的 `budget_extension` 必须与持久化记录逐字段一致且至少一项真实提高；伪造或不一致事件被事件存储层拒绝；
- `RuntimeV3RunManager.resume` 先做 adapter/环境/任务闭包预检，再原子扩展、追加恢复事件并在同一 `run_id` 启动；恢复后的预算账本从原事件流重建，已用模型、token、成本与工具调用不重置。

前端与浏览器实测：

- Run 详情页与 Agent Chat 侧栏共用 `RuntimeV3RunControls`；仅 `partial / budget_exhausted` 显示“补充预算并继续”；
- 预算弹窗展示五项有效上限、已用量、无限状态、逐项追加值、建议追加量与错误反馈，全部文案具备中英文 key；
- 在隔离临时实例中构造真实预算耗尽 Run，桌面与 390px 窄屏弹窗均正常；提交建议追加后同一 `run_id` 回到 `running`，时间线保留原预算耗尽事件和新的 `run.resumed`，预算账本剩余额度按扩展后上限减退既有用量计算。

后台合同与 API 回归覆盖：扩展校验、紧致 policy 边界、伪造恢复事件拒绝、累计用量保留、五个预算字段经 API 传递、有效上限与工具计数投影，以及前端模态框合同。

## 3. 首次配置与信息密度

真实浏览器走查发现 `/onboarding` 复用 `.r3-page` 十二列网格但未自行声明列模板，导致主内容被压成极窄一列。修复后 `.onboarding-page` 自己声明 `grid-template-columns: minmax(0, 1fr)`，桌面保持左侧准备度与右侧配置，窄屏折叠为单列；前端合同测试已固化该布局约束。

在隔离临时实例上验证了以下真实流程：

- 首次配置页“稍后配置”持久化并进入工作台，随后可从系统设置“打开首次配置向导”重新进入；
- 配置模型后准备度切换为可完成，点击完成实际跳转 `/projects?new=1` 并打开新建授权项目抽屉；
- 中英文界面均可加载，`npm --prefix apps/web run check:i18n` 通过（5559 个 locale key，无混合双字符串或 mojibake）。

针对截图中的能力依赖诊断，新增 `OperatorEnvironmentCapabilityIssues`：

- 不再把多个 capability ID 与原因拼成一段长文本；改为标题计数、状态标签和逐项结构化行；
- 已知的缺失二进制、Python 模块和 provider 二进制原因翻译为当前界面语言，未知原因保留在独立技术详情行；
- 首次配置与系统设置 readiness 弹窗共同使用该组件；首次配置每页 3 项、设置弹窗每页 5 项，提供当前范围、总数和分页；
- 浏览器实测 14 项问题显示 `不可用 13 / 待验证 1`，分 5 页；点击第 2 页正确显示第 4–6 项，390px 视口下文档宽度 375px，无横向溢出。

同时收紧高密度卡片边界：

- 项目管理列表每页 9 个项目，移除固定高度内滚动；真实浏览器以 11 个项目验证为 2 页，第 2 页只显示 2 个项目；
- 运行报告侧栏每页 10 个 Run，移除固定高度内滚动；真实浏览器以 11 个 Run 验证为 2 页，第 2 页显示最后 1 个 Run；
- 覆盖矩阵不再使用 `pagination={false}`：完整表通过统一 `usePaging` 分页，项目概览紧凑卡每页 6 个维度并提供分页。

## 4. Kali 低风险回收、PostgreSQL 与 Knowledge 占用审计

清理前根分区约 `60G used / 15G available / 81%`。执行结果：

- 删除 4 个 dangling Docker 镜像及派生层，回收 `793.4 MB`，文件系统实际可用空间增加 `878,403,584` bytes，dangling 归零；
- 将旧 V2 PostgreSQL 表先备份为 `ref/kali-archive/postgres-v2-legacy-20261227.sql.gz`（`46,597,192` bytes，SHA-256 `7aa00d86dd64d2e43a61651c5024e41397f581690879e206d932bc51266627b2`），远端临时备份校验后删除；
- 删除已退场的 LangGraph checkpoint 表（`checkpoint_writes`、`checkpoint_blobs`、`checkpoints`、`checkpoint_migrations`）和旧 V2 control-plane/auth 表，并对知识库有效表执行 `VACUUM (FULL, ANALYZE)`；
- 知识库 `netsec_knowledge_embeddings` 从 `1068 MB` 降至 `36 MB`，`netsec` 数据库总大小从 `4942 MB` 降至 `106 MB`；当前最大表为图提及 `45 MB`、embedding `36 MB`、chunks `9040 kB`；
- Docker 仍运行 PostgreSQL、Neo4j、OpenSearch、reranker 四个健康容器；images `3.191 GB`（reclaimable `8.426 MB`）、containers `1.142 GB`、active volumes `4.5 GB`、build cache `0 B`；
- 根分区现为 `54G used / 21G available / 73%`，正式服务 `/health=ok`。

Knowledge 占用大的原因已厘清：它不是仓库代码或 BM25 词典，而是四服务栈的镜像/容器可写层与 Neo4j、TEI 缓存及 PostgreSQL 数据卷；旧 PostgreSQL 体积中约 `4.9 GB` 是已退场的 LangGraph/V2 表与 TOAST 膨胀。默认 BM25 不依赖 embedding/reranker，但当前保留的后三个服务承担可选图/混合检索，未作为普通缓存盲删。

未清理的 root-owned 项目已如实保留：systemd journal `512.1 MB`、`/var/lib/libpostal` `1.9 GB`；当前 Kali 用户没有无密码 sudo，无法在无交互授权下处理。Playwright 缓存 `656 MB`、BurpSuite `650 MB`、ZAP `265 MB`、Rust 工具链 `1.4 GB` 属于浏览器/工具能力保留项，不按低风险缓存清理。

## 5. 最终门禁与 CI 依赖兼容修复

第一次在 `a96d876c6` 上运行完整 release gate 时，单元测试为 `1636 passed, 1 failed`：`test_project_material_git_https_credential_uses_child_environment_only` 在 Windows 上发布材料目录的 `os.replace(temp, final)` 遇到瞬时 `WinError 5`。该测试单独连续运行 10 次及整个文件运行 17 次均通过，确认不是业务断言失败；但完整套件证明目录发布缺少对瞬时共享占用的通用处理。

修复提交 `311f5d13b` 在两个材料发布路径统一使用有界指数退避重试：

- 只重试 `PermissionError`，最多 5 次（`0.04`、`0.08`、`0.16`、`0.32` 秒）；
- 目标在重试期间被其他写入者创建时立即转为 `FileExistsError`，绝不覆盖；
- 持久权限错误在重试耗尽后原样抛出，源目录保持，目标不出现。

`311f5d13b` 上的本地干净门禁通过后，GitHub Actions 在 Ubuntu 上又如实暴露 4 个 CI 专属兼容问题：LiteLLM 新版内置价目表使价格测试依赖的旧快照假设失效；`tree-sitter-language-pack 2.3` 移除 `get_parser` 而改为 `get_language + tree_sitter.Parser`；runner 未安装 Playwright Chromium；runner 未安装 `nmap`。对应修复提交 `73977ad5b`：

- 价格回归测试显式模拟旧 LiteLLM 快照，不依赖上游安装版本碰巧保持旧价，仍验证审核配置价格优先；
- JavaScript/TypeScript source graph 与 Knowledge 代码分块同时支持 tree-sitter pack v1 `get_parser` 与 v2 `get_language`，并在 Kali 的 v1 与本地隔离安装的 v2.3.0 分别通过真实 TypeScript 解析测试；
- release workflow 显式安装 `nmap` 与 Playwright Chromium/系统依赖，不跳过真实浏览器或能力预检测试；
- `test_knowledge_service_registry` 新增已安装 language pack 下的真实 TypeScript 分块回归。

最终干净提交 `73977ad5bff99064f5afd7cc9f35034547fe769b` 上：

- `python tests/gates/release_regression_gate.py --output artifacts/final-release/v3-final-stabilization-release.json` 通过：unit `1640 passed, 6 skipped`、guard `48 passed`、R1 `361 passed`、前端 typecheck/build/bundle budget 通过，`dirty=false`、`failures=[]`；
- `python tests/gates/holdout_gate.py --output artifacts/final-release/v3-final-stabilization-holdout.json` 通过：`153 passed`、`dirty=false`。
- GitHub Actions 对同提交的 `main` 与 `release/v3` 运行均成功（run `52120113538` / `52120106561`）。

## 6. Kali 最终部署回读

Kali `/home/kali/netsec` 快进到 `73977ad5b` 后，以标准启动脚本重建/重启认证态控制面：

- `/health`：`status=ok, build_revision=73977ad5b, auth_enabled=true`；`/app/` 返回 200；
- 受控内嵌认证边界回读 `/tool-inventory?environment_profile=kali-full`：builtin `17/17`、adapter `106/107`、`missing_count=1`、受管安装 `81` 项；九项 W3 capability 全部 `callable=true`；
- 同一边界执行 `readiness?probe=true`：process/browser 检查可用，能力计数 `121 available / 1 unverified / 1 unavailable`，唯一不可用项保持为 SageMath 缺失，不伪装为可用；
- PostgreSQL、Neo4j、OpenSearch、reranker 四个 Knowledge 容器继续运行且健康，活跃数据卷未清理。

本章节之后只允许文档证据提交；任何后续代码变更都必须重新跑同等门禁。
