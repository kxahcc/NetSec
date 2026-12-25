# 稳态任务接入：Adapter Profile 与任务清单

状态：**设计生效（R5 稳态接入收口）**

## 1. 目标与根因

新增 benchmark、竞赛题、靶场任务时，系统不应要求修改 Agent Kernel、Harness、
Judge、settlement 或前端业务分支。此前接入链存在四个共同根因：

1. Adapter 把可复用的交付/判定合同与单题 objective 混在同一个配置里；
2. Web 只能读取启动时加载的已跟踪 `adapters.yaml`，操作员新增配置需要改仓库并重启；
3. 任务包只是惰性文件，没有可校验、可列举、可冻结的任务实例元数据；
4. 启动前没有统一校验项目资源策略、执行环境、能力包、授权范围和托管目标。

本设计把这些问题收敛到平台配置与准入边界，不改变 Agent 的探索、工具选择、
上下文或终态权威。

## 2. 所有权边界

| 边界 | 负责 | 不负责 |
| --- | --- | --- |
| Agent Kernel / Harness | 模型自主决策、工具使用、上下文、委派、诚实终止 | Benchmark 名称、题目实例字段、固定工具序列 |
| Adapter Profile | 可复用任务族、evaluator/submission 合同、凭据占位符、环境、目标生命周期、允许的能力包 | 单题 objective、单题 target、模型推理逻辑 |
| Task Manifest | 惰性单题数据：objective、可选 target、可选托管目标、能力包请求、声明式 metadata | evaluator endpoint、密钥、可执行 hook、workflow 步骤 |
| Project / WorkSession | 长期授权、RoE、资源策略、冻结交付合同与 provenance | 第二套执行真相 |
| Control Plane | 校验、目录、项目边界预检、冻结快照、Run 绑定 | Agent 决策或隐藏评分 |
| Official Evaluator | 唯一外部成功权威 | 模型自证成功或报告作者身份 |

新增执行协议仍须在 Runtime V3 合同与执行 provider 中实现；本设计保证的是现有
HTTP/TCP evaluator、Docker 托管目标、执行环境与能力包合同下的任务接入无需改核心
代码，不虚假承诺任意未知平台零代码接入。

## 3. Adapter 合同拆分

`TaskAdapterSpec.binding_mode` 有两种模式：

- `self_contained`：保持既有单文件合同，Adapter 自身携带 objective、target、
  managed target 与 evaluator，适用于简单/固定任务。
- `task_manifest`：可复用的 profile。它声明 task type、环境、允许的能力包、
  目标生命周期和 evaluator/submission 合同；不能直接编译 Run，必须先绑定一个
  任务清单。

绑定由 `TaskAdapterSpec.bind_task_manifest()` 生成不可变的有效 Adapter。绑定结果：

- 继承 profile 的 evaluator、凭据占位符和生命周期权威；
- 从 manifest 接收 objective 与可选 target/managed target/capability packs；
- task manifest 的 metadata 不接受 `workflow/workflows/script/steps` 等控制字段；
- 每条任务实例获得稳定 `task_instance_id`，用于 evaluator 模板
  `{{task_instance_id}}`，不会把单题 ID 写进 profile。

## 4. 惰性任务包与清单

普通任务包上传仍在有界归档边界内完成。若归档根目录包含
`netsec-task-manifest.json`，平台只解析声明式 JSON，不执行包内代码：

```json
{
  "schema_version": "netsec.runtime_v3_task_manifest/1",
  "manifest_id": "example-case-001",
  "title": "Example benchmark case",
  "adapter_id": "example-family-profile",
  "objective": "Recover and prove the required result.",
  "target": "https://authorized.example",
  "capability_packs": ["ctf", "exec-whitebox"]
}
```

校验规则：

- 清单最大 64 KiB，必须是普通文件、UTF-8 JSON，并匹配版本化 schema；
- `manifest_id` 在已安装任务中唯一；
- `adapter_id` 必须指向已配置且 `binding_mode=task_manifest` 的 profile；
- 清单与 profile 不兼容时 package 安装整体回滚，不留下半安装状态；
- 安装后的归一化记录保存在 package root 的 `.task-manifests/`，不进入模型工作区；
- 模型工作区播种时排除根目录 `netsec-task-manifest.json`，避免把平台准入元数据
  当作目标材料。

有效任务在通用 Adapter 目录中以 `task-package:<package_name>` 出现，携带
`profile_id`、`manifest_id`、`task_package` 与可用性错误。它复用普通专业任务
Composer，不新增“benchmark 页面”或固定流程。

## 5. 操作员 overlay 与热加载

平台按以下顺序合并 Adapter 配置：

1. 已审核、Git 跟踪的 `configs/runtime-v3/adapters.yaml`；
2. 操作员未跟踪的 `runtime/config/adapters.yaml`，同 ID 覆盖前者；
3. 显式设置 `NETSEC_RUNTIME_V3_ADAPTER_CONFIG` 时只使用指定文件，保持部署隔离。

`ReloadingAdapterRegistry` 在下一次 catalog/run/preflight 访问时比较文件
mtime/size，原子替换整个内存注册表。修改有效时无需重启；YAML 或合同无效时
访问失败并保留旧注册表不半更新，严格 fail-closed。配置中没有允许任意 workflow，
密钥仍只通过 `${ENV:NAME}` 引用，未设置时预检报错且不会发出 evaluator HTTP 请求。

## 6. 冻结与恢复

Run 在创建时绑定有效 Adapter，并把四项 provenance 冻结进 Task：

- `adapter_snapshot`：本次不可变的有效 Adapter；
- `adapter_profile_id`：来源 profile；
- `task_instance_id` / `task_manifest_id`：题目实例身份；
- `task_package`：来源惰性包。

catalog 中的任务 objective 仅作为 Composer 默认值。操作员显式填写的 objective
优先进入 Task；未填写时使用 manifest objective。evaluator 提交和恢复优先依据冻结
snapshot，因此运行期间修改全局 Registry 不会改变已启动 Run 的判定合同；旧 Run
没有 snapshot 时继续通过既有已注册 Adapter 恢复。

## 7. 启动前预检

`POST /runtime-v3/projects/{project_id}/adapters:preflight` 只做只读或可清理探针，
响应中的每项状态严格区分 `passed / failed / skipped`：

1. **adapter**：profile、manifest、task type 与编译绑定有效；
2. **environment**：项目资源策略允许该执行环境，并验证可本地判断的 Docker/browser
   依赖；不把“配置存在”冒充运行时就绪；
3. **capability_packs**：包已安装、环境允许、项目策略允许；
4. **target_scope**：声明的固定目标处于项目授权范围；工作区型 Adapter 不产生
   虚构网络目标；
5. **evaluator**：检查 submission/oracle 的 `{{...}}` 模板、evaluator scope 与
   `${ENV:NAME}` 解析，不发送假提交；
6. **managed_target / cleanup**：仅 ephemeral 目标执行真实 provision 后立即 dispose，
   并以 `cleanup_verified=true` 证明容器/网络已消失。

任一前置检查失败时不 provision 托管目标；`managed_target` 标记失败，`cleanup`
标记 `skipped`，不制造无意义容器。任何失败项都会使 `passed=false`。

## 8. 产品界面

专业任务 Composer 的“高级执行配置”包含：

- 任务包上传与清单安装提示；
- 通用 Adapter 选择器，显示 manifest 标题和任务包来源；
- 选择任务清单后自动填充可编辑的 objective、task type、task package、能力包、
  环境、target 与 delivery mode；操作员手工修改不会被后续刷新无条件覆盖；
- “预检 Adapter”按钮，以中英文一致的面板展示每项 `Ready / Failed / Not required`
  和具体原因；跳过项使用中性色，不显示绿色成功；
- Agent Chat 过滤不可用 Adapter，并对可用任务清单使用同一标题投影。

此页面不出现 benchmark/task 名称判断。它只消费服务端 typed catalog 和预检合同。

## 9. 验收矩阵

- 合同：未绑定 profile 不可编译；manifest 不能声明 workflow；objective 覆盖与
  `task_instance_id` 模板成立；
- 安装：安全归档、清单校验、重复 `manifest_id` 拒绝、失败回滚、元数据不进入工作区；
- 配置：overlay 覆盖、热加载、删除恢复、无效 YAML fail-closed；
- 准入：项目环境/能力包/授权范围拒绝时不 provision target；成功时 provenance 冻结；
- 恢复：Registry 不再含旧 profile 时仍可从 snapshot 恢复 evaluator；
- UI：真实浏览器上传、目录刷新、自动填充、双语预检、失败/跳过状态与无控制台错误；
- 门禁：Ruff、受影响单测、架构体量守卫、完整 release gate 与 Kali 同步回读。
