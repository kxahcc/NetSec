# NetSec Agent Runtime V3 文档中心

本目录是产品文档与工程权威文档的统一入口。产品文档按
[Diátaxis](https://diataxis.fr/) 的四类需求组织；工程合同、设计与审计记录保留在各自维护目录，
避免用户文档和规范源形成两套相互漂移的真值。

当前发布基线为 `V3.0.0`；`V3.1` 是正在进行的文档与产品化迭代。版本语义见
[发布与版本管理](how-to/release-and-versioning.md)，变更记录见根目录
[CHANGELOG.md](../CHANGELOG.md)。

## 按使用目的选择文档

| 你的需要 | 文档类型 | 从哪里开始 | 特点 |
| --- | --- | --- | --- |
| 第一次把系统完整跑通 | [教程](tutorials/README.md) | [首次本地启动](tutorials/first-local-run.md) | 有明确起点、步骤和每一步的验收点 |
| 完成一个具体运维或使用任务 | [操作指南](how-to/README.md) | [安装、构建与运行](how-to/install-build-and-run.md) | 面向有目标的读者，给出决策、命令和故障边界 |
| 查询命令、配置、接口或目录 | [参考资料](reference/README.md) | [CLI 参考](reference/cli.md) | 以准确事实为主，便于按字段查阅 |
| 理解系统为什么这样设计 | [原理解释](explanation/README.md) | [产品与架构](explanation/architecture.md) | 解释所有权、边界、取舍与运行模型 |

## 维护者入口

| 文档 | 作用 | 更新规则 |
| --- | --- | --- |
| [最终改进方案.md](../最终改进方案.md) | V3 根级设计与验收权威 | 只保存当前有效设计，不追加日期化补记 |
| [工程设计与方案](design/README.md) | 产品、Runtime、UI、模块与阶段设计 | 当前 truth；实现证据写入审计 |
| [Runtime V3 可执行合同](runtime-v3-contracts/README.md) | API、事件、动作、上下文与验收合同 | 变更必须同步测试和合同版本 |
| [审计与收口账本](audit/README.md) | 提交、门禁、Kali 回读、失败与修复证据 | 唯一可追加历史的区域 |
| [仓库与文档维护](how-to/maintain-repository.md) | 目录归属、构建、清理和贡献规则 | 随仓库生命周期调整 |
| [版本与发布](how-to/release-and-versioning.md) | 分支、快速前进同步、标签与发布门禁 | 发布流程发生事实变化时更新 |

## 目录约定

- `docs/tutorials/`：面向学习的完整路径，不承担完整参数清单；
- `docs/how-to/`：面向目标的实操步骤，必要时说明前置条件和边界；
- `docs/reference/`：稳定、可查阅的命令、配置、接口、路径与门禁事实；
- `docs/explanation/`：概念模型、所有权、设计理由与约束取舍；
- `docs/design/`、`docs/runtime-v3-contracts/`：工程内部权威，不得被用户文档复制成第二份规范；
- `docs/audit/`：只记录可复核的历史证据，不写未来计划；
- `docs/assets/`：文档引用图片与受控静态资源。

所有文档都必须通过 [文档布局与链接门禁](../tests/unit/test_docs_layout.py) 与公开索引完整性测试。
