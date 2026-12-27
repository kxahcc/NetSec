# 配置知识库与长期记忆

Knowledge 与长期记忆是两套不同能力：

- Knowledge 是人工审核、可引用的外部知识源；
- 长期记忆是工作、会话、项目和 Agent 在当前项目边界内积累的事实。

## 默认检索：本地 BM25 + 可选 SQL 图

Runtime V3 默认 `strategy: bm25`，Embedding 与 reranker 为 `disabled`。启用检索不需要加载本地向量模型：

- BM25 负责关键词召回；
- SQL 图扩展负责已审核实体/关系上的受限展开；
- Embedding、TEI、OpenSearch、Neo4j 仅在显式选择 Hybrid/外部后端时调用。

配置来源：

- 只读默认值：[configs/runtime-v3/control-plane.yaml](../../configs/runtime-v3/control-plane.yaml)；
- 操作员覆盖：`runtime/config/system.json` 与 Secrets；
- Web：**系统设置 → 数据 / 知识检索**。

## 配置向量与重排（可选）

只有在确有语义召回需求时再启用：

1. 启动 PostgreSQL/pgvector、可选 TEI/OpenSearch/Neo4j 服务；
2. 在系统设置中填写模型、维度、Base URL、超时与认证环境变量；
3. 执行对应检查/迁移；
4. 重建索引并验证检索结果与引用来源；
5. 在设置页确认实际生效策略是 `local BM25`、Hybrid 还是外部后端。

如果模型或服务不可用，系统必须显示 disabled/unavailable，不回退到一个未声明的混合结果。

## 使用 Kali 的 Knowledge 栈

部署脚本与当前 Kali 环境的容器服务见：

```bash
bash deploy/scripts/kali/bootstrap-knowledge-stack.sh bootstrap
bash deploy/scripts/kali/bootstrap-knowledge-stack.sh status
```

知识库存储应定期检查容量，但不要盲目清理活跃数据卷。清理策略与 PostgreSQL/Neo4j/TEI 的数据保留
决策见 [部署并运维 Kali 服务](deploy-and-operate-kali.md)。

## 审核知识源与图关系

- 新来源先以草稿/候选形式进入，审核后才可被 Agent 引用；
- 文档版本、来源、哈希与引用可追溯；
- 图实体和关系候选保留来源，不能凭模型输出直接写入已确认图；
- `netsec.knowledge` 资源是否在项目中启用由项目策略控制，全局安装不等于项目自动启用。

## 配置长期记忆

项目、会话和 Run 可逐步收紧记忆策略：

| 字段 | 取值/含义 |
| --- | --- |
| `mode` | `disabled`、`read`、`read_write` |
| `max_records` | 每次召回上限，0 表示不召回 |
| `working_ttl_seconds` | 工作记忆过期时间 |
| `work_session_ttl_seconds` | 会话记忆过期时间 |
| `project_ttl_seconds` | 项目记忆过期时间 |

权限是单调交集的：上层允许 `read_write` 时，下层可以收紧为 `read` 或 `disabled`，不能反向放宽。
删除记忆写入不可恢复的审计墓碑，不物理抹除审计身份。项目记忆可在项目详情页查看、过滤、软删除
和追踪来源。

## 相关文档

- [知识、图与记忆原理解释](../explanation/knowledge-graph-and-memory.md)
- [知识检索设计](../design/r3.6-web-intel-and-knowledge-retrieval.md)
- [长期记忆隔离设计](../design/h-m4-memory-isolation-design.md)

