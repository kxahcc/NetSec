# CyberStrike Knowledge 导入源

该目录包含从 `@cyberstrike-io/cyberstrike@1.1.15` 整理出的 2,504 条
MITRE ATT&CK 与 NIST 内容，共 28 个文本 bundle。它们是待导入的原始数据源，
不会因为存在于仓库中就自动进入 Agent 上下文。

每条记录保留上游路径、SHA256、正文、MITRE/NIST 标识以及图谱关系提示。
上传后的原始 bundle 会进入对象存储并成为该文档版本的权威原始数据；
PostgreSQL、pgvector、OpenSearch 和 Neo4j 保存的是从该版本派生出的可重建数据。

## Kali 推荐流程

1. 安装 Docker Compose 和 Ollama，然后运行：

   ```bash
   bash deploy/scripts/kali/bootstrap-knowledge-stack.sh bootstrap
   ```

   该命令启动 PostgreSQL/pgvector、OpenSearch、Neo4j，拉取 Ollama
   `bge-m3`，并把连接配置安全写入 `runtime/config/system.json` 与
   `runtime/secrets/system.env`。

2. 初始化脚本会幂等执行 pgvector/HNSW migration。启动控制面后，在 Web 设置中
   测试数据库、Embedding、全文索引和图数据库；后续修改向量维度或索引算法时，
   再运行 `bootstrap-knowledge-stack.sh migrate`。Knowledge 角色还需要配置可用的
   LLM，才能生成实体和关系候选。

3. 批量导入全部 bundle：

   ```bash
   bash deploy/scripts/kali/import-cyberstrike-knowledge.sh
   ```

   脚本读取 `manifest.json`，使用稳定的 `document_id/source_id` 上传。
   重复执行时，相同哈希只更新来源新鲜度；内容变化会生成新版本，避免重复文档。

4. 在 Web Knowledge 页面观察解析、切片、Embedding、BM25 复制和图谱候选状态。
   不要把 RAG 内容当成目标现场证据；它始终以 `source=knowledge` 进入上下文。

5. 在图谱候选审核页检查实体和关系。审核通过后才发布到 Neo4j，防止 LLM
   抽取错误直接污染正式图谱。

6. 执行知识索引重建和检索测试，确认 BM25、pgvector、图谱扩展及 citation
   都指向同一文档版本。

未默认导入约 5,000 条 CIS benchmark，因为上游集合混有大量过时平台和版本。
后续应按真实 Kali/目标平台筛选后再生成独立 bundle。上游测试夹具不会进入生产
Knowledge。
