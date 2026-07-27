## **RAG + 知识图谱的最终形态。**

**完整架构**

```
Web 上传 / URL 导入 / 手动录入
              |
       原始对象不可变存储
     Local CAS / MinIO / S3
              |
     解析 -> 清洗 -> 结构化 Markdown
              |
  文档类型路由、结构/语义/代码父子切分
              |
  +-----------+------------+-------------+
  |                        |             |
PostgreSQL + pgvector   OpenSearch      Neo4j
权威文档/版本/chunk/向量  仅 BM25 副本    图谱投影/来源
  +-----------+------------+-------------+
              |
     Hybrid Retrieval + RRF + Rerank
              |
   LangGraph Context Assembly / Tools
              |
       Agent 决策、引用、验证
```

**前端产品形态**

知识库页面主要提供四个区域，而不是暴露底层调试表单：

- `文档库`：拖拽上传 PDF、Word、Markdown、HTML、TXT，也可输入 URL 直接抓取或手动创建 Markdown。
- `文档详情`：原始文件预览/下载、解析后 Markdown、chunk 数量、实体关系、版本历史、差异、停用、回滚和重新索引。
- `检索测试`：输入查询，展示关键词、向量、图谱、融合和重排结果；每个结果显示文档、版本、页码/章节和引用片段。
- `知识图谱`：使用 Cytoscape.js 或 AntV G6 展示实体关系，但图谱只是辅助分析，不喧宾夺主。

设置页面负责：

- PostgreSQL/pgvector 连接和迁移状态
- OpenSearch 连接、索引名称和健康状态
- Neo4j 连接和数据库状态
- 本地对象存储或 MinIO/S3
- Ollama 与 `bge-m3` 探测
- 重排模型、索引版本和重建操作

前端采用 Ant Design、TanStack Query、React Markdown、成熟上传组件和图组件，不自行手写文件上传、表格、弹窗和复杂状态同步。

**数据权威性与组件职责**

- 原始文件是不可变的唯一原始数据源，按 SHA-256 写入本地 CAS 或 MinIO/S3；SQL 只保存对象 URI、哈希、版本、生命周期和审计信息，不把可变文件路径当作数据源。
- PostgreSQL 保存文档、版本、chunk、父章节映射、向量、图谱候选、发布 generation、摄取 job、outbox 和审计记录，是结构化主数据的唯一权威来源。
- pgvector 是唯一稠密向量通道。OpenSearch 不建立向量字段，也不承担向量回退。
- OpenSearch 只保存可重建的 BM25 chunk 副本；Neo4j 只保存可重建的实体/关系投影，二者都必须带 SQL generation 和 chunk provenance。
- SQLite 只用于 Windows 单机初验：保留相同数据契约，向量检索使用精确 JSON cosine 或禁用，不宣称具备生产 ANN 性能。
- Agent 只能读取已经发布的 active generation。正在解析、索引或副本不一致的新版本不可见。

**一致性与发布协议**

更新、停用、回滚和重建必须使用 generation 发布协议，不能分别写三个后端后直接暴露：

1. 保存不可变原始对象，创建 document version 和 ingestion job。
2. 解析、切分并在 PostgreSQL 写入候选 generation，状态保持 `building`。
3. 写入 pgvector 向量；OpenSearch 构建带 generation 的新物理索引；Neo4j 在事务内构建同 generation 投影。
4. 所有必需主数据成功后，在 PostgreSQL 原子切换 active version/generation。
5. OpenSearch 使用 alias 原子切换；Neo4j 查询必须过滤 active generation。
6. 任一外部副本失败时标记 `degraded`，旧 active version 继续服务；检索不得混用新 PG chunk 和旧 OpenSearch/Neo4j 副本。
7. OpenSearch generation 不匹配时回退 SQL BM25；Neo4j generation 不匹配时禁用图扩展；pgvector/SQL 仍是权威通道。
8. 停用、过期、替代和回滚通过 outbox/job 可重试地同步副本，原始对象、旧版本和审计记录不删除。

**文档摄取链路**

一个文档进入系统后经过以下状态：

```
uploaded
-> parsing
-> chunking
-> embedding
-> search_indexing
-> graph_extracting
-> ready / degraded / failed
```

具体实现：

- 原始文件按 SHA-256 内容寻址，Windows 可存于 `knowledge/objects/`，生产环境推荐 MinIO/S3。
- 更新文档不会覆盖旧文件，而是创建新版本。
- MarkItDown 作为主要统一转换器。
- PDF 使用 `pdfplumber/pypdf` 回退；Word 使用 `python-docx`；扫描件后续可接 OCR。
- 保存解析器版本、警告、页码、标题层级、字符偏移及原始文件哈希。
- 使用文档类型路由选择切分器，不能把所有内容统一成固定字符窗口。
- 支持父子 chunk：小 chunk 用于精确检索，父级章节用于补充上下文；父章节与子 chunk 通过稳定 `parent_section_id` 关联，不重复建立两份向量。
- 新版本完成索引后才切换为 active；失败时旧版本继续服务。
- 停用、过期或被替代版本会从 OpenSearch/Neo4j 活跃副本移除，但原始文件和审计记录保留。

**切分算法与实现标准**

切分顺序是“先结构边界，后语义边界，最后 token 上限兜底”，固定大小加重叠不能作为唯一策略：

- Markdown、Word 和结构化 HTML：使用 LangChain `MarkdownHeaderTextSplitter` 保留 H1-H6 路径，再用 `RecursiveCharacterTextSplitter` 在段落、列表、代码块和表格边界内拆分。
- PDF：先由解析器去除重复页眉页脚并保留页码/字符偏移；有标题结构时走章节切分，没有可靠结构时走段落或语义切分。
- 普通长文本：在真实 embedding provider 可用时使用 LangChain `SemanticChunker`，通过相邻语义距离的 percentile breakpoint 切分；Embedding 不可用时回退段落边界，不伪造语义切分。
- 源代码：优先使用 `tree-sitter-language-pack` 的 AST，按类、函数、方法、接口、构造器等符号边界切分；单个符号过长时才使用 LangChain language-aware recursive splitter。
- Markdown 代码块和表格：尽量保持完整；超过 token 上限时按代码语言或表格行边界继续拆分。
- 默认 searchable child chunk 目标约 500-800 tokens，overlap 约 60-100 tokens，仅用于跨边界连续性；父章节由同一 `parent_section_id` 的子 chunk 按顺序重组。
- 每个 chunk 保存 `document_id`、版本、chunk ordinal、父章节 ID、标题路径、页码、字符偏移、解析器/切分器版本、原始对象哈希和 chunk 哈希。
- 切分参数必须版本化；参数、解析器或 embedding 模型变化时产生新的 index generation，并可全量重建。
- 同一文档版本与同一切分配置必须生成确定性的 chunk ID，保证 citation、回滚和离线评测可复现。

切分验收不能只看 chunk 数量：需要验证章节不串线、代码函数不被无故截断、表格含义完整、父章节可重组、引用能定位回原始版本，并用检索评测集比较不同策略的 Recall@K、MRR、nDCG 和上下文 token 成本。

**pgvector ANN 索引设计**

pgvector 不会自动替应用选择 HNSW 或 IVFFlat。系统必须在 schema migration 中显式创建、探测和报告 ANN 索引：

- 生产默认使用 HNSW + `vector_cosine_ops`，与归一化后的 `bge-m3` 向量和 cosine distance 对齐。
- HNSW 适合持续增量写入和无需预训练的知识库；默认参数从 `m=16`、`ef_construction=64` 起步，实际按数据量、内存和 Recall/latency 基准调整。
- 查询会话显式设置 `hnsw.ef_search`，初始可使用 80-120；不能只创建索引却不记录查询参数。
- IVFFlat 只作为超大规模、批量构建且已完成训练/统计分析时的可选后端；需要明确 `lists` 和 `probes`，数据量不足或频繁更新时不默认使用。
- 同一 embedding generation 默认只启用一种 ANN 主索引，避免 HNSW/IVFFlat 双写、规划器选择不稳定和无意义存储开销。
- 数据量很小时可以精确扫描作为基准；Windows SQLite 使用精确 cosine 初验，不能以此推断 Kali/PostgreSQL 的 ANN 性能。
- Web 设置和健康状态显示：向量维度、距离算子、索引算法、索引是否存在、当前查询参数、向量数量、模型/generation 是否匹配。
- migration 必须幂等；模型维度变化时不能复用旧 vector column/index，应创建新 generation 并在完成后切换。

ANN 验收需同时记录 Recall@K、P50/P95 延迟、索引构建时间、内存/磁盘、增量写入影响，并与精确检索基准对比，不能只验证 SQL 可以执行。

**Query 设计与 Rewrite**

Agent 提交的不是一条无上下文字符串，而是结构化 `KnowledgeQuery`：

- 保留原始 query。
- 携带当前 Agent 角色、任务阶段、技术、产品、服务、版本、CVE/漏洞家族、资产类型、可信级别、TTL 和来源过滤。
- 允许 LLM 产生最多 1-4 条 query variants，分别覆盖精确标识符、术语别名、产品/版本、前置条件、验证方法和修复信息。
- Query Rewrite 使用 LangChain `with_structured_output` + Pydantic schema，不解析自由文本 JSON。
- Rewrite 必须记录模型、prompt/schema 版本、理由、置信度、原 query 和 variants；原 query 永远参与召回，rewrite 不能覆盖它。
- Rewrite 不能引入新的目标域名、IP、CIDR、账号或凭据；系统向 rewriter 提供授权目标词并在 trace 中保留。
- 每个 variant 作为独立 BM25/语义候选通道参与 RRF，不把全部 variants 简单拼成一个超长 query 后只检索一次。
- 是否 rewrite 由 Agent/检索规划器根据当前信息缺口决定；精确 CVE、命令、哈希或产品版本查询可直接检索，避免无意义的额外模型成本。
- Query Rewrite 同样受单会话检索轮次、token、超时和熔断约束。

**混合检索**

不是简单向量相似度，而是多路候选融合：

1. 对原始 query 和可选 rewrite variants 分别执行 OpenSearch BM25，查找术语、CVE、产品名、命令和精确字符串。
2. `bge-m3` 向量查找语义相似内容。
3. Neo4j 根据技术、服务、漏洞、前置条件、工具、验证方式等实体进行受限一到两跳扩展。
4. 使用 RRF 合并相互独立的候选排名。
5. 对融合后的有限候选集使用可选 `bge-reranker-v2-m3` cross-encoder 重排；重排服务失败时回退确定性排序并在 trace 中标记，不能让整次检索失败。
6. 根据状态、版本、可信级别、TTL、任务阶段和适用范围过滤。
7. 相邻 chunk 或父级章节按 token 预算补充。
8. 返回带完整 citation 的结果。

pgvector 是生产环境唯一向量存储；OpenSearch 只承担强 BM25 召回。OpenSearch 不可用或 generation 不匹配时，系统回退 SQL BM25；pgvector 向量通道保持独立，不把向量复制到 OpenSearch。

RRF 使用独立通道排名而不是直接相加 BM25、cosine 和图谱原始分数。默认 `k=60`，每个通道保留自己的 rank 与理由。Cross-encoder reranker 只处理融合后的 top-N 候选，最终结果保留 RRF rank、rerank score、使用的模型和失败回退原因。

补充上下文发生在排名之后：先返回命中 child chunk，再从同一文档版本选择前后相邻 chunk 或同 `parent_section_id` 章节，按本次检索 token budget 截断。补充 chunk 标记为 `adjacent_before`、`adjacent_after` 或 `same_section`，不作为独立证据或新的高分命中。

**知识图谱**

应区分两张逻辑图：

- `全局知识图谱`：来自文档、已审核知识和已发布测试经验。
- `任务资产/证据图`：当前任务发现的域名、IP、端口、服务、漏洞假设和证据。

两者可以在 Agent 检索时联合使用，但任务观测不能未经审核直接污染全局知识库。

图谱实体包括：

- 技术、服务、产品、版本
- 漏洞类型、CVE、攻击技术、前置条件
- 工具、参数策略、观察结果、证据要求
- 修复措施、缓解措施
- 文档、版本、chunk

LLM 可以负责提出实体和关系候选，但必须：

- 经过结构化 schema 校验
- 带 chunk 来源
- 保留提取模型和置信度
- 低置信度关系不自动成为已确认事实
- 文档更新后可完整重建

图谱抽取使用两阶段流程：

1. 结构化来源先产生确定性实体，例如 frontmatter、CVE、产品、版本、协议、工具和章节信息。
2. LLM 使用 LangChain structured output 提出实体/关系候选，输出必须包含实体类型、规范名、别名、关系 predicate、chunk ID、原文 span、模型、prompt 版本和 confidence。

候选经过 Pydantic/JSON Schema、实体规范化、关系 ontology、chunk span 校验和去重后写入 SQL。低置信度候选保留为 candidate，不自动升级为 confirmed；Neo4j 只投影符合发布策略的记录。任务资产/证据图与全局知识图谱使用不同 namespace，任务观测只有经过审核沉淀为 Knowledge 或 Skill 后才进入全局图。

**Agent 贯通**

Agent 不会在启动时把整个知识库塞入上下文，而是通过统一工具按需读取：

- `knowledge.search`
- `knowledge.get_chunk`
- `knowledge.get_section`
- `knowledge.graph_expand`
- `knowledge.verify_citation`
- `knowledge.get_document_metadata`

工具语义：

- `knowledge.search`：混合召回，返回引用、排名、rewrite/rerank/通道 trace 和受预算约束的相邻/父章节上下文。
- `knowledge.get_chunk`：按 source/version/chunk 精确读取，校验哈希与生命周期。
- `knowledge.get_section`：按 `parent_section_id` 顺序重组父章节，并受 token/字符预算约束。
- `knowledge.graph_expand`：从已知实体进行限定 hop、relation type 和结果数的扩展，所有路径返回 chunk provenance。
- `knowledge.verify_citation`：确认 document version、chunk hash、active generation 和对象哈希仍一致。
- `knowledge.get_document_metadata`：返回版本、可信级别、TTL、解析器、切分器、generation 和副本状态，不返回 secret。

每个 LangGraph 节点在执行前经过统一 Context Assembly：

- 当前任务目标和授权范围
- 当前阶段和 Agent 角色
- 用户强制加载的知识
- 自动检索的候选知识
- 已加载 Skills
- 最近工具观察结果
- Evidence Judge 的证据要求
- token 预算和缓存状态

LLM 可以自行决定继续检索、读取完整章节或使用图谱扩展。系统负责提供可靠工具、边界、引用和预算，不用写死规则替代 LLM 决策。

每个会话维护 `KnowledgeRetrievalGuard`：默认限制检索轮次、累计返回 token、单次超时和连续失败次数；超时或连续失败打开 circuit breaker。工具返回结构化摘要、citation 和 retrieval trace，长文本通过 `get_chunk/get_section` 按需读取，不把完整文档直接塞入 prompt。

RAG 内容只能作为“测试知识和决策依据”，不能作为目标存在漏洞的证据。Evidence Judge 必须区分：

- 知识库说某技术可能存在某漏洞
- 工具在当前目标观察到了什么
- 当前证据是否足以确认结论

**在线内容进入知识库**

系统不依赖搜索 API。用户或 Agent 可以提供 URL，由内置 HTTP 获取能力抓取页面，之后走完全相同的流程：

```
HTTP 获取 -> 保存原始响应/正文 -> 提取 Markdown
-> chunk -> embedding -> OpenSearch -> Neo4j
```

网络来源默认标为未审核，并记录 URL、抓取时间、响应哈希和 TTL。用户审核后才能提升可信等级。

**动态与持续更新**

知识库不是一次性导入后永久不变。所有来源统一进入 versioned ingestion pipeline，并按来源类型使用不同更新策略：

- Web 上传和手动创建：用户再次上传同一 `document_id/source_id` 时比较原始对象 SHA-256；内容相同只记录审计，不重复解析和嵌入，内容变化创建单调递增的新版本。
- URL 来源：保存 URL、ETag、Last-Modified、响应哈希、抓取时间、TTL 和审核状态。到期后由 scheduler 使用条件请求刷新；304 只更新 freshness，200 且内容变化才创建新版本。
- 本地 Knowledge 目录：使用成熟文件 watcher 或周期性 manifest scan 发现新增、修改和删除；稳定等待文件写入完成后再摄取，避免读取半写文件。删除默认转为 disabled/tombstone，不直接删除历史对象。
- Agent 在线获取：Agent 可以将有价值的 URL 或文档提交为待审核来源；网络内容默认 `network_untrusted`，不会自动变为高可信全局知识。
- 外部上游源：保存上游版本、commit/release、同步时间和来源签名；上游更新进入草稿或待审核状态，不能静默覆盖 operator-reviewed 版本。

持续更新流程：

```
source watcher / scheduler / user upload / Agent proposal
-> content fingerprint + conditional fetch
-> no-op / create version
-> parse + chunk + candidate generation
-> embedding + BM25 + graph projection
-> validation + publish active generation
-> expire old replicas + preserve history
```

实现要求：

- 使用 durable ingestion job + outbox，不依赖 Web 请求进程一次性完成长任务；进程重启后可以从 checkpoint 重试。
- 每个阶段幂等，以 `document_id + version + stage + config_version` 作为幂等键，避免重试产生重复 chunk、向量或图关系。
- 更新使用 diff-aware 流程：未变化 chunk 复用已有 embedding；新增/修改 chunk 重新嵌入；删除 chunk 在新 generation 中移除。是否增量执行不改变 generation 原子发布语义。
- URL 刷新采用带抖动的 backoff、最大重试和 circuit breaker；连续失败时保留最后可用版本并标记 stale/degraded，不清空知识。
- TTL 到期不等于删除：检索默认排除 expired，用户或 Agent 可显式请求查看；审核、刷新或回滚后恢复。
- Parser、chunker、embedding、reranker、ontology 或索引参数变化都写入 config version。影响存量结果时创建 rebuild job，不在旧 generation 上原地混写。
- Web 展示来源的 active/latest version、freshness、下次刷新时间、最近 job、失败原因、副本 generation 和待审核状态，并提供暂停刷新、立即刷新、停用、回滚和重建。
- 调度器只负责何时更新和可靠重试，不写死 Agent 对知识内容的判断；LLM 可建议导入或审核，但发布与可信等级变化保留可审计状态。

**图数据库详细设计**

PostgreSQL 与 Neo4j 的职责必须区分：

- PostgreSQL 保存权威实体候选、规范实体、别名、关系、mention、confidence、review status、valid time、document/version/chunk provenance 和 generation。
- Neo4j 保存从 SQL 发布记录生成的查询投影，不是唯一事实源；可以删除后按 generation 完整重建。
- 每个 Neo4j 节点和关系都带稳定 ID、namespace、generation、source_id、document_version、chunk_id、content hash、confidence 和 review status。

建议的全局图节点包括 `Technology`、`Product`、`Version`、`Service`、`Protocol`、`Vulnerability`、`CVE`、`AttackTechnique`、`Prerequisite`、`Tool`、`ValidationMethod`、`EvidenceRequirement`、`Mitigation`、`Document`、`DocumentVersion` 和 `Chunk`。关系使用受控 ontology，例如：

- `PRODUCT_HAS_VERSION`
- `PRODUCT_EXPOSES_SERVICE`
- `SERVICE_USES_PROTOCOL`
- `VERSION_AFFECTED_BY`
- `VULNERABILITY_HAS_CVE`
- `VULNERABILITY_REQUIRES`
- `TOOL_VALIDATES`
- `FINDING_REQUIRES_EVIDENCE`
- `MITIGATES`
- `MENTIONED_IN`
- `DERIVED_FROM`

实体解析与消歧：

- 先执行大小写、Unicode、厂商/产品别名、CVE 和版本格式规范化，再用确定性键匹配。
- 对无法确定是否同一实体的候选保留独立 candidate，并记录 possible-match；不由一次 LLM 输出自动合并全局实体。
- 实体合并和拆分必须产生审计事件，旧 ID 保留 redirect/alias，避免历史 citation 失效。
- 文档更新时按 source/version 撤销旧 generation 的 mentions/relations，再发布新投影；共享规范实体只有在没有其他有效 provenance 时才成为孤立可清理节点。
- 关系支持 `valid_from`、`valid_to` 和版本范围，避免“某旧版本受影响”被错误推广到所有版本。

图检索：

- Query 中识别的产品、服务、CVE、技术和工具先映射规范实体，再执行默认一跳、最多两跳的受限扩展。
- 调用必须指定允许的 relation types、hop、结果上限和 token budget，禁止无界遍历。
- 图路径本身只提供候选解释，最终必须回到有效 document/version/chunk citation；没有 chunk provenance 的路径不进入 Agent 上下文。
- 图候选作为独立 RRF 通道，不把图距离或 confidence 直接与 BM25/cosine 原始分数相加。

任务资产/证据图与全局知识图使用独立 label/namespace 和生命周期：任务图保存本次授权目标的 observation/evidence；全局图保存可复用、经审核的知识。两者可在当前任务查询时联合分析，但任务图数据不会自动写入全局图，只有经过报告/Skill/Knowledge 审核沉淀后才发布。

**生产组件选择**

- Agent 编排：LangGraph / LangChain
- API：FastAPI
- 主数据：PostgreSQL + SQLAlchemy/Alembic
- 向量：pgvector
- 全文与混合召回：OpenSearch
- 图数据库：Neo4j
- 对象存储：本地 CAS，生产使用 MinIO/S3 + `boto3`
- 文档解析：MarkItDown、pdfplumber、pypdf、python-docx
- 切分：LangChain text splitters
- 代码切分：`tree-sitter-language-pack`，失败时回退 LangChain language-aware splitter
- 语义切分：LangChain `SemanticChunker`，仅在真实 embedding provider 可用时启用
- 嵌入：Ollama `bge-m3`
- 重排：可选 `bge-reranker-v2-m3`
- 前端：Ant Design、TanStack Query、React Markdown、Cytoscape.js/AntV G6

原始文档可追溯，SQL 主数据完整，搜索和图谱是可重建副本，检索结果落实到 chunk 与 citation，并通过统一工具和 Context Assembly 真正进入 Agent 决策闭环。

**最终验收标准**

- Web 可完成对象存储、PostgreSQL/pgvector、OpenSearch、Neo4j、Embedding 和 reranker 的配置、密钥安全保存、连接测试、需重启提示和重建操作。
- 上传 PDF/Word/Markdown/HTML/TXT/代码或导入 URL 后，原始对象保留，版本/job/解析/chunk/generation 可追踪；更新失败时旧 active version 继续可检索。
- URL TTL/ETag/Last-Modified 刷新、本地目录发现、重复内容去重、失败重试、暂停更新、停用、重新启用、回滚和 reindex 具备明确生命周期。
- 更新、停用、回滚和重建后，PG、OpenSearch、Neo4j 不会暴露跨 generation 混合结果。
- PostgreSQL 明确存在并使用配置的 HNSW 索引；SQLite 明确标记为精确初验后端。
- 切分测试覆盖标题章节、长普通文本、表格、代码函数、父章节重组、字符偏移和确定性 chunk ID。
- 检索测试能看到原始 query、rewrite variants、BM25、pgvector、图谱、RRF、reranker 和上下文扩展 trace；reranker/OpenSearch/Neo4j 故障有明确降级路径。
- 图谱测试覆盖结构化与 LLM candidate、schema 校验、实体消歧、低置信度不自动确认、版本撤销、generation 重建、hop 限制和 chunk provenance。
- Agent 可实际调用六个 `knowledge.*` 工具；单会话检索轮次、token、超时和熔断真实生效。
- 所有 Knowledge 返回都带 `information_source=knowledge`、citation、document version 和 chunk hash；Evidence Judge 不把它计为目标侧 observation/evidence。
- 使用离线 golden queries 记录 Recall@K、MRR、nDCG、citation correctness、平均上下文 token；ANN 额外记录与精确基准的 Recall/latency/资源指标。
- 前端使用 TanStack Query 作为远程状态来源，上传、表格、抽屉、Markdown 和图谱使用成熟组件，中英文 key-based i18n 完整。
- 通过 recorded provider + fake embedding/reranker/OpenSearch/Neo4j + SQLite 跑 Windows 完整流程，再到 Kali 使用 PostgreSQL/pgvector、OpenSearch、Neo4j、MinIO/Ollama 做实机验证。

**当前验收状态（2026-07-27）**

本节区分“Windows 已验证的产品逻辑”与“必须在 Kali/生产组件上完成的实机验证”。Windows 通过不代表外部生产后端的性能已经得到证明，但表示从 Web、API、持久化、Agent 工具到审计状态的理论闭环已经具备。

| 能力 | Windows 已验证 | Kali / 生产环境待验证 |
| --- | --- | --- |
| 原始对象与文档生命周期 | Local CAS 内容寻址保存；Markdown 创建、文件上传契约、URL 导入；异步 durable ingestion；版本更新、停用、恢复、回滚、重试、立即刷新、暂停/恢复自动刷新；旧 active version 在新版本失败时继续服务 | MinIO/S3 凭据、TLS、容量、并发和故障恢复 |
| 动态更新 | URL TTL、ETag/Last-Modified、内容哈希、条件刷新；本地 Knowledge inbox manifest scan；删除转 tombstone；后台 maintenance daemon 可重启继续 | 长时间 scheduler 稳定性、网络抖动、生产级 backoff 与大批量增量更新 |
| 解析与切分 | PDF/Word/Markdown/HTML/TXT/代码解析路由和结构/语义/AST/递归回退已有单元测试；父子 chunk、稳定 chunk ID、offset/hash/config version 可追踪 | 使用 Kali 完整可选依赖和真实大文档语料做质量、内存及吞吐基准 |
| SQL 主数据 | SQLite SQL schema、文档/job/chunk/generation/图谱候选/评测记录已验证；SQLite 明确显示为精确/降级初验，不伪装 pgvector | PostgreSQL migration、事务并发、连接池、备份恢复 |
| 稠密向量 | Embedding/pgvector 配置、连接探测、索引迁移契约、generation 一致性与降级状态已实现 | Ollama `bge-m3` 实际嵌入；pgvector HNSW 创建与探测；`ef_search`、Recall/latency/资源基准；模型维度变更重建 |
| BM25 | SQLite 环境使用 SQL BM25/关键词通道；Web 明确显示 OpenSearch 未启用的降级状态；OpenSearch 配置和连接测试已实现 | OpenSearch 索引模板、别名原子切换、BM25 召回质量、停用/回滚/generation 一致性 |
| 知识图谱 | SQL 权威图谱、确定性实体、结构化候选、人工审核、generation 重建、Cytoscape 可视化、受限 hop 扩展和 chunk provenance 已验证；只有实体无关系边时仍返回 citation | Neo4j 投影、删除后全量重建、投影切换、复杂关系查询与生产数据规模 |
| 混合检索 | `BM25 + semantic_tfidf + graph + RRF`、Query Rewrite 契约、上下文扩展、token 预算、citation 和 trace 已通过真实 Web 操作验证；内部状态已本地化展示 | `BM25 + pgvector + Neo4j + reranker` 全生产通道组合与故障注入 |
| Golden Query 评测 | Web 可从真实检索结果勾选正确 chunk、构建数据集、运行并持久化 Recall@K、MRR、nDCG、citation correctness、平均上下文 Token、P95 延迟和历史记录 | ANN 与精确基准对照、真实语料集扩充、持续回归阈值和资源指标 |
| Agent 贯通 | 六个 Knowledge tools 已进入 production Tool Runtime；长内容按需读取；单会话轮次/token/超时/熔断生效；旧 `knowledge_load` 已从可执行代码删除 | 使用真实 LLM provider 进行多轮自主检索、图扩展、citation verify 和失败恢复 |
| Evidence 隔离 | 所有 Knowledge 返回保持 `information_source=knowledge`、`evidence_eligible=false`；Evidence Judge 不把知识库结论当目标侧 observation | Kali 实战任务中复核复杂报告和跨 Agent 交接不会混淆两类来源 |
| Web 设置 | 数据库、Embedding、向量索引、reranker、OpenSearch、Neo4j、Local CAS/S3 配置、密钥持久化、连接测试、重启/重建提示已产品化；中文/英文走 key-based i18n | 各真实服务地址、凭据、TLS 和迁移操作的现场验证 |

本轮 Windows 集中验证结果：Knowledge/Agent Framework/Worker 107 项、Control Plane API 104 项、LLM-first orchestration 106 项、前端 API 契约 1 项全部通过；Python `compileall`、Web TypeScript typecheck、i18n contract 和 production build 全部通过。Web 真实操作已覆盖文档摄取、版本更新/回滚/停用/恢复、URL 刷新控制、混合检索、图谱候选审核、图谱 Canvas、实体 citation、Golden Query 评测以及 Knowledge 后端配置检查。

因此，RAG + 知识图谱模块在 Windows 可完成范围内已达到 Kali 部署前的理论收口。剩余项属于 PostgreSQL/pgvector、OpenSearch、Neo4j、MinIO/S3、Ollama `bge-m3`、reranker 和真实 LLM/tool 环境的实机验证，不能在 Windows SQLite 初验结果上宣称已经完成生产性能验收。
