import type { Dispatch, SetStateAction } from "react";
import { Button, Form, Input, InputNumber, Select, Space, Switch } from "antd";

import { Badge, Empty, Panel } from "./ui";
import { AdvancedSection } from "./product-workspace";
import { useI18n } from "../i18n";
import { compact } from "../ui-format";
import type {
  EngagementKnowledgeOnlineSearchResponse,
  KnowledgeCatalogEntry,
  KnowledgeIndexRunRecord,
  KnowledgeSearchHit,
  KnowledgeSourceDiffResponse,
  KnowledgeSourceVersionRecord,
} from "../types";

export interface KnowledgeFormState {
  query: string;
  sourceId: string;
  title: string;
  summary: string;
  tags: string;
  sourceType: string;
  status: string;
  trustLevel: string;
  body: string;
}

export interface KnowledgeOnlineFormState {
  query: string;
  maxResults: string;
  ttlSeconds: string;
  persistResults: boolean;
  status: string;
  tags: string;
}

export interface KnowledgeVersionState {
  sourceId: string;
  versions: KnowledgeSourceVersionRecord[];
  diff?: KnowledgeSourceDiffResponse | null;
}

type RunAction = (action: () => Promise<unknown> | unknown, label?: string) => void;

function makeStatusLabel(locale: string) {
  return (status: string) =>
    locale === "zh-CN"
      ? ({
          active: "启用",
          disabled: "停用",
          deprecated: "废弃",
          draft: "草稿",
          rejected: "已拒绝",
          trusted: "可信",
          untrusted: "不可信",
          builtin_reviewed: "内置已审核",
          network_untrusted: "网络来源，未信任",
          expired: "过期",
          fresh: "新鲜",
          stale: "已过期",
          not_applicable: "不适用",
          superseded: "已被替代",
          current: "当前版本",
        }[status] || status)
      : status;
}

function sourceTypeLabel(value: string | null | undefined, L: (zh: string, en: string) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, [string, string]> = {
    builtin: ["内置知识", "built-in"],
    web: ["网页引用", "web citation"],
    manual: ["手动导入", "manual"],
    imported_file: ["导入文件", "imported file"],
    document: ["文档资料", "document"],
    playbook: ["Playbook", "playbook"],
    tool_doc: ["工具文档", "tool doc"],
  };
  const label = labels[normalized];
  return label ? L(label[0], label[1]) : value || L("知识源", "source");
}

function knowledgeTagLabel(value: string | null | undefined, L: (zh: string, en: string) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, [string, string]> = {
    evidence: ["证据", "evidence"],
    reporting: ["报告", "reporting"],
    scope: ["Scope", "scope"],
    direct_http: ["网页获取", "web retrieval"],
    "direct-http": ["网页获取", "web retrieval"],
    network_context: ["联网引用", "network context"],
    "network-context": ["联网引用", "network context"],
    nuclei: ["Nuclei", "Nuclei"],
    web: ["Web", "Web"],
  };
  const label = labels[normalized];
  return label ? L(label[0], label[1]) : value || "-";
}

function knowledgeBackendLabel(value: string | null | undefined, L: (zh: string, en: string) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, [string, string]> = {
    postgresql_pgvector: ["PostgreSQL/pgvector", "PostgreSQL/pgvector"],
    postgres: ["PostgreSQL/pgvector", "PostgreSQL/pgvector"],
    pgvector: ["PostgreSQL/pgvector", "PostgreSQL/pgvector"],
    sqlite: ["SQLite 轻量模式", "SQLite fallback"],
    memory: ["内存模式", "memory"],
  };
  const label = labels[normalized];
  return label ? L(label[0], label[1]) : value || "-";
}

export function KnowledgeGatewayPanel({
  knowledgeForm,
  setKnowledgeForm,
  knowledgeOnlineForm,
  setKnowledgeOnlineForm,
  runAction,
  searchKnowledge,
  runOnlineKnowledgeSearch,
  lastOnlineSearch,
  knowledgeNotice,
  knowledgeHits,
  selectedKnowledgeRefs,
  toggleKnowledgeForMission,
  knowledgeIndexRuns,
}: {
  knowledgeForm: KnowledgeFormState;
  setKnowledgeForm: Dispatch<SetStateAction<KnowledgeFormState>>;
  knowledgeOnlineForm: KnowledgeOnlineFormState;
  setKnowledgeOnlineForm: Dispatch<SetStateAction<KnowledgeOnlineFormState>>;
  runAction: RunAction;
  searchKnowledge: (useContext: boolean) => Promise<unknown> | unknown;
  runOnlineKnowledgeSearch: () => Promise<unknown> | unknown;
  lastOnlineSearch: EngagementKnowledgeOnlineSearchResponse | null;
  knowledgeNotice: string;
  knowledgeHits: KnowledgeSearchHit[];
  selectedKnowledgeRefs: string[];
  toggleKnowledgeForMission: (sourceId: string) => Promise<unknown> | unknown;
  knowledgeIndexRuns: KnowledgeIndexRunRecord[];
}) {
  const { locale } = useI18n();
  const L = (zh: string, en: string) => (locale === "zh-CN" ? zh : en);
  const statusLabel = makeStatusLabel(locale);
  const latestIndex = knowledgeIndexRuns[0] || null;
  const onlineResultCount = lastOnlineSearch?.search?.results?.length || 0;

  return (
    <Panel title={L("Knowledge 检索", "Knowledge Search")} eyebrow={L("RAG 与联网引用", "RAG and online citations")} span="span-6">
      <div className="product-toolbar">
        <div>
          <h3>{L("给 Agent 的上下文检索", "Context retrieval for Agents")}</h3>
          <p className="muted">{compact(knowledgeNotice, 150)}</p>
        </div>
      </div>
      <div className="product-card-grid three compact-context-grid">
        <section className="product-feature-card">
          <strong>{L("任务检索", "Task retrieval")}</strong>
          <p>{knowledgeHits.length ? L(`最近返回 ${knowledgeHits.length} 条上下文`, `${knowledgeHits.length} recent context hits`) : L("等待检索或任务执行", "Waiting for retrieval or task execution")}</p>
        </section>
        <section className="product-feature-card">
          <strong>{L("向量索引", "Embedding index")}</strong>
          <p>
            {latestIndex
              ? `${knowledgeBackendLabel(latestIndex.backend, L)} · ${latestIndex.chunk_count} ${L("片段", "chunks")} · ${
                  latestIndex.embedding_provider || L("无向量模型", "no embedding")
                }`
              : L("尚未建立索引", "No index yet")}
          </p>
        </section>
        <section className="product-feature-card">
          <strong>{L("联网引用", "Network citations")}</strong>
          <p>{onlineResultCount ? L(`${onlineResultCount} 条最近结果`, `${onlineResultCount} recent results`) : L("内置网页获取可按需使用", "Built-in webpage retrieval is available on demand")}</p>
        </section>
      </div>
      <Form layout="vertical" component="div" className="settings-antd-form knowledge-search-form">
        <Form.Item label={L("检索问题", "Search query")}>
          <Input value={knowledgeForm.query} onChange={(event) => setKnowledgeForm({ ...knowledgeForm, query: event.target.value })} />
        </Form.Item>
      </Form>
      <Space wrap>
        <Button type="primary" onClick={() => runAction(() => searchKnowledge(false), L("Knowledge 检索失败", "Knowledge search failed"))}>
          {L("检索知识库", "Search knowledge")}
        </Button>
        <Button onClick={() => runAction(() => searchKnowledge(true), L("上下文检索失败", "Context search failed"))}>
          {L("结合当前任务", "Use current context")}
        </Button>
      </Space>

      <div className="product-card-grid">
        <section className="product-feature-card">
          <div className="worker-report-head">
            <h3>{L("最近命中", "Recent hits")}</h3>
            <Badge tone={knowledgeHits.length ? "ok" : "neutral"}>{knowledgeHits.length}</Badge>
          </div>
          <div className="table-shell compact-table">
            <table>
              <thead>
                <tr>
                  <th>{L("来源", "Source")}</th>
                  <th>{L("内容摘要", "Snippet")}</th>
                  <th>{L("可信度 / 新鲜度", "Trust / Freshness")}</th>
                  <th>{L("分数", "Score")}</th>
                  <th>{L("当前任务", "Mission")}</th>
                </tr>
              </thead>
              <tbody>
                {knowledgeHits.length ? (
                  knowledgeHits.slice(0, 6).map((hit) => (
                    <tr key={`${hit.source.source_id}:${hit.chunk.chunk_id}`}>
                      <td>
                        <strong>{hit.source.title || L("未命名来源", "Untitled source")}</strong>
                        <br />
                        <small>{sourceTypeLabel(hit.source.source_type, L)}</small>
                      </td>
                      <td>{compact(hit.chunk.text, 110)}</td>
                      <td>
                        {statusLabel(hit.citation.trust_level)} / {statusLabel(hit.citation.ttl_state)}
                      </td>
                      <td>{hit.score}</td>
                      <td>
                        <Button
                          size="small"
                          type={selectedKnowledgeRefs.includes(hit.source.source_id) ? "primary" : "default"}
                          onClick={() =>
                            runAction(
                              () => toggleKnowledgeForMission(hit.source.source_id),
                              L("更新任务 Knowledge 失败", "Update Mission Knowledge failed"),
                            )
                          }
                        >
                          {selectedKnowledgeRefs.includes(hit.source.source_id)
                            ? L("已加入", "Attached")
                            : L("加入任务", "Attach")}
                        </Button>
                      </td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td colSpan={5}>{L("暂无检索结果。", "No search hit yet.")}</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>
      </div>

      <AdvancedSection
        title={L("网页获取与网络引用", "Webpage retrieval and network citations")}
        description={L(
          "用于手动补充网页引用；Agent 执行时也可以通过内置联网能力按需获取页面并保留来源。",
          "Manually add webpage citations here. During execution, the Agent can also fetch pages on demand and keep source references.",
        )}
        className="knowledge-network-section"
      >
        <Form className="knowledge-network-form" layout="vertical" component="div" requiredMark={false}>
          <div className="knowledge-network-fields">
            <div className="callout knowledge-network-capability">
              <strong>{L("内置联网能力", "Network capability")}</strong>
              <span>{L("Agent 可按需获取网页内容，并把来源作为可追溯引用。", "The Agent can fetch webpages on demand and keep them as traceable citations.")}</span>
            </div>
            <Form.Item label={L("最大结果数", "Max results")}>
              <InputNumber
                min={1}
                max={20}
                controls={false}
                value={Number(knowledgeOnlineForm.maxResults) || 1}
                onChange={(value) => setKnowledgeOnlineForm({ ...knowledgeOnlineForm, maxResults: String(value ?? 1) })}
              />
            </Form.Item>
            <Form.Item label={L("引用有效期（秒）", "Citation lifetime seconds")}>
              <InputNumber
                min={60}
                max={31_536_000}
                controls={false}
                value={Number(knowledgeOnlineForm.ttlSeconds) || 60}
                onChange={(value) => setKnowledgeOnlineForm({ ...knowledgeOnlineForm, ttlSeconds: String(value ?? 60) })}
              />
            </Form.Item>
            <Form.Item label={L("标签", "Tags")}>
              <Input
                value={knowledgeOnlineForm.tags}
                onChange={(event) => setKnowledgeOnlineForm({ ...knowledgeOnlineForm, tags: event.target.value })}
              />
            </Form.Item>
          </div>
          <Form.Item className="knowledge-network-query" label={L("URL 或网页查询", "URL or web query")}>
            <Input
              value={knowledgeOnlineForm.query}
              onChange={(event) => setKnowledgeOnlineForm({ ...knowledgeOnlineForm, query: event.target.value })}
            />
          </Form.Item>
          <div className="knowledge-network-actions">
            <Space className="knowledge-persist-control" size={8}>
              <Switch
                size="small"
                checked={knowledgeOnlineForm.persistResults}
                onChange={(checked) => setKnowledgeOnlineForm({ ...knowledgeOnlineForm, persistResults: checked })}
              />
              <span>{L("写入运行时 Knowledge", "Persist results into runtime Knowledge")}</span>
            </Space>
            <Button type="primary" onClick={() => runAction(runOnlineKnowledgeSearch, L("网页获取失败", "Webpage retrieval failed"))}>
              {L("获取并导入", "Fetch and ingest")}
            </Button>
          </div>
        </Form>
        {lastOnlineSearch ? (
          <ul className="compact-list knowledge-network-results">
            {lastOnlineSearch.search.results.slice(0, 3).map((result) => (
              <li key={result.result_id}>
                <strong>{result.title}</strong>
                <small>
                  {compact(result.url, 96)}
                </small>
              </li>
            ))}
          </ul>
        ) : null}
      </AdvancedSection>

      <AdvancedSection title={L("索引运行记录", "Index runs")} className="">
        <div className="table-shell compact-table">
          <table>
            <thead>
              <tr>
                <th>{L("创建时间", "Created")}</th>
                <th>{L("存储", "Backend")}</th>
                <th>{L("来源", "Sources")}</th>
                <th>{L("片段", "Chunks")}</th>
                <th>{L("向量", "Embeddings")}</th>
              </tr>
            </thead>
            <tbody>
              {knowledgeIndexRuns.length ? (
                knowledgeIndexRuns.slice(0, 5).map((run) => (
                  <tr key={run.index_id}>
                    <td>{compact(run.created_at, 24)}</td>
                    <td>
                      {knowledgeBackendLabel(run.backend, L)}
                      <br />
                      <small>
                        {run.embedding_provider || L("无向量模型", "no embedding")} {run.embedding_model || ""}
                      </small>
                    </td>
                    <td>{run.source_count}</td>
                    <td>{run.chunk_count}</td>
                    <td>{run.embedding_count}</td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={5}>{L("暂无索引记录。配置知识库存储后可重建索引。", "No index run yet. Configure Knowledge storage and rebuild the index.")}</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </AdvancedSection>
    </Panel>
  );
}

export function KnowledgeCatalogPanel({
  knowledgeForm,
  setKnowledgeForm,
  knowledgeStatuses,
  runAction,
  importKnowledgeSource,
  refreshKnowledgeCatalog,
  reindexKnowledge,
  updateKnowledgeStatus,
  loadKnowledgeVersions,
  diffKnowledgeAgainstCurrent,
  rollbackKnowledgeSource,
  knowledgeCatalog,
  knowledgeVersionState,
}: {
  knowledgeForm: KnowledgeFormState;
  setKnowledgeForm: Dispatch<SetStateAction<KnowledgeFormState>>;
  knowledgeStatuses: string[];
  runAction: RunAction;
  importKnowledgeSource: () => Promise<unknown> | unknown;
  refreshKnowledgeCatalog: () => Promise<unknown> | unknown;
  reindexKnowledge: () => Promise<unknown> | unknown;
  updateKnowledgeStatus: (sourceId: string, status: string) => Promise<unknown> | unknown;
  loadKnowledgeVersions: (sourceId: string) => Promise<unknown> | unknown;
  diffKnowledgeAgainstCurrent: (sourceId: string, versionId: string) => Promise<unknown> | unknown;
  rollbackKnowledgeSource: (sourceId: string, versionId: string) => Promise<unknown> | unknown;
  knowledgeCatalog: KnowledgeCatalogEntry[];
  knowledgeVersionState: KnowledgeVersionState;
}) {
  const { locale } = useI18n();
  const L = (zh: string, en: string) => (locale === "zh-CN" ? zh : en);
  const statusLabel = makeStatusLabel(locale);

  return (
    <Panel title={L("Knowledge 目录", "Knowledge Catalog")} eyebrow={L("知识维护", "Knowledge maintenance")} span="span-6">
      <div className="product-toolbar">
        <div>
          <h3>{L("可维护知识源", "Maintainable sources")}</h3>
          <p className="muted">
            {L("管理启用、停用、版本和索引重建。", "Manage source status, versions and index rebuilds.")}
          </p>
        </div>
        <Space wrap>
          <Button onClick={() => runAction(refreshKnowledgeCatalog, L("刷新 Catalog 失败", "Catalog refresh failed"))}>
            {L("刷新", "Refresh")}
          </Button>
          <Button type="primary" onClick={() => runAction(reindexKnowledge, L("重建索引失败", "Reindex failed"))}>
            {L("重建索引", "Rebuild index")}
          </Button>
        </Space>
      </div>

      <div className="table-shell compact-table">
        <table>
          <thead>
            <tr>
              <th>{L("来源", "Source")}</th>
              <th>{L("状态", "Status")}</th>
              <th>{L("片段", "Chunks")}</th>
              <th>{L("动作", "Actions")}</th>
            </tr>
          </thead>
          <tbody>
            {knowledgeCatalog.length ? (
              knowledgeCatalog.map((entry) => (
                <tr key={entry.source.source_id}>
                  <td>
                    <strong>{entry.source.title || L("未命名来源", "Untitled source")}</strong>
                    <br />
                    <small>
                      {sourceTypeLabel(entry.source.source_type, L)} · {[...new Set(entry.source.tags?.map((tag) => knowledgeTagLabel(tag, L)) || [])].slice(0, 3).join(", ") || L("无标签", "no tags")}
                    </small>
                  </td>
                  <td>
                    <Badge tone={entry.source.status}>{statusLabel(entry.source.status)}</Badge>
                  </td>
                  <td>{entry.chunk_count}</td>
                  <td>
                    {["active", "disabled", "deprecated"].map((status) => (
                      <Button
                        size="small"
                        key={status}
                        disabled={entry.source.status === status}
                        onClick={() => runAction(() => updateKnowledgeStatus(entry.source.source_id, status))}
                      >
                        {statusLabel(status)}
                      </Button>
                    ))}
                    <Button
                      size="small"
                      onClick={() => runAction(() => loadKnowledgeVersions(entry.source.source_id), L("加载知识版本失败", "Load knowledge versions failed"))}
                    >
                      {L("版本", "Versions")}
                    </Button>
                  </td>
                </tr>
              ))
            ) : (
              <tr>
                <td colSpan={4}>{L("暂无知识源。", "No catalog entry yet.")}</td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      <AdvancedSection title={L("导入或更新知识源", "Import or update a source")} className="">
        <Form layout="vertical" component="div" className="settings-antd-form">
          <div className="form-grid two-col antd-form-grid">
            <Form.Item label={L("来源标识", "Source ID")}>
              <Input value={knowledgeForm.sourceId} onChange={(event) => setKnowledgeForm({ ...knowledgeForm, sourceId: event.target.value })} />
            </Form.Item>
            <Form.Item label={L("标题", "Title")}>
              <Input value={knowledgeForm.title} onChange={(event) => setKnowledgeForm({ ...knowledgeForm, title: event.target.value })} />
            </Form.Item>
            <Form.Item label={L("标签", "Tags")}>
              <Input value={knowledgeForm.tags} onChange={(event) => setKnowledgeForm({ ...knowledgeForm, tags: event.target.value })} />
            </Form.Item>
            <Form.Item label={L("状态", "Status")}>
              <Select
                value={knowledgeForm.status}
                onChange={(value) => setKnowledgeForm({ ...knowledgeForm, status: value })}
                options={knowledgeStatuses.map((status) => ({ value: status, label: statusLabel(status) }))}
              />
            </Form.Item>
          </div>
          <Form.Item label={L("摘要", "Summary")}>
            <Input value={knowledgeForm.summary} onChange={(event) => setKnowledgeForm({ ...knowledgeForm, summary: event.target.value })} />
          </Form.Item>
          <Form.Item label={L("正文", "Body")}>
            <Input.TextArea autoSize={{ minRows: 8, maxRows: 18 }} value={knowledgeForm.body} onChange={(event) => setKnowledgeForm({ ...knowledgeForm, body: event.target.value })} />
          </Form.Item>
          <Button type="primary" onClick={() => runAction(importKnowledgeSource, L("导入 Knowledge 失败", "Import knowledge failed"))}>
            {L("导入/更新来源", "Import/update source")}
          </Button>
        </Form>
      </AdvancedSection>

      {knowledgeVersionState.sourceId ? (
        <AdvancedSection title={L("版本历史", "Version history")} className="" defaultOpen>
          <p className="muted">
            {L("当前来源", "Current source")} {compact(knowledgeVersionState.sourceId, 48)}
          </p>
          <div className="table-shell compact-table">
            <table>
              <thead>
                <tr>
                  <th>{L("版本", "Version")}</th>
                  <th>{L("状态", "Status")}</th>
                  <th>{L("更新时间", "Updated")}</th>
                  <th>{L("动作", "Actions")}</th>
                </tr>
              </thead>
              <tbody>
                {knowledgeVersionState.versions.length ? (
                  knowledgeVersionState.versions.map((version) => (
                    <tr key={version.version_id}>
                      <td>
                        {version.source_version}
                        {version.is_current ? <Badge tone="ok">{statusLabel("current")}</Badge> : null}
                        <br />
                        <small>{L("内容指纹在高级审计中保留", "Fingerprint kept in audit details")}</small>
                      </td>
                      <td>{statusLabel(version.status)}</td>
                      <td>{compact(version.archived_at || version.updated_at || "-", 24)}</td>
                      <td>
                        {!version.is_current ? (
                          <>
                            <Button
                              size="small"
                              onClick={() =>
                                runAction(
                                  () => diffKnowledgeAgainstCurrent(knowledgeVersionState.sourceId, version.version_id),
                                  L("Knowledge diff 失败", "Knowledge diff failed"),
                                )
                              }
                            >
                              {L("对比", "Diff")}
                            </Button>
                            <Button
                              size="small"
                              onClick={() =>
                                runAction(
                                  () => rollbackKnowledgeSource(knowledgeVersionState.sourceId, version.version_id),
                                  L("Knowledge 回滚失败", "Knowledge rollback failed"),
                                )
                              }
                            >
                              {L("回滚", "Rollback")}
                            </Button>
                          </>
                        ) : (
                          <span className="muted">{L("当前文件", "active file")}</span>
                        )}
                      </td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td colSpan={4}>{L("暂无版本历史。导入或更新运行时来源后会创建历史。", "No version history yet.")}</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
          {knowledgeVersionState.diff ? <pre className="code-block">{knowledgeVersionState.diff.unified_diff || "No changes."}</pre> : null}
        </AdvancedSection>
      ) : null}
    </Panel>
  );
}
