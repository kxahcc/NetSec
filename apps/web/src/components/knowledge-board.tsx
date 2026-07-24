import type { Dispatch, SetStateAction } from "react";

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
  provider: string;
  query: string;
  maxResults: string;
  baseUrl: string;
  apiKeyEnv: string;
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
          trusted: "可信",
          untrusted: "不可信",
          expired: "过期",
          current: "当前版本",
        }[status] || status)
      : status;
}

export function KnowledgeGatewayPanel({
  knowledgeForm,
  setKnowledgeForm,
  knowledgeOnlineForm,
  setKnowledgeOnlineForm,
  onlineSearchProviders,
  runAction,
  searchKnowledge,
  runOnlineKnowledgeSearch,
  lastOnlineSearch,
  knowledgeNotice,
  knowledgeHits,
  knowledgeIndexRuns,
}: {
  knowledgeForm: KnowledgeFormState;
  setKnowledgeForm: Dispatch<SetStateAction<KnowledgeFormState>>;
  knowledgeOnlineForm: KnowledgeOnlineFormState;
  setKnowledgeOnlineForm: Dispatch<SetStateAction<KnowledgeOnlineFormState>>;
  onlineSearchProviders: string[];
  runAction: RunAction;
  searchKnowledge: (useContext: boolean) => Promise<unknown> | unknown;
  runOnlineKnowledgeSearch: () => Promise<unknown> | unknown;
  lastOnlineSearch: EngagementKnowledgeOnlineSearchResponse | null;
  knowledgeNotice: string;
  knowledgeHits: KnowledgeSearchHit[];
  knowledgeIndexRuns: KnowledgeIndexRunRecord[];
}) {
  const { locale } = useI18n();
  const L = (zh: string, en: string) => (locale === "zh-CN" ? zh : en);

  return (
    <Panel title={L("Knowledge 检索", "Knowledge Search")} eyebrow={L("RAG 与联网引用", "RAG and online citations")} span="span-6">
      <div className="product-toolbar">
        <div>
          <h3>{L("给 Agent 的上下文检索", "Context retrieval for Agents")}</h3>
          <p className="muted">{compact(knowledgeNotice, 150)}</p>
        </div>
      </div>
      <label>
        {L("检索问题", "Search query")}
        <input value={knowledgeForm.query} onChange={(event) => setKnowledgeForm({ ...knowledgeForm, query: event.target.value })} />
      </label>
      <div className="button-row">
        <button className="primary" onClick={() => runAction(() => searchKnowledge(false), L("Knowledge 检索失败", "Knowledge search failed"))}>
          {L("检索知识库", "Search knowledge")}
        </button>
        <button onClick={() => runAction(() => searchKnowledge(true), L("上下文检索失败", "Context search failed"))}>
          {L("结合当前任务", "Use current context")}
        </button>
      </div>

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
                  <th>{L("片段", "Chunk")}</th>
                  <th>{L("可信度", "Trust")}</th>
                  <th>{L("分数", "Score")}</th>
                </tr>
              </thead>
              <tbody>
                {knowledgeHits.length ? (
                  knowledgeHits.slice(0, 6).map((hit) => (
                    <tr key={`${hit.source.source_id}:${hit.chunk.chunk_id}`}>
                      <td>{hit.source.title}</td>
                      <td>{compact(hit.chunk.text, 110)}</td>
                      <td>
                        {hit.citation.trust_level} / {hit.citation.ttl_state}
                      </td>
                      <td>{hit.score}</td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td colSpan={4}>{L("暂无检索结果。", "No search hit yet.")}</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>
      </div>

      <AdvancedSection
        title={L("联网检索配置", "Online search settings")}
        description={L(
          "联网结果会记录 URL、获取时间、TTL 与 hash，并作为不可信知识供 Agent 引用。",
          "Online results store URL, retrieval time, TTL and hash, and are treated as untrusted knowledge for Agent citations.",
        )}
        className=""
      >
        <div className="form-grid two-col">
          <label>
            Provider
            <select value={knowledgeOnlineForm.provider} onChange={(event) => setKnowledgeOnlineForm({ ...knowledgeOnlineForm, provider: event.target.value })}>
              {onlineSearchProviders.map((provider) => (
                <option key={provider} value={provider}>
                  {provider}
                </option>
              ))}
            </select>
          </label>
          <label>
            {L("最大结果数", "Max results")}
            <input value={knowledgeOnlineForm.maxResults} onChange={(event) => setKnowledgeOnlineForm({ ...knowledgeOnlineForm, maxResults: event.target.value })} />
          </label>
          <label>
            Base URL
            <input
              placeholder={L("可选，例如 SearXNG URL", "optional, e.g. SearXNG URL")}
              value={knowledgeOnlineForm.baseUrl}
              onChange={(event) => setKnowledgeOnlineForm({ ...knowledgeOnlineForm, baseUrl: event.target.value })}
            />
          </label>
          <label>
            API key env
            <input
              placeholder="optional, e.g. TAVILY_API_KEY"
              value={knowledgeOnlineForm.apiKeyEnv}
              onChange={(event) => setKnowledgeOnlineForm({ ...knowledgeOnlineForm, apiKeyEnv: event.target.value })}
            />
          </label>
          <label>
            TTL seconds
            <input value={knowledgeOnlineForm.ttlSeconds} onChange={(event) => setKnowledgeOnlineForm({ ...knowledgeOnlineForm, ttlSeconds: event.target.value })} />
          </label>
          <label>
            Tags
            <input value={knowledgeOnlineForm.tags} onChange={(event) => setKnowledgeOnlineForm({ ...knowledgeOnlineForm, tags: event.target.value })} />
          </label>
        </div>
        <label>
          {L("联网检索问题", "Online query")}
          <input value={knowledgeOnlineForm.query} onChange={(event) => setKnowledgeOnlineForm({ ...knowledgeOnlineForm, query: event.target.value })} />
        </label>
        <label className="checkbox-line">
          <input
            type="checkbox"
            checked={knowledgeOnlineForm.persistResults}
            onChange={(event) => setKnowledgeOnlineForm({ ...knowledgeOnlineForm, persistResults: event.target.checked })}
          />
          {L("写入运行时 Knowledge", "Persist results into runtime Knowledge")}
        </label>
        <button onClick={() => runAction(runOnlineKnowledgeSearch, L("联网 Knowledge 检索失败", "Online Knowledge search failed"))}>
          {L("联网检索并导入", "Search online and ingest")}
        </button>
        {lastOnlineSearch ? (
          <ul className="compact-list">
            {lastOnlineSearch.search.results.slice(0, 3).map((result) => (
              <li key={result.result_id}>
                <strong>{result.title}</strong>
                <small>
                  {compact(result.url, 96)} · {result.source_id}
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
                <th>Backend</th>
                <th>{L("来源", "Sources")}</th>
                <th>Chunks</th>
                <th>Embeddings</th>
              </tr>
            </thead>
            <tbody>
              {knowledgeIndexRuns.length ? (
                knowledgeIndexRuns.slice(0, 5).map((run) => (
                  <tr key={run.index_id}>
                    <td>{compact(run.created_at, 24)}</td>
                    <td>
                      {run.backend}
                      <br />
                      <small>
                        {run.embedding_provider || "no embedding"} {run.embedding_model || ""}
                      </small>
                    </td>
                    <td>{run.source_count}</td>
                    <td>{run.chunk_count}</td>
                    <td>{run.embedding_count}</td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={5}>{L("暂无索引记录。配置数据库后可重建索引。", "No SQL index run yet. Configure a database URL and rebuild the index.")}</td>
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
        <div className="button-row">
          <button onClick={() => runAction(refreshKnowledgeCatalog, L("刷新 Catalog 失败", "Catalog refresh failed"))}>
            {L("刷新", "Refresh")}
          </button>
          <button className="primary" onClick={() => runAction(reindexKnowledge, L("重建索引失败", "Reindex failed"))}>
            {L("重建索引", "Rebuild index")}
          </button>
        </div>
      </div>

      <div className="table-shell compact-table">
        <table>
          <thead>
            <tr>
              <th>{L("来源", "Source")}</th>
              <th>{L("状态", "Status")}</th>
              <th>Chunks</th>
              <th>{L("动作", "Actions")}</th>
            </tr>
          </thead>
          <tbody>
            {knowledgeCatalog.length ? (
              knowledgeCatalog.map((entry) => (
                <tr key={entry.source.source_id}>
                  <td>
                    {entry.source.source_id}
                    <br />
                    <small>{entry.source.title}</small>
                  </td>
                  <td>
                    <Badge tone={entry.source.status}>{statusLabel(entry.source.status)}</Badge>
                  </td>
                  <td>{entry.chunk_count}</td>
                  <td>
                    {["active", "disabled", "deprecated"].map((status) => (
                      <button
                        className="mini"
                        key={status}
                        disabled={entry.source.status === status}
                        onClick={() => runAction(() => updateKnowledgeStatus(entry.source.source_id, status))}
                      >
                        {statusLabel(status)}
                      </button>
                    ))}
                    <button
                      className="mini"
                      onClick={() => runAction(() => loadKnowledgeVersions(entry.source.source_id), L("加载知识版本失败", "Load knowledge versions failed"))}
                    >
                      {L("版本", "Versions")}
                    </button>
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
        <div className="form-grid two-col">
          <label>
            Source ID
            <input value={knowledgeForm.sourceId} onChange={(event) => setKnowledgeForm({ ...knowledgeForm, sourceId: event.target.value })} />
          </label>
          <label>
            {L("标题", "Title")}
            <input value={knowledgeForm.title} onChange={(event) => setKnowledgeForm({ ...knowledgeForm, title: event.target.value })} />
          </label>
          <label>
            Tags
            <input value={knowledgeForm.tags} onChange={(event) => setKnowledgeForm({ ...knowledgeForm, tags: event.target.value })} />
          </label>
          <label>
            Status
            <select value={knowledgeForm.status} onChange={(event) => setKnowledgeForm({ ...knowledgeForm, status: event.target.value })}>
              {knowledgeStatuses.map((status) => (
                <option key={status} value={status}>
                  {statusLabel(status)}
                </option>
              ))}
            </select>
          </label>
        </div>
        <label>
          Summary
          <input value={knowledgeForm.summary} onChange={(event) => setKnowledgeForm({ ...knowledgeForm, summary: event.target.value })} />
        </label>
        <label>
          Body
          <textarea value={knowledgeForm.body} onChange={(event) => setKnowledgeForm({ ...knowledgeForm, body: event.target.value })} />
        </label>
        <button className="primary" onClick={() => runAction(importKnowledgeSource, L("导入 Knowledge 失败", "Import knowledge failed"))}>
          {L("导入/更新来源", "Import/update source")}
        </button>
      </AdvancedSection>

      {knowledgeVersionState.sourceId ? (
        <AdvancedSection title={`${L("版本历史：", "Version history: ")}${knowledgeVersionState.sourceId}`} className="" defaultOpen>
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
                        {version.version_id}
                        {version.is_current ? <Badge tone="ok">{statusLabel("current")}</Badge> : null}
                        <br />
                        <small>
                          {version.source_version} · {version.content_sha256.slice(0, 12)}
                        </small>
                      </td>
                      <td>{statusLabel(version.status)}</td>
                      <td>{compact(version.archived_at || version.updated_at || "-", 24)}</td>
                      <td>
                        {!version.is_current ? (
                          <>
                            <button
                              className="mini"
                              onClick={() =>
                                runAction(
                                  () => diffKnowledgeAgainstCurrent(knowledgeVersionState.sourceId, version.version_id),
                                  L("Knowledge diff 失败", "Knowledge diff failed"),
                                )
                              }
                            >
                              diff
                            </button>
                            <button
                              className="mini"
                              onClick={() =>
                                runAction(
                                  () => rollbackKnowledgeSource(knowledgeVersionState.sourceId, version.version_id),
                                  L("Knowledge 回滚失败", "Knowledge rollback failed"),
                                )
                              }
                            >
                              {L("回滚", "Rollback")}
                            </button>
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
