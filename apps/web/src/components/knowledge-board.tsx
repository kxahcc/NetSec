import type { Dispatch, SetStateAction } from "react";

import { Badge, Empty, Panel } from "./ui";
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
    <Panel title={L("Knowledge Gateway", "Knowledge Gateway")} eyebrow={L("RAG 与联网检索上下文", "RAG and online context")} span="span-6">
      <label>
        {L("检索问题", "Search query")}
        <input
          value={knowledgeForm.query}
          onChange={(event) => setKnowledgeForm({ ...knowledgeForm, query: event.target.value })}
        />
      </label>
      <div className="button-row">
        <button className="primary" onClick={() => runAction(() => searchKnowledge(false), L("Knowledge 检索失败", "Knowledge search failed"))}>
          {L("检索知识库", "Search")}
        </button>
        <button onClick={() => runAction(() => searchKnowledge(true), L("上下文检索失败", "Context search failed"))}>
          {L("使用当前上下文", "Use current context")}
        </button>
      </div>

      <div className="callout subtle">
        <h3>{L("联网 Search Gateway", "Online Search Gateway")}</h3>
        <p className="muted">
          {L(
            "联网结果会以 URL、获取时间、TTL 和 hash 进入不可信 Knowledge；Agent 可以引用，但不能直接把网页内容变成可执行命令。",
            "Network results are ingested as untrusted Knowledge with URL, retrieval time, TTL and hash. Agents can cite them but cannot turn page text directly into executable commands.",
          )}
        </p>
        <div className="form-grid two-col">
          <label>
            Provider
            <select
              value={knowledgeOnlineForm.provider}
              onChange={(event) => setKnowledgeOnlineForm({ ...knowledgeOnlineForm, provider: event.target.value })}
            >
              {onlineSearchProviders.map((provider) => (
                <option key={provider} value={provider}>
                  {provider}
                </option>
              ))}
            </select>
          </label>
          <label>
            {L("最大结果数", "Max results")}
            <input
              value={knowledgeOnlineForm.maxResults}
              onChange={(event) => setKnowledgeOnlineForm({ ...knowledgeOnlineForm, maxResults: event.target.value })}
            />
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
            <input
              value={knowledgeOnlineForm.ttlSeconds}
              onChange={(event) => setKnowledgeOnlineForm({ ...knowledgeOnlineForm, ttlSeconds: event.target.value })}
            />
          </label>
          <label>
            Tags
            <input
              value={knowledgeOnlineForm.tags}
              onChange={(event) => setKnowledgeOnlineForm({ ...knowledgeOnlineForm, tags: event.target.value })}
            />
          </label>
        </div>
        <label>
          {L("联网检索问题", "Online query")}
          <input
            value={knowledgeOnlineForm.query}
            onChange={(event) => setKnowledgeOnlineForm({ ...knowledgeOnlineForm, query: event.target.value })}
          />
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
                <small>{compact(result.url, 96)} · {result.source_id}</small>
              </li>
            ))}
          </ul>
        ) : null}
      </div>

      <p className="muted">{knowledgeNotice}</p>
      <div className="table-shell compact-table">
        <table>
          <thead>
            <tr>
              <th>{L("来源", "Source")}</th>
              <th>{L("片段", "Chunk")}</th>
              <th>Trust</th>
              <th>Score</th>
            </tr>
          </thead>
          <tbody>
            {knowledgeHits.length ? (
              knowledgeHits.map((hit) => (
                <tr key={`${hit.source.source_id}:${hit.chunk.chunk_id}`}>
                  <td>{hit.source.title}</td>
                  <td>{compact(hit.chunk.text, 120)}</td>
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

      <h3>{L("索引运行", "Index runs")}</h3>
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
                <td colSpan={5}>
                  {L("暂无 SQL 索引运行。配置数据库 URL 后可重建索引。", "No SQL index run yet. Configure a database URL and rebuild the index.")}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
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

  return (
    <Panel title={L("Knowledge Catalog", "Knowledge Catalog")} eyebrow={L("可维护知识库", "Runtime knowledge")} span="span-6">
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
                {status}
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
      <div className="button-row">
        <button className="primary" onClick={() => runAction(importKnowledgeSource, L("导入 Knowledge 失败", "Import knowledge failed"))}>
          {L("导入/更新来源", "Import/update source")}
        </button>
        <button onClick={() => runAction(refreshKnowledgeCatalog, L("刷新 Catalog 失败", "Catalog refresh failed"))}>
          {L("刷新 Catalog", "Refresh catalog")}
        </button>
        <button onClick={() => runAction(reindexKnowledge, L("重建索引失败", "Reindex failed"))}>
          {L("重建索引", "Rebuild index")}
        </button>
      </div>

      <div className="table-shell compact-table">
        <table>
          <thead>
            <tr>
              <th>{L("来源", "Source")}</th>
              <th>Status</th>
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
                    <Badge tone={entry.source.status}>{entry.source.status}</Badge>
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
                        {status}
                      </button>
                    ))}
                    <button
                      className="mini"
                      onClick={() => runAction(() => loadKnowledgeVersions(entry.source.source_id), L("加载知识版本失败", "Load knowledge versions failed"))}
                    >
                      versions
                    </button>
                  </td>
                </tr>
              ))
            ) : (
              <tr>
                <td colSpan={4}>{L("暂无目录条目。", "No catalog entry yet.")}</td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {knowledgeVersionState.sourceId ? (
        <div className="callout subtle">
          <h3>
            {L("版本历史：", "Version history: ")}
            {knowledgeVersionState.sourceId}
          </h3>
          <div className="table-shell compact-table">
            <table>
              <thead>
                <tr>
                  <th>Version</th>
                  <th>Status</th>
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
                        {version.is_current ? <Badge tone="ok">current</Badge> : null}
                        <br />
                        <small>
                          {version.source_version} · {version.content_sha256.slice(0, 12)}
                        </small>
                      </td>
                      <td>{version.status}</td>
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
                              rollback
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
                    <td colSpan={4}>
                      {L("暂无版本历史。导入或更新一次运行时来源后会创建历史。", "No version history yet. Import/update this runtime source once to create history.")}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
          {knowledgeVersionState.diff ? <pre className="code-block">{knowledgeVersionState.diff.unified_diff || "No changes."}</pre> : null}
        </div>
      ) : null}
    </Panel>
  );
}
