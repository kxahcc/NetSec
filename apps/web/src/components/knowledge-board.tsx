import type { Dispatch, SetStateAction } from "react";
import { Button, Form, Input, InputNumber, Select, Space, Switch } from "antd";

import { Badge, Empty, Panel } from "./ui";
import { AdvancedSection } from "./product-workspace";
import { useI18n } from "../i18n";
import { compact } from "../ui-format";
import { formatTimestamp } from "../product/time-format";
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

const KNOWLEDGE_STATUS_KEYS: Record<string, string> = {
  active: "status.active",
  disabled: "status.disabled",
  deprecated: "status.deprecated",
  draft: "status.draft",
  rejected: "status.rejected",
  trusted: "status.trusted",
  untrusted: "status.untrusted",
  builtin_reviewed: "status.builtin_reviewed",
  network_untrusted: "status.network_untrusted",
  expired: "status.expired",
  fresh: "status.fresh",
  stale: "status.stale",
  not_applicable: "status.not_applicable",
  superseded: "status.superseded",
  current: "status.current",
};

function makeStatusLabel(L: (key: string) => string) {
  return (status: string) => KNOWLEDGE_STATUS_KEYS[status] ? L(KNOWLEDGE_STATUS_KEYS[status]) : status;
}

function sourceTypeLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, string> = {
    builtin: "generated.builtIn",
    web: "generated.webCitation",
    manual: "generated.manual.b2919e56",
    imported_file: "generated.importedFile",
    document: "generated.document",
    playbook: "generated.playbook",
    tool_doc: "generated.toolDoc",
  };
  const label = labels[normalized];
  return label ? L(label) : value || L("generated.source");
}

function knowledgeTagLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, string> = {
    evidence: "generated.evidence",
    reporting: "generated.reporting.3b285b1b",
    scope: "generated.scope",
    direct_http: "generated.webRetrieval",
    "direct-http": "generated.webRetrieval",
    network_context: "generated.networkContext.2d5a06dd",
    "network-context": "generated.networkContext.2d5a06dd",
    nuclei: "generated.nuclei",
    web: "generated.web",
  };
  const label = labels[normalized];
  return label ? L(label) : value || "-";
}

function knowledgeBackendLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, string> = {
    postgresql_pgvector: "generated.postgresqlPgvector",
    postgres: "generated.postgresqlPgvector",
    pgvector: "generated.postgresqlPgvector",
    sqlite: "generated.sqliteFallback",
    memory: "generated.memory",
  };
  const label = labels[normalized];
  return label ? L(label) : value || "-";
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
  const { L } = useI18n();
  const statusLabel = makeStatusLabel(L);
  const latestIndex = knowledgeIndexRuns[0] || null;
  const onlineResultCount = lastOnlineSearch?.search?.results?.length || 0;

  return (
    <Panel title={L("generated.knowledgeSearch")} eyebrow={L("generated.ragAndOnlineCitations")} span="span-6">
      <div className="product-toolbar">
        <div>
          <h3>{L("generated.contextRetrievalForAgents")}</h3>
          <p className="muted">{compact(knowledgeNotice, 150)}</p>
        </div>
      </div>
      <div className="product-card-grid three compact-context-grid">
        <section className="product-feature-card">
          <strong>{L("generated.taskRetrieval")}</strong>
          <p>{knowledgeHits.length ? L("generated.recentContextHits", { value1: knowledgeHits.length }) : L("generated.waitingForRetrievalOrTaskExecution")}</p>
        </section>
        <section className="product-feature-card">
          <strong>{L("generated.embeddingIndex")}</strong>
          <p>
            {latestIndex
              ? `${knowledgeBackendLabel(latestIndex.backend, L)} · ${latestIndex.chunk_count} ${L("generated.chunks")} · ${
                  latestIndex.embedding_provider || L("generated.noEmbedding")
                }`
              : L("generated.noIndexYet")}
          </p>
        </section>
        <section className="product-feature-card">
          <strong>{L("generated.networkCitations")}</strong>
          <p>{onlineResultCount ? L("generated.recentResults", { value1: onlineResultCount }) : L("generated.builtInWebpageRetrievalIsAvailableOnDemand")}</p>
        </section>
      </div>
      <Form layout="vertical" component="div" className="settings-antd-form knowledge-search-form">
        <Form.Item label={L("generated.searchQuery")}>
          <Input value={knowledgeForm.query} onChange={(event) => setKnowledgeForm({ ...knowledgeForm, query: event.target.value })} />
        </Form.Item>
      </Form>
      <Space wrap>
        <Button type="primary" onClick={() => runAction(() => searchKnowledge(false), L("generated.knowledgeSearchFailed"))}>
          {L("generated.searchKnowledge")}
        </Button>
        <Button onClick={() => runAction(() => searchKnowledge(true), L("generated.contextSearchFailed"))}>
          {L("generated.useCurrentContext")}
        </Button>
      </Space>

      <div className="product-card-grid">
        <section className="product-feature-card">
          <div className="worker-report-head">
            <h3>{L("generated.recentHits")}</h3>
            <Badge tone={knowledgeHits.length ? "ok" : "neutral"}>{knowledgeHits.length}</Badge>
          </div>
          <div className="table-shell compact-table">
            <table>
              <thead>
                <tr>
                  <th>{L("generated.source.b05b721c")}</th>
                  <th>{L("generated.snippet")}</th>
                  <th>{L("generated.trustFreshness")}</th>
                  <th>{L("generated.score")}</th>
                  <th>{L("generated.mission")}</th>
                </tr>
              </thead>
              <tbody>
                {knowledgeHits.length ? (
                  knowledgeHits.slice(0, 6).map((hit) => (
                    <tr key={`${hit.source.source_id}:${hit.chunk.chunk_id}`}>
                      <td>
                        <strong>{hit.source.title || L("generated.untitledSource")}</strong>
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
                              L("generated.updateMissionKnowledgeFailed"),
                            )
                          }
                        >
                          {selectedKnowledgeRefs.includes(hit.source.source_id)
                            ? L("generated.attached")
                            : L("generated.attach")}
                        </Button>
                      </td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td colSpan={5}>{L("generated.noSearchHitYet")}</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>
      </div>

      <AdvancedSection
        title={L("generated.webpageRetrievalAndNetworkCitations")}
        description={L("generated.manuallyAddWebpageCitationsHereDuringExecutionTheAgentCanAlsoFetch")}
        className="knowledge-network-section"
      >
        <Form className="knowledge-network-form" layout="vertical" component="div" requiredMark={false}>
          <div className="knowledge-network-fields">
            <div className="callout knowledge-network-capability">
              <strong>{L("generated.networkCapability")}</strong>
              <span>{L("generated.theAgentCanFetchWebpagesOnDemandAndKeepThemAsTraceable")}</span>
            </div>
            <Form.Item label={L("generated.maxResults")}>
              <InputNumber
                min={1}
                max={20}
                controls={false}
                value={Number(knowledgeOnlineForm.maxResults) || 1}
                onChange={(value) => setKnowledgeOnlineForm({ ...knowledgeOnlineForm, maxResults: String(value ?? 1) })}
              />
            </Form.Item>
            <Form.Item label={L("generated.citationLifetimeSeconds")}>
              <InputNumber
                min={60}
                max={31_536_000}
                controls={false}
                value={Number(knowledgeOnlineForm.ttlSeconds) || 60}
                onChange={(value) => setKnowledgeOnlineForm({ ...knowledgeOnlineForm, ttlSeconds: String(value ?? 60) })}
              />
            </Form.Item>
            <Form.Item label={L("generated.tags")}>
              <Input
                value={knowledgeOnlineForm.tags}
                onChange={(event) => setKnowledgeOnlineForm({ ...knowledgeOnlineForm, tags: event.target.value })}
              />
            </Form.Item>
          </div>
          <Form.Item className="knowledge-network-query" label={L("generated.urlOrWebQuery")}>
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
              <span>{L("generated.persistResultsIntoRuntimeKnowledge")}</span>
            </Space>
            <Button type="primary" onClick={() => runAction(runOnlineKnowledgeSearch, L("generated.webpageRetrievalFailed"))}>
              {L("generated.fetchAndIngest")}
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

      <AdvancedSection title={L("generated.indexRuns")} className="">
        <div className="table-shell compact-table">
          <table>
            <thead>
              <tr>
                <th>{L("generated.created.42b2dfad")}</th>
                <th>{L("generated.backend.fca4bd7b")}</th>
                <th>{L("generated.sources")}</th>
                <th>{L("generated.chunks.8fdce77e")}</th>
                <th>{L("generated.embeddings")}</th>
              </tr>
            </thead>
            <tbody>
              {knowledgeIndexRuns.length ? (
                knowledgeIndexRuns.slice(0, 5).map((run) => (
                  <tr key={run.index_id}>
                    <td>{formatTimestamp(run.created_at)}</td>
                    <td>
                      {knowledgeBackendLabel(run.backend, L)}
                      <br />
                      <small>
                        {run.embedding_provider || L("generated.noEmbedding")} {run.embedding_model || ""}
                      </small>
                    </td>
                    <td>{run.source_count}</td>
                    <td>{run.chunk_count}</td>
                    <td>{run.embedding_count}</td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={5}>{L("generated.noIndexRunYetConfigureKnowledgeStorageAndRebuildTheIndex")}</td>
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
  const { L } = useI18n();
  const statusLabel = makeStatusLabel(L);

  return (
    <Panel title={L("generated.knowledgeCatalog")} eyebrow={L("generated.knowledgeMaintenance")} span="span-6">
      <div className="product-toolbar">
        <div>
          <h3>{L("generated.maintainableSources")}</h3>
          <p className="muted">
            {L("generated.manageSourceStatusVersionsAndIndexRebuilds")}
          </p>
        </div>
        <Space wrap>
          <Button onClick={() => runAction(refreshKnowledgeCatalog, L("generated.catalogRefreshFailed"))}>
            {L("generated.refresh")}
          </Button>
          <Button type="primary" onClick={() => runAction(reindexKnowledge, L("generated.reindexFailed"))}>
            {L("generated.rebuildIndex")}
          </Button>
        </Space>
      </div>

      <div className="table-shell compact-table">
        <table>
          <thead>
            <tr>
              <th>{L("generated.source.b05b721c")}</th>
              <th>{L("generated.status")}</th>
              <th>{L("generated.chunks.8fdce77e")}</th>
              <th>{L("generated.actions")}</th>
            </tr>
          </thead>
          <tbody>
            {knowledgeCatalog.length ? (
              knowledgeCatalog.map((entry) => (
                <tr key={entry.source.source_id}>
                  <td>
                    <strong>{entry.source.title || L("generated.untitledSource")}</strong>
                    <br />
                    <small>
                      {sourceTypeLabel(entry.source.source_type, L)} · {[...new Set(entry.source.tags?.map((tag) => knowledgeTagLabel(tag, L)) || [])].slice(0, 3).join(", ") || L("generated.noTags")}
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
                      onClick={() => runAction(() => loadKnowledgeVersions(entry.source.source_id), L("generated.loadKnowledgeVersionsFailed"))}
                    >
                      {L("generated.versions")}
                    </Button>
                  </td>
                </tr>
              ))
            ) : (
              <tr>
                <td colSpan={4}>{L("generated.noCatalogEntryYet")}</td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      <AdvancedSection title={L("generated.importOrUpdateASource")} className="">
        <Form layout="vertical" component="div" className="settings-antd-form">
          <div className="form-grid two-col antd-form-grid">
            <Form.Item label={L("generated.sourceId")}>
              <Input value={knowledgeForm.sourceId} onChange={(event) => setKnowledgeForm({ ...knowledgeForm, sourceId: event.target.value })} />
            </Form.Item>
            <Form.Item label={L("generated.title")}>
              <Input value={knowledgeForm.title} onChange={(event) => setKnowledgeForm({ ...knowledgeForm, title: event.target.value })} />
            </Form.Item>
            <Form.Item label={L("generated.tags")}>
              <Input value={knowledgeForm.tags} onChange={(event) => setKnowledgeForm({ ...knowledgeForm, tags: event.target.value })} />
            </Form.Item>
            <Form.Item label={L("generated.status")}>
              <Select
                value={knowledgeForm.status}
                onChange={(value) => setKnowledgeForm({ ...knowledgeForm, status: value })}
                options={knowledgeStatuses.map((status) => ({ value: status, label: statusLabel(status) }))}
              />
            </Form.Item>
          </div>
          <Form.Item label={L("generated.summary")}>
            <Input value={knowledgeForm.summary} onChange={(event) => setKnowledgeForm({ ...knowledgeForm, summary: event.target.value })} />
          </Form.Item>
          <Form.Item label={L("generated.body")}>
            <Input.TextArea autoSize={{ minRows: 8, maxRows: 18 }} value={knowledgeForm.body} onChange={(event) => setKnowledgeForm({ ...knowledgeForm, body: event.target.value })} />
          </Form.Item>
          <Button type="primary" onClick={() => runAction(importKnowledgeSource, L("generated.importKnowledgeFailed"))}>
            {L("generated.importUpdateSource")}
          </Button>
        </Form>
      </AdvancedSection>

      {knowledgeVersionState.sourceId ? (
        <AdvancedSection title={L("generated.versionHistory")} className="" defaultOpen>
          <p className="muted">
            {L("generated.currentSource")} {compact(knowledgeVersionState.sourceId, 48)}
          </p>
          <div className="table-shell compact-table">
            <table>
              <thead>
                <tr>
                  <th>{L("generated.version")}</th>
                  <th>{L("generated.status")}</th>
                  <th>{L("generated.updated")}</th>
                  <th>{L("generated.actions")}</th>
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
                        <small>{L("generated.fingerprintKeptInAuditDetails")}</small>
                      </td>
                      <td>{statusLabel(version.status)}</td>
                      <td>{formatTimestamp(version.archived_at || version.updated_at)}</td>
                      <td>
                        {!version.is_current ? (
                          <>
                            <Button
                              size="small"
                              onClick={() =>
                                runAction(
                                  () => diffKnowledgeAgainstCurrent(knowledgeVersionState.sourceId, version.version_id),
                                  L("generated.knowledgeDiffFailed"),
                                )
                              }
                            >
                              {L("generated.diff")}
                            </Button>
                            <Button
                              size="small"
                              onClick={() =>
                                runAction(
                                  () => rollbackKnowledgeSource(knowledgeVersionState.sourceId, version.version_id),
                                  L("generated.knowledgeRollbackFailed"),
                                )
                              }
                            >
                              {L("generated.rollback")}
                            </Button>
                          </>
                        ) : (
                          <span className="muted">{L("generated.activeFile")}</span>
                        )}
                      </td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td colSpan={4}>{L("generated.noVersionHistoryYet")}</td>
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
