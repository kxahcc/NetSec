import { DeleteOutlined, ExperimentOutlined, PlusOutlined, SearchOutlined } from "@ant-design/icons";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Alert, App, Button, Collapse, Descriptions, Form, Input, InputNumber, Select, Space, Switch, Table, Tag } from "antd";
import type { Key } from "react";
import { useEffect, useRef, useState } from "react";

import { api } from "../../api";
import { useI18n } from "../../i18n";
import { netsecQueryKeys } from "../../product/query-keys";
import { formatTimestamp } from "../../product/time-format";
import type {
  KnowledgeGoldenQueryCase,
  KnowledgeIndexRunListResponse,
  KnowledgeRetrievalEvaluationListResponse,
  KnowledgeRetrievalEvaluationRecord,
  KnowledgeSearchHit,
  KnowledgeSearchResponse,
} from "../../types";

type SearchForm = {
  query: string;
  maxResults: number;
  rewriteMode: "auto" | "always" | "never";
  fastMode: boolean;
  includeUntrusted: boolean;
  includeExpired: boolean;
  contextTokenBudget: number;
};

type EvaluationForm = {
  datasetId: string;
  kValues: number[];
};

export function KnowledgeRetrievalWorkspace({
  selectedKnowledgeRefs,
  onToggleMissionKnowledge,
  missionAvailable,
  onResultCountChange,
}: {
  selectedKnowledgeRefs: string[];
  onToggleMissionKnowledge: (sourceId: string) => Promise<unknown> | unknown;
  missionAvailable: boolean;
  onResultCountChange?: (count: number) => void;
}) {
  const { t } = useI18n();
  const { message } = App.useApp();
  const queryClient = useQueryClient();
  const [form] = Form.useForm<SearchForm>();
  const [evaluationForm] = Form.useForm<EvaluationForm>();
  const [result, setResult] = useState<KnowledgeSearchResponse | null>(null);
  const [corpusChanged, setCorpusChanged] = useState(false);
  const [selectedRelevantKeys, setSelectedRelevantKeys] = useState<Key[]>([]);
  const [draftCases, setDraftCases] = useState<KnowledgeGoldenQueryCase[]>([]);
  const indexRunsQuery = useQuery({
    queryKey: netsecQueryKeys.global.knowledgeIndexRuns,
    queryFn: () => api.knowledgeIndexRuns() as Promise<KnowledgeIndexRunListResponse>,
  });
  const latestIndexId = indexRunsQuery.data?.index_runs[0]?.index_id || "";
  const observedIndexIdRef = useRef<string | null>(null);

  useEffect(() => {
    if (!latestIndexId) return;
    if (observedIndexIdRef.current === null) {
      observedIndexIdRef.current = latestIndexId;
      return;
    }
    if (observedIndexIdRef.current === latestIndexId) return;
    observedIndexIdRef.current = latestIndexId;
    if (result) {
      setResult(null);
      onResultCountChange?.(0);
      setSelectedRelevantKeys([]);
      setCorpusChanged(true);
    }
  }, [latestIndexId, onResultCountChange, result]);
  const evaluationsQuery = useQuery({
    queryKey: netsecQueryKeys.global.knowledgeEvaluations,
    queryFn: () => api.knowledgeEvaluations() as Promise<KnowledgeRetrievalEvaluationListResponse>,
  });
  const searchMutation = useMutation({
    mutationFn: (values: SearchForm) =>
      api.knowledgeSearch({
        query: values.query,
        max_results: values.maxResults,
        rewrite_mode: values.fastMode ? "never" : values.rewriteMode,
        include_untrusted: values.includeUntrusted,
        include_expired: values.includeExpired,
        include_adjacent_chunks: !values.fastMode,
        include_parent_section: !values.fastMode,
        context_token_budget: values.fastMode ? 0 : values.contextTokenBudget,
      }) as Promise<KnowledgeSearchResponse>,
    onSuccess: (response) => {
      setResult(response);
      onResultCountChange?.(response.hits.length);
      setCorpusChanged(false);
      setSelectedRelevantKeys([]);
    },
    onError: (error) => void message.error(error instanceof Error ? error.message : t("knowledge.retrieval.searchFailed")),
  });
  const evaluationMutation = useMutation({
    mutationFn: async () => {
      const settings = await evaluationForm.validateFields();
      return api.runKnowledgeEvaluation({
        dataset_id: settings.datasetId,
        k_values: settings.kValues,
        cases: draftCases,
      }) as Promise<KnowledgeRetrievalEvaluationRecord>;
    },
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.knowledgeEvaluations });
      message.success(t("knowledge.evaluation.completed"));
    },
    onError: (error) => void message.error(error instanceof Error ? error.message : t("knowledge.evaluation.failed")),
  });
  const attachMutation = useMutation({
    mutationFn: async (sourceId: string) => onToggleMissionKnowledge(sourceId),
    onSuccess: () => void message.success(t("knowledge.retrieval.taskContextUpdated")),
    onError: (error) => void message.error(error instanceof Error ? error.message : t("knowledge.retrieval.taskContextFailed")),
  });

  const addEvaluationCase = () => {
    if (!result || selectedRelevantKeys.length === 0) {
      message.warning(t("knowledge.evaluation.selectRelevantFirst"));
      return;
    }
    const values = form.getFieldsValue(true);
    const selected = new Set(selectedRelevantKeys.map(String));
    const relevantHits = result.hits.filter((hit) => selected.has(hitKey(hit)));
    const queryId = `query-${String(draftCases.length + 1).padStart(2, "0")}`;
    setDraftCases((current) => [
      ...current,
      {
        query_id: queryId,
        query: {
          query: values.query,
          rewrite_mode: values.rewriteMode,
          include_untrusted: values.includeUntrusted,
          include_expired: values.includeExpired,
          max_results: values.maxResults,
          context_token_budget: values.contextTokenBudget,
        },
        relevant_chunks: relevantHits.map((hit) => ({
          source_id: hit.source.source_id,
          version: hit.source.version,
          chunk_id: hit.chunk.chunk_id,
        })),
      },
    ]);
    setSelectedRelevantKeys([]);
    message.success(t("knowledge.evaluation.caseAdded"));
  };
  const columns = [
    {
      title: t("knowledge.retrieval.result"),
      key: "result",
      render: (_: unknown, hit: KnowledgeSearchHit) => (
        <div className="knowledge-retrieval-hit">
          <Space size={6} wrap>
            <strong>{hit.source.title}</strong>
            <Tag>{knowledgeValueLabel(hit.source.source_type, t)}</Tag>
            <Tag color={hit.citation.trust_level === "network_untrusted" ? "gold" : "green"}>{knowledgeValueLabel(hit.citation.trust_level, t)}</Tag>
          </Space>
          <span>{hit.chunk.text}</span>
          <small>{hit.citation.source_id}@{hit.citation.version} / {hit.citation.chunk_id}</small>
        </div>
      ),
    },
    {
      title: t("knowledge.retrieval.ranking"),
      key: "ranking",
      width: 210,
      render: (_: unknown, hit: KnowledgeSearchHit) => (
        <div className="knowledge-retrieval-ranking">
          <span>RRF {hit.ranking?.rrf_score?.toFixed(4) || "-"}</span>
          <small>{Object.entries(hit.ranking?.channel_ranks || {}).map(([name, rank]) => `${knowledgeValueLabel(name, t)} #${rank}`).join(" · ") || hit.reasons.join(" · ")}</small>
        </div>
      ),
    },
    {
      title: t("knowledge.retrieval.freshness"),
      key: "freshness",
      width: 120,
      render: (_: unknown, hit: KnowledgeSearchHit) => <Tag>{knowledgeValueLabel(hit.citation.ttl_state, t)}</Tag>,
    },
    {
      title: t("knowledge.retrieval.taskContext"),
      key: "task",
      fixed: "right" as const,
      width: 132,
      render: (_: unknown, hit: KnowledgeSearchHit) => (
        <Button
          size="small"
          type={selectedKnowledgeRefs.includes(hit.source.source_id) ? "primary" : "default"}
          disabled={!missionAvailable}
          loading={attachMutation.isPending && attachMutation.variables === hit.source.source_id}
          title={!missionAvailable ? t("knowledge.retrieval.selectMissionFirst") : undefined}
          onClick={() => attachMutation.mutate(hit.source.source_id)}
        >
          {selectedKnowledgeRefs.includes(hit.source.source_id)
            ? t("knowledge.retrieval.attached")
            : t("knowledge.retrieval.attach")}
        </Button>
      ),
    },
  ];

  return (
    <section className="panel span-12 knowledge-retrieval-workspace">
      <div className="product-toolbar">
        <div>
          <p className="eyebrow">RAG</p>
          <h2>{t("knowledge.retrieval.title")}</h2>
        </div>
      </div>
      <Form<SearchForm>
        form={form}
        layout="vertical"
        requiredMark={false}
        initialValues={{
          query: "",
          maxResults: 8,
          rewriteMode: "never",
          fastMode: true,
          includeUntrusted: true,
          includeExpired: false,
          contextTokenBudget: 2400,
        }}
        onFinish={(values) => searchMutation.mutate(values)}
      >
        <div className="knowledge-retrieval-form-grid">
          <Form.Item name="query" label={t("knowledge.retrieval.query")} rules={[{ required: true }]}>
            <Input.TextArea rows={3} placeholder={t("knowledge.retrieval.queryPlaceholder")} />
          </Form.Item>
          <div className="knowledge-retrieval-options">
            <Form.Item name="maxResults" label={t("knowledge.retrieval.maxResults")}>
              <InputNumber min={1} max={25} />
            </Form.Item>
            <Form.Item name="rewriteMode" label={t("knowledge.retrieval.rewriteMode")}>
              <Select options={[
                { value: "auto", label: t("knowledge.retrieval.rewriteAuto") },
                { value: "always", label: t("knowledge.retrieval.rewriteAlways") },
                { value: "never", label: t("knowledge.retrieval.rewriteNever") },
              ]} />
            </Form.Item>
            <Form.Item name="fastMode" label={t("knowledge.retrieval.fastMode")} valuePropName="checked">
              <Switch />
            </Form.Item>
            <Form.Item name="contextTokenBudget" label={t("knowledge.retrieval.contextBudget")}>
              <InputNumber min={0} max={12000} step={200} />
            </Form.Item>
            <Form.Item name="includeUntrusted" label={t("knowledge.retrieval.includeUntrusted")} valuePropName="checked">
              <Switch />
            </Form.Item>
            <Form.Item name="includeExpired" label={t("knowledge.retrieval.includeExpired")} valuePropName="checked">
              <Switch />
            </Form.Item>
          </div>
        </div>
        <Button type="primary" htmlType="submit" icon={<SearchOutlined />} loading={searchMutation.isPending}>
          {t("knowledge.retrieval.search")}
        </Button>
      </Form>

      {corpusChanged ? (
        <Alert type="info" showIcon title={t("knowledge.retrieval.corpusChanged")} />
      ) : null}

      {result ? (
        <>
          <Descriptions size="small" bordered column={{ xs: 1, sm: 2, lg: 4 }}>
            <Descriptions.Item label={t("knowledge.retrieval.channels")}>{result.retrieval.channels.map((item) => knowledgeValueLabel(item, t)).join(", ") || "-"}</Descriptions.Item>
            <Descriptions.Item label={t("knowledge.retrieval.vectorBackend")}>{knowledgeValueLabel(result.retrieval.vector_backend, t)}</Descriptions.Item>
            <Descriptions.Item label={t("knowledge.retrieval.reranker")}>{knowledgeValueLabel(result.retrieval.reranker, t)}</Descriptions.Item>
            <Descriptions.Item label={t("knowledge.retrieval.candidates")}>{formatRecord(result.retrieval.candidate_counts, t)}</Descriptions.Item>
            <Descriptions.Item label={t("knowledge.retrieval.rewriteVariants")} span={2}>{result.query.query_variants?.join(" | ") || "-"}</Descriptions.Item>
            <Descriptions.Item label={t("knowledge.retrieval.contextExpansion")} span={2}>{formatRecord(result.retrieval.context_expansion, t)}</Descriptions.Item>
          </Descriptions>
          {result.retrieval.notes.length ? <Alert type="info" showIcon title={result.retrieval.notes.join("; ")} /> : null}
          <Table<KnowledgeSearchHit>
            rowKey={hitKey}
            dataSource={result.hits}
            columns={columns}
            pagination={{ pageSize: 10, hideOnSinglePage: true }}
            scroll={{ x: 980 }}
            rowSelection={{
              selectedRowKeys: selectedRelevantKeys,
              onChange: setSelectedRelevantKeys,
            }}
            title={() => (
              <div className="knowledge-evaluation-selection">
                <span>{t("knowledge.evaluation.selectionHint")}</span>
                <Button
                  icon={<PlusOutlined />}
                  disabled={selectedRelevantKeys.length === 0}
                  onClick={addEvaluationCase}
                >
                  {t("knowledge.evaluation.addCase", { count: selectedRelevantKeys.length })}
                </Button>
              </div>
            )}
          />
        </>
      ) : null}

      <Collapse
        className="knowledge-evaluation-collapse"
        items={[{
          key: "evaluation",
          label: (
            <Space size={8}>
              <ExperimentOutlined />
              <span>{t("knowledge.evaluation.title")}</span>
              <Tag>{draftCases.length}</Tag>
            </Space>
          ),
          children: (
            <div className="knowledge-evaluation-workspace">
              <Alert type="info" showIcon title={t("knowledge.evaluation.description")} />
              <Form<EvaluationForm>
                form={evaluationForm}
                layout="vertical"
                requiredMark={false}
                initialValues={{ datasetId: "knowledge-golden-v1", kValues: [1, 3, 5, 10] }}
              >
                <div className="knowledge-evaluation-settings">
                  <Form.Item
                    name="datasetId"
                    label={t("knowledge.evaluation.datasetId")}
                    rules={[{ required: true, whitespace: true }]}
                  >
                    <Input />
                  </Form.Item>
                  <Form.Item name="kValues" label={t("knowledge.evaluation.kValues")} rules={[{ required: true }]}>
                    <Select
                      mode="multiple"
                      options={[1, 3, 5, 10, 20].map((value) => ({ value, label: `K=${value}` }))}
                    />
                  </Form.Item>
                </div>
              </Form>
              <Table<KnowledgeGoldenQueryCase>
                rowKey="query_id"
                size="small"
                dataSource={draftCases}
                pagination={false}
                locale={{ emptyText: t("knowledge.evaluation.noCases") }}
                columns={[
                  { title: t("knowledge.evaluation.caseId"), dataIndex: "query_id", width: 120 },
                  { title: t("knowledge.retrieval.query"), dataIndex: ["query", "query"] },
                  {
                    title: t("knowledge.evaluation.relevantChunks"),
                    key: "relevant",
                    width: 150,
                    render: (_value, item) => item.relevant_chunks.length,
                  },
                  {
                    title: t("knowledge.graphCandidates.actions"),
                    key: "actions",
                    width: 88,
                    render: (_value, item) => (
                      <Button
                        type="text"
                        danger
                        icon={<DeleteOutlined />}
                        aria-label={t("knowledge.evaluation.removeCase")}
                        onClick={() => setDraftCases((current) => current.filter((entry) => entry.query_id !== item.query_id))}
                      />
                    ),
                  },
                ]}
              />
              <div className="knowledge-evaluation-actions">
                <Button
                  type="primary"
                  icon={<ExperimentOutlined />}
                  loading={evaluationMutation.isPending}
                  disabled={draftCases.length === 0}
                  onClick={() => evaluationMutation.mutate()}
                >
                  {t("knowledge.evaluation.run")}
                </Button>
              </div>
              {evaluationMutation.data ? <EvaluationSummary record={evaluationMutation.data} t={t} /> : null}
              <Table<KnowledgeRetrievalEvaluationRecord>
                rowKey="evaluation_id"
                size="small"
                loading={evaluationsQuery.isLoading}
                dataSource={evaluationsQuery.data?.evaluations || []}
                pagination={{ pageSize: 5, hideOnSinglePage: true }}
                scroll={{ x: 820 }}
                locale={{ emptyText: t("knowledge.evaluation.noHistory") }}
                columns={evaluationColumns(t)}
              />
            </div>
          ),
        }]}
      />
    </section>
  );
}

function EvaluationSummary({
  record,
  t,
}: {
  record: KnowledgeRetrievalEvaluationRecord;
  t: (key: string, params?: Record<string, string | number | boolean>) => string;
}) {
  return (
    <Descriptions size="small" bordered column={{ xs: 1, sm: 2, lg: 4 }}>
      <Descriptions.Item label="MRR">{formatMetric(record.mrr)}</Descriptions.Item>
      <Descriptions.Item label={t("knowledge.evaluation.citationCorrectness")}>{formatMetric(record.citation_correctness)}</Descriptions.Item>
      <Descriptions.Item label={t("knowledge.evaluation.averageTokens")}>{Math.round(record.average_context_tokens)}</Descriptions.Item>
      <Descriptions.Item label="P95">{formatMilliseconds(record.latency_ms.p95)}</Descriptions.Item>
      <Descriptions.Item label="Recall@K" span={2}>{formatMetrics(record.recall_at_k)}</Descriptions.Item>
      <Descriptions.Item label="nDCG@K" span={2}>{formatMetrics(record.ndcg_at_k)}</Descriptions.Item>
    </Descriptions>
  );
}

function evaluationColumns(t: (key: string) => string) {
  return [
    { title: t("knowledge.evaluation.datasetId"), dataIndex: "dataset_id", width: 180 },
    { title: t("knowledge.evaluation.queryCount"), dataIndex: "query_count", width: 90 },
    { title: "MRR", dataIndex: "mrr", width: 90, render: (value: number) => formatMetric(value) },
    {
      title: t("knowledge.evaluation.citationCorrectness"),
      dataIndex: "citation_correctness",
      width: 120,
      render: (value: number) => formatMetric(value),
    },
    { title: "Recall@K", dataIndex: "recall_at_k", width: 220, render: formatMetrics },
    { title: "P95", dataIndex: ["latency_ms", "p95"], width: 100, render: formatMilliseconds },
    {
      title: t("knowledge.evaluation.createdAt"),
      dataIndex: "created_at",
      width: 180,
      render: (value: string) => formatTimestamp(value),
    },
  ];
}

function hitKey(hit: KnowledgeSearchHit): string {
  return `${hit.source.source_id}:${hit.source.version}:${hit.chunk.chunk_id}`;
}

function formatMetric(value: number): string {
  return Number.isFinite(value) ? value.toFixed(3) : "-";
}

function formatMetrics(value: Record<string, number>): string {
  return Object.entries(value).map(([key, item]) => `${key}: ${formatMetric(item)}`).join(" / ") || "-";
}

function formatMilliseconds(value: number): string {
  return Number.isFinite(value) ? `${value.toFixed(1)} ms` : "-";
}

function formatRecord(value: Record<string, unknown>, t: (key: string) => string): string {
  return Object.entries(value).map(([key, item]) => `${knowledgeValueLabel(key, t)}: ${String(item)}`).join(" · ") || "-";
}

function knowledgeValueLabel(value: string, t: (key: string) => string): string {
  const key = `knowledge.value.${value}`;
  const translated = t(key);
  return translated === key ? value : translated;
}
