import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Alert,
  App,
  Button,
  Card,
  Descriptions,
  Form,
  Input,
  InputNumber,
  Select,
  Space,
  Switch,
  Tag,
} from "antd";
import { CheckCircleOutlined, DeploymentUnitOutlined, ReloadOutlined } from "@ant-design/icons";

import { api } from "../../api";
import type { Localizer } from "../../i18n";
import { netsecQueryKeys } from "../../product/query-keys";
import type {
  RuntimeConfigurationCheckResponse,
  RuntimeConfigurationStatus,
  RuntimeDatabaseConfig,
  RuntimeEmbeddingConfig,
  RuntimeRerankerConfig,
  RuntimeVectorIndexConfig,
} from "../../types";

type RerankerFormValues = RuntimeRerankerConfig & {
  reranker_api_key?: string;
  clear_reranker_api_key?: boolean;
};

const vectorDefaults: RuntimeVectorIndexConfig = {
  algorithm: "hnsw",
  distance: "cosine",
  hnsw_m: 16,
  hnsw_ef_construction: 64,
  hnsw_ef_search: 100,
  ivfflat_lists: 100,
  ivfflat_probes: 10,
};

const rerankerDefaults: RerankerFormValues = {
  provider: "disabled",
  model: "BAAI/bge-reranker-v2-m3",
  base_url: "http://127.0.0.1:8081",
  api_path: "/rerank",
  auth_env: null,
  top_n: 24,
  timeout_seconds: 20,
};

function databasePayload(values: RuntimeDatabaseConfig): RuntimeDatabaseConfig {
  return {
    backend: values.backend,
    sqlite_path: values.sqlite_path,
    host: values.host,
    port: Number(values.port),
    database: values.database,
    username: values.username,
    password_env: values.password_env,
    sslmode: values.sslmode,
  };
}

function embeddingPayload(values: RuntimeEmbeddingConfig): RuntimeEmbeddingConfig {
  return {
    provider: values.provider,
    model: values.model,
    base_url: values.base_url,
    api_path: values.api_path || null,
    auth_env: values.auth_env || null,
    dimension: Number(values.dimension),
    batch_size: Number(values.batch_size),
    timeout_seconds: Number(values.timeout_seconds),
    max_retries: Number(values.max_retries),
    normalize: Boolean(values.normalize),
  };
}

function vectorPayload(values: RuntimeVectorIndexConfig): RuntimeVectorIndexConfig {
  return {
    algorithm: values.algorithm,
    distance: "cosine",
    hnsw_m: finiteInteger(values.hnsw_m, vectorDefaults.hnsw_m),
    hnsw_ef_construction: finiteInteger(values.hnsw_ef_construction, vectorDefaults.hnsw_ef_construction),
    hnsw_ef_search: finiteInteger(values.hnsw_ef_search, vectorDefaults.hnsw_ef_search),
    ivfflat_lists: finiteInteger(values.ivfflat_lists, vectorDefaults.ivfflat_lists),
    ivfflat_probes: finiteInteger(values.ivfflat_probes, vectorDefaults.ivfflat_probes),
  };
}

function finiteInteger(value: unknown, fallback: number): number {
  const parsed = Number(value);
  return Number.isFinite(parsed) && Number.isInteger(parsed) ? parsed : fallback;
}

function rerankerPayload(values: RuntimeRerankerConfig): RuntimeRerankerConfig {
  return {
    provider: values.provider,
    model: values.model,
    base_url: values.base_url,
    api_path: values.api_path,
    auth_env: values.auth_env || null,
    top_n: Number(values.top_n),
    timeout_seconds: Number(values.timeout_seconds),
  };
}

function ResultAlert({ check, L }: { check: RuntimeConfigurationCheckResponse | null; L: Localizer }) {
  if (!check) return null;
  return (
    <Alert
      className="settings-result-alert"
      showIcon
      type={check.status === "ok" ? "success" : check.status === "failed" ? "error" : "warning"}
      title={
        check.status === "ok"
          ? L("settings.knowledgeBackends.connectionPassed")
          : check.status === "failed"
            ? L("settings.knowledgeBackends.connectionFailed")
            : L("settings.knowledgeBackends.connectionWarning")
      }
      description={typeof check.details.error === "string" ? check.details.error : check.message}
    />
  );
}

export function RuntimeVectorRerankerSettings({ L }: { L: Localizer }) {
  const { message } = App.useApp();
  const queryClient = useQueryClient();
  const [vectorForm] = Form.useForm<RuntimeVectorIndexConfig>();
  const [rerankerForm] = Form.useForm<RerankerFormValues>();
  const [vectorCheck, setVectorCheck] = useState<RuntimeConfigurationCheckResponse | null>(null);
  const [rerankerCheck, setRerankerCheck] = useState<RuntimeConfigurationCheckResponse | null>(null);
  const runtimeQuery = useQuery({
    queryKey: netsecQueryKeys.global.runtimeConfig,
    queryFn: () => api.runtimeConfig() as Promise<RuntimeConfigurationStatus>,
  });
  const runtimeConfig = runtimeQuery.data;

  useEffect(() => {
    if (!runtimeConfig) return;
    vectorForm.setFieldsValue({ ...vectorDefaults, ...runtimeConfig.saved.vector_index });
    rerankerForm.setFieldsValue({
      ...rerankerDefaults,
      ...runtimeConfig.saved.reranker,
      reranker_api_key: "",
      clear_reranker_api_key: false,
    });
  }, [rerankerForm, runtimeConfig, vectorForm]);

  const invalidate = async () => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.runtimeConfig }),
      queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.systemStatus }),
    ]);
  };

  const saveVectorMutation = useMutation({
    mutationFn: async () => {
      if (!runtimeConfig) throw new Error("Runtime configuration has not loaded");
      const values = await vectorForm.validateFields();
      return api.updateRuntimeConfig({
        database: databasePayload(runtimeConfig.saved.database),
        embedding: embeddingPayload(runtimeConfig.saved.embedding),
        vector_index: vectorPayload(values),
        actor_id: "operator",
      });
    },
    onSuccess: async () => {
      await invalidate();
      message.success(L("settings.knowledgeBackends.saved"));
    },
    onError: (error) => message.error(error instanceof Error ? error.message : String(error)),
  });

  const migrateMutation = useMutation({
    mutationFn: async () => {
      if (!runtimeConfig) throw new Error("Runtime configuration has not loaded");
      const vector = await vectorForm.validateFields();
      return api.migrateRuntimeDatabase({
        database: databasePayload(runtimeConfig.saved.database),
        database_password: null,
        check_pgvector: true,
        embedding_dimension: runtimeConfig.saved.embedding.dimension,
        create_pgvector_extension: true,
        create_ann_index: vector.algorithm !== "exact",
        vector_index: vectorPayload(vector),
      }) as Promise<RuntimeConfigurationCheckResponse>;
    },
    onSuccess: async (result) => {
      setVectorCheck(result);
      await invalidate();
    },
    onError: (error) => message.error(error instanceof Error ? error.message : String(error)),
  });

  const saveRerankerMutation = useMutation({
    mutationFn: async () => {
      if (!runtimeConfig) throw new Error("Runtime configuration has not loaded");
      const values = await rerankerForm.validateFields();
      return api.updateRuntimeConfig({
        database: databasePayload(runtimeConfig.saved.database),
        embedding: embeddingPayload(runtimeConfig.saved.embedding),
        reranker: rerankerPayload(values),
        reranker_api_key: values.reranker_api_key || null,
        clear_reranker_api_key: Boolean(values.clear_reranker_api_key),
        actor_id: "operator",
      });
    },
    onSuccess: async () => {
      rerankerForm.setFieldValue("reranker_api_key", "");
      await invalidate();
      message.success(L("settings.knowledgeBackends.saved"));
    },
    onError: (error) => message.error(error instanceof Error ? error.message : String(error)),
  });

  const checkRerankerMutation = useMutation({
    mutationFn: async () => {
      const values = await rerankerForm.validateFields();
      return api.checkRuntimeReranker({
        reranker: rerankerPayload(values),
        reranker_api_key: values.reranker_api_key || null,
      }) as Promise<RuntimeConfigurationCheckResponse>;
    },
    onSuccess: setRerankerCheck,
    onError: (error) => message.error(error instanceof Error ? error.message : String(error)),
  });

  if (!runtimeConfig) return <Card loading className="settings-card" bordered={false} />;
  const algorithm = Form.useWatch("algorithm", vectorForm) || runtimeConfig.saved.vector_index.algorithm;
  const rerankerProvider = Form.useWatch("provider", rerankerForm) || runtimeConfig.saved.reranker.provider;
  const vectorSchema = runtimeConfig.active.vector_index.schema || {};

  return (
    <div className="runtime-settings-grid">
      <Card
        className="settings-card"
        bordered={false}
        title={L("settings.knowledgeBackends.vectorTitle")}
        extra={runtimeConfig.pending_sections.includes("vector_index") ? <Tag color="gold">{L("settings.knowledgeBackends.pendingRestart")}</Tag> : null}
      >
        <p className="muted">{L("settings.knowledgeBackends.vectorDescription")}</p>
        <Form form={vectorForm} layout="vertical" initialValues={vectorDefaults} requiredMark={false}>
          <Form.Item name="algorithm" label={L("settings.knowledgeBackends.algorithm")} rules={[{ required: true }]}>
            <Select options={[
              { value: "hnsw", label: L("settings.knowledgeBackends.hnsw") },
              { value: "ivfflat", label: L("settings.knowledgeBackends.ivfflat") },
              { value: "exact", label: L("settings.knowledgeBackends.exact") },
            ]} />
          </Form.Item>
          {algorithm === "hnsw" ? (
            <div className="settings-form-two-column">
              <Form.Item name="hnsw_m" label={L("settings.knowledgeBackends.hnswM")}><InputNumber min={4} max={64} style={{ width: "100%" }} /></Form.Item>
              <Form.Item name="hnsw_ef_construction" label={L("settings.knowledgeBackends.efConstruction")}><InputNumber min={16} max={512} style={{ width: "100%" }} /></Form.Item>
              <Form.Item name="hnsw_ef_search" label={L("settings.knowledgeBackends.efSearch")}><InputNumber min={1} max={1000} style={{ width: "100%" }} /></Form.Item>
            </div>
          ) : null}
          {algorithm === "ivfflat" ? (
            <div className="settings-form-two-column">
              <Form.Item name="ivfflat_lists" label={L("settings.knowledgeBackends.ivfLists")}><InputNumber min={1} max={65536} style={{ width: "100%" }} /></Form.Item>
              <Form.Item name="ivfflat_probes" label={L("settings.knowledgeBackends.ivfProbes")}><InputNumber min={1} max={65536} style={{ width: "100%" }} /></Form.Item>
            </div>
          ) : null}
        </Form>
        <Space wrap className="settings-form-actions">
          <Button type="primary" loading={saveVectorMutation.isPending} onClick={() => saveVectorMutation.mutate()}>{L("settings.knowledgeBackends.save")}</Button>
          <Button icon={<ReloadOutlined />} loading={migrateMutation.isPending} disabled={runtimeConfig.saved.database.backend !== "postgresql"} onClick={() => migrateMutation.mutate()}>{L("settings.knowledgeBackends.migrateVector")}</Button>
        </Space>
        <ResultAlert check={vectorCheck} L={L} />
        <Descriptions column={1} size="small">
          <Descriptions.Item label={L("settings.knowledgeBackends.active")}>{runtimeBackendLabel(String(vectorSchema.ann_algorithm || "exact"), L)}</Descriptions.Item>
          <Descriptions.Item label={L("settings.knowledgeBackends.retrievalImplementation")}>{runtimeBackendLabel(String(vectorSchema.retrieval_backend || "-"), L)}</Descriptions.Item>
        </Descriptions>
      </Card>

      <Card
        className="settings-card"
        bordered={false}
        title={L("settings.knowledgeBackends.rerankerTitle")}
        extra={runtimeConfig.pending_sections.includes("reranker") ? <Tag color="gold">{L("settings.knowledgeBackends.pendingRestart")}</Tag> : null}
      >
        <p className="muted">{L("settings.knowledgeBackends.rerankerDescription")}</p>
        <Form form={rerankerForm} layout="vertical" initialValues={rerankerDefaults} requiredMark={false}>
          <Form.Item name="provider" label={L("settings.knowledgeBackends.rerankerProvider")} rules={[{ required: true }]}>
            <Select
              onChange={(provider) => {
                if (provider === "tei") {
                  rerankerForm.setFieldsValue({
                    model: "BAAI/bge-reranker-v2-m3",
                    base_url: "http://127.0.0.1:8081",
                    api_path: "/rerank",
                    auth_env: null,
                  });
                }
              }}
              options={[
                { value: "disabled", label: L("settings.knowledgeBackends.rerankerDisabled") },
                { value: "tei", label: L("settings.knowledgeBackends.rerankerTei") },
                { value: "http_cross_encoder", label: L("settings.knowledgeBackends.rerankerHttp") },
              ]}
            />
          </Form.Item>
          {rerankerProvider !== "disabled" ? <>
            <div className="settings-form-two-column">
              <Form.Item name="model" label={L("settings.knowledgeBackends.model")} rules={[{ required: true }]}>
                {rerankerProvider === "tei" ? (
                  <Select options={[{ value: "BAAI/bge-reranker-v2-m3", label: "BAAI/bge-reranker-v2-m3" }]} />
                ) : <Input />}
              </Form.Item>
              <Form.Item name="base_url" label={L("settings.knowledgeBackends.baseUrl")} rules={[{ required: true }]}><Input /></Form.Item>
              <Form.Item name="api_path" label={L("settings.knowledgeBackends.apiPath")} rules={[{ required: true }]}><Input /></Form.Item>
              {rerankerProvider === "http_cross_encoder" ? <Form.Item name="auth_env" label={L("settings.knowledgeBackends.apiKeySecret")}><Input /></Form.Item> : null}
              <Form.Item name="top_n" label={L("settings.knowledgeBackends.topN")}><InputNumber min={1} max={100} style={{ width: "100%" }} /></Form.Item>
              <Form.Item name="timeout_seconds" label={L("settings.knowledgeBackends.timeout")}><InputNumber min={1} max={120} style={{ width: "100%" }} /></Form.Item>
            </div>
            {rerankerProvider === "tei" ? <Alert showIcon type="info" title={L("settings.knowledgeBackends.rerankerTeiManaged")} /> : <>
              <Form.Item name="reranker_api_key" label={runtimeConfig.saved.reranker.api_key_configured ? L("settings.knowledgeBackends.replaceApiKey") : L("settings.knowledgeBackends.apiKey")}><Input.Password autoComplete="new-password" /></Form.Item>
              <Form.Item name="clear_reranker_api_key" valuePropName="checked"><Switch /> <span className="settings-inline-label">{L("settings.knowledgeBackends.clearApiKey")}</span></Form.Item>
            </>}
          </> : null}
        </Form>
        <Space wrap className="settings-form-actions">
          <Button type="primary" loading={saveRerankerMutation.isPending} onClick={() => saveRerankerMutation.mutate()}>{L("settings.knowledgeBackends.save")}</Button>
          <Button icon={<CheckCircleOutlined />} loading={checkRerankerMutation.isPending} disabled={rerankerProvider === "disabled"} onClick={() => checkRerankerMutation.mutate()}>{L("settings.knowledgeBackends.test")}</Button>
        </Space>
        <ResultAlert check={rerankerCheck} L={L} />
        <Descriptions column={1} size="small">
          <Descriptions.Item label={L("settings.knowledgeBackends.rerankerProvider")}>{runtimeBackendLabel(runtimeConfig.active.reranker.provider, L)}</Descriptions.Item>
          <Descriptions.Item label={L("settings.knowledgeBackends.model")}>{runtimeConfig.active.reranker.model}</Descriptions.Item>
        </Descriptions>
      </Card>
    </div>
  );
}

function runtimeBackendLabel(value: string, L: Localizer): string {
  const known = new Set(["disabled", "tei", "http_cross_encoder", "exact", "hnsw", "ivfflat", "pgvector_exact", "pgvector_ann", "python_json_cosine", "unavailable"]);
  return known.has(value) ? L(`knowledge.value.${value}`) : value;
}

export const runtimeVectorRerankerIcon = <DeploymentUnitOutlined />;
