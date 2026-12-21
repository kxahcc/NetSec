import { useEffect, useMemo, useState } from "react";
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
  Tabs,
  Tag,
  Tooltip,
} from "antd";
import { CheckCircleOutlined, DatabaseOutlined, ReloadOutlined, SearchOutlined } from "@ant-design/icons";

import { api } from "../../api";
import { Panel } from "../../components/ui";
import { userFacingErrorMessage } from "../../product/error-message";
import { netsecQueryKeys } from "../../product/query-keys";
import type {
  RuntimeConfigurationCheckResponse,
  RuntimeConfigurationMutationResponse,
  RuntimeConfigurationStatus,
  RuntimeDatabaseConfig,
  RuntimeEmbeddingConfig,
  RuntimeKnowledgeRetrievalConfig,
} from "../../types";
import { configSourceLabel, storageBackendLabel } from "./settings-support";
import type { SettingsPageProps } from "./settings-types";
import {
  RuntimeKnowledgeBackendsSettings,
  runtimeKnowledgeBackendTabIcons,
} from "./runtime-knowledge-backends-settings";
import {
  RuntimeVectorRerankerSettings,
  runtimeVectorRerankerIcon,
} from "./runtime-vector-reranker-settings";

type DatabaseFormValues = RuntimeDatabaseConfig & {
  database_password?: string;
  clear_database_password?: boolean;
};

type EmbeddingFormValues = RuntimeEmbeddingConfig & {
  embedding_api_key?: string;
  clear_embedding_api_key?: boolean;
};

type RetrievalFormValues = RuntimeKnowledgeRetrievalConfig;

const databaseDefaults: DatabaseFormValues = {
  backend: "sqlite",
  sqlite_path: "runtime/state/netsec-control-plane.sqlite3",
  host: "127.0.0.1",
  port: 5432,
  database: "netsec",
  username: "netsec",
  password_env: "NETSEC_DATABASE_PASSWORD",
  sslmode: "prefer",
};

const embeddingDefaults: EmbeddingFormValues = {
  provider: "disabled",
  model: "bge-m3",
  base_url: "http://127.0.0.1:11434",
  api_path: null,
  auth_env: null,
  dimension: 1024,
  batch_size: 32,
  timeout_seconds: 30,
  max_retries: 2,
  normalize: true,
};

const retrievalDefaults: RetrievalFormValues = {
  strategy: "bm25",
  graph_expansion_enabled: true,
};

function databasePayload(values: DatabaseFormValues): RuntimeDatabaseConfig {
  const complete = { ...databaseDefaults, ...values };
  return {
    backend: complete.backend,
    sqlite_path: complete.sqlite_path,
    host: complete.host,
    port: Number(complete.port),
    database: complete.database,
    username: complete.username,
    password_env: complete.password_env,
    sslmode: complete.sslmode,
  };
}

function embeddingPayload(values: EmbeddingFormValues): RuntimeEmbeddingConfig {
  const complete = { ...embeddingDefaults, ...values };
  return {
    provider: complete.provider,
    model: complete.model,
    base_url: complete.base_url,
    api_path: complete.api_path || null,
    auth_env: complete.auth_env || null,
    dimension: Number(complete.dimension),
    batch_size: Number(complete.batch_size),
    timeout_seconds: Number(complete.timeout_seconds),
    max_retries: Number(complete.max_retries),
    normalize: Boolean(complete.normalize),
  };
}

function checkTone(status?: string) {
  if (status === "ok") return "success" as const;
  if (status === "failed") return "error" as const;
  return "warning" as const;
}

function checkDescription(
  check: RuntimeConfigurationCheckResponse,
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
) {
  const message = String(check.message || "");
  const translations: Array<[RegExp, string, Record<string, string | number | boolean>?]> = [
    [/In-memory storage is reachable/i, "settings.runtime.check.memoryReachable"],
    [/Database connection failed/i, "settings.runtime.check.databaseConnectionFailed"],
    [/PostgreSQL is connected, but the pgvector extension/i, "settings.runtime.check.pgvectorMigrationRequired"],
    [/Database connection and Knowledge schema/i, "settings.runtime.check.databaseSchemaReady"],
    [/Database probe failed/i, "settings.runtime.check.databaseProbeFailed"],
    [/pgvector migration requires/i, "settings.runtime.check.pgvectorRequiresPostgres"],
    [/Knowledge schema and pgvector ANN storage/i, "settings.runtime.check.pgvectorReady"],
    [/Database migration failed/i, "settings.runtime.check.databaseMigrationFailed"],
    [/Embedding is disabled/i, "settings.runtime.check.embeddingDisabled"],
    [
      /Embedding endpoint works, but returned dimension/i,
      "settings.runtime.check.embeddingDimensionMismatch",
      { dimension: String(check.details.observed_dimension || "-") },
    ],
    [/Embedding endpoint and model are available/i, "settings.runtime.check.embeddingReady"],
    [/Embedding probe failed/i, "settings.runtime.check.embeddingProbeFailed"],
  ];
  const translated = translations.find(([pattern]) => pattern.test(message));
  const primary = translated ? L(translated[1], translated[2]) : message;
  const technicalError = typeof check.details.error === "string" ? check.details.error : "";
  return technicalError ? `${primary} (${technicalError})` : primary;
}

function embeddingProviderLabel(provider: string | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string) {
  const labels: Record<string, string> = {
    disabled: "generated.lexicalOnly",
    hash: "generated.offlineHashVectors",
    ollama: "generated.localOllamaModel",
    openai_compatible: "generated.openaiCompatibleEmbedding",
  };
  const label = labels[String(provider || "disabled")];
  return label ? L(label) : String(provider || "-");
}

export function RuntimeDataSettings({
  L,
  locale,
  knowledgeCatalog,
  knowledgeIndexRuns,
  runAction,
  reindexKnowledge,
  onOpenWorkspace,
}: Pick<
  SettingsPageProps,
  "L" | "locale" | "knowledgeCatalog" | "knowledgeIndexRuns" | "runAction" | "reindexKnowledge" | "onOpenWorkspace"
>) {
  const { message } = App.useApp();
  const queryClient = useQueryClient();
  const [databaseForm] = Form.useForm<DatabaseFormValues>();
  const [embeddingForm] = Form.useForm<EmbeddingFormValues>();
  const [retrievalForm] = Form.useForm<RetrievalFormValues>();
  const [databaseCheck, setDatabaseCheck] = useState<RuntimeConfigurationCheckResponse | null>(null);
  const [embeddingCheck, setEmbeddingCheck] = useState<RuntimeConfigurationCheckResponse | null>(null);
  const showMutationError = (error: unknown) => {
    message.error(userFacingErrorMessage(error, L));
  };

  const runtimeConfigQuery = useQuery({
    queryKey: netsecQueryKeys.global.runtimeConfig,
    queryFn: () => api.runtimeConfig() as Promise<RuntimeConfigurationStatus>,
  });
  const runtimeConfig = runtimeConfigQuery.data;

  useEffect(() => {
    if (!runtimeConfig?.saved) return;
    databaseForm.setFieldsValue({ ...databaseDefaults, ...runtimeConfig.saved.database, database_password: "" });
    embeddingForm.setFieldsValue({ ...embeddingDefaults, ...runtimeConfig.saved.embedding, embedding_api_key: "" });
    retrievalForm.setFieldsValue({ ...retrievalDefaults, ...(runtimeConfig.saved.retrieval || {}) });
  }, [databaseForm, embeddingForm, retrievalForm, runtimeConfig]);

  const invalidateRuntime = async () => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.runtimeConfig }),
      queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.systemStatus }),
    ]);
  };

  const saveMutation = useMutation({
    mutationFn: async (section: "database" | "embedding" | "retrieval") => {
      if (!runtimeConfig?.saved) throw new Error(L("generated.runtimeConfigurationHasNotLoadedYet"));
      const databaseValues = section === "database"
        ? await databaseForm.validateFields()
        : ({ ...databaseDefaults, ...runtimeConfig.saved.database } as DatabaseFormValues);
      const embeddingValues = section === "embedding"
        ? await embeddingForm.validateFields()
        : ({ ...embeddingDefaults, ...runtimeConfig.saved.embedding } as EmbeddingFormValues);
      const retrievalValues = section === "retrieval"
        ? await retrievalForm.validateFields()
        : ({ ...retrievalDefaults, ...(runtimeConfig.saved.retrieval || {}) } as RetrievalFormValues);
      const response = (await api.updateRuntimeConfig({
        database: databasePayload(databaseValues),
        embedding: embeddingPayload(embeddingValues),
        retrieval: retrievalValues,
        database_password: section === "database" ? databaseValues.database_password || null : null,
        clear_database_password: section === "database" && Boolean(databaseValues.clear_database_password),
        embedding_api_key: section === "embedding" ? embeddingValues.embedding_api_key || null : null,
        clear_embedding_api_key: section === "embedding" && Boolean(embeddingValues.clear_embedding_api_key),
        actor_id: "operator",
      })) as RuntimeConfigurationMutationResponse;
      return response;
    },
    onSuccess: async (response, section) => {
      databaseForm.setFieldValue("database_password", "");
      embeddingForm.setFieldValue("embedding_api_key", "");
      await invalidateRuntime();
      message.success(
        section === "retrieval"
          ? L("settings.knowledgeRetrieval.saved")
          : response.restart_required
          ? L("generated.configurationSavedSecurelyRestartTheControlPlaneToApplyIt")
          : L("generated.configurationSaved"),
      );
    },
    onError: showMutationError,
  });

  const databaseCheckMutation = useMutation({
    mutationFn: async () => {
      const values = await databaseForm.validateFields();
      return (await api.checkRuntimeDatabase({
        database: databasePayload(values),
        database_password: values.database_password || null,
        check_pgvector: true,
      })) as RuntimeConfigurationCheckResponse;
    },
    onSuccess: setDatabaseCheck,
    onError: showMutationError,
  });

  const databaseMigrateMutation = useMutation({
    mutationFn: async () => {
      const databaseValues = await databaseForm.validateFields();
      const embeddingValues = await embeddingForm.validateFields();
      return (await api.migrateRuntimeDatabase({
        database: databasePayload(databaseValues),
        database_password: databaseValues.database_password || null,
        check_pgvector: true,
        embedding_dimension: Number(embeddingValues.dimension || 1024),
        create_pgvector_extension: true,
        create_ann_index: true,
      })) as RuntimeConfigurationCheckResponse;
    },
    onSuccess: async (result) => {
      setDatabaseCheck(result);
      await invalidateRuntime();
    },
    onError: showMutationError,
  });

  const embeddingCheckMutation = useMutation({
    mutationFn: async () => {
      const values = await embeddingForm.validateFields();
      return (await api.checkRuntimeEmbedding({
        embedding: embeddingPayload(values),
        embedding_api_key: values.embedding_api_key || null,
      })) as RuntimeConfigurationCheckResponse;
    },
    onSuccess: setEmbeddingCheck,
    onError: showMutationError,
  });

  const databaseBackend = Form.useWatch("backend", databaseForm) || runtimeConfig?.saved.database.backend || "sqlite";
  const embeddingProvider = Form.useWatch("provider", embeddingForm) || runtimeConfig?.saved.embedding.provider || "disabled";
  const retrievalStrategy = Form.useWatch("strategy", retrievalForm) || runtimeConfig?.saved.retrieval?.strategy || "bm25";
  const latestIndex = knowledgeIndexRuns[0] || null;
  const activeDatabase = runtimeConfig?.active.database;
  const activeEmbedding = runtimeConfig?.active.embedding;
  const activeRetrieval = runtimeConfig?.active.retrieval;
  const savedDatabase = runtimeConfig?.saved.database;
  const indexSummary = useMemo(
    () =>
      latestIndex
        ? `${latestIndex.chunk_count} ${L("generated.chunks")} · ${latestIndex.embedding_provider || L("generated.lexicalRetrieval")}/${latestIndex.embedding_model || "-"}`
        : L("generated.noIndexHasBeenBuilt"),
    [L, latestIndex],
  );

  const databaseTab = (
    <div className="runtime-settings-grid">
      <Card className="settings-card" bordered={false}>
        <div className="settings-section-head">
          <div>
            <h3>{L("generated.runtimeDatabase")}</h3>
            <p className="muted">{L("generated.storesMissionsConversationsCheckpointsEvidenceAndKnowledgeMetadata")}</p>
          </div>
          <Tag color={activeDatabase?.connected ? "green" : "orange"}>
            {activeDatabase?.connected ? L("generated.connected") : L("generated.notConnected")}
          </Tag>
        </div>
        <Form form={databaseForm} layout="vertical" initialValues={databaseDefaults} requiredMark={false}>
          <Form.Item name="backend" label={L("generated.databaseType")} rules={[{ required: true }]}>
            <Select
              options={[
                { value: "sqlite", label: L("generated.sqliteSingleNodePersistent") },
                { value: "postgresql", label: L("generated.postgresqlPgvectorRecommended") },
                { value: "memory", label: L("generated.inMemoryTemporaryDiagnosticsOnly") },
              ]}
            />
          </Form.Item>
          {databaseBackend === "sqlite" ? (
            <Form.Item name="sqlite_path" label={L("generated.sqliteFile")} rules={[{ required: true }]}>
              <Input placeholder="runtime/state/netsec-control-plane.sqlite3" />
            </Form.Item>
          ) : null}
          {databaseBackend === "postgresql" ? (
            <>
              <div className="settings-form-two-column">
                <Form.Item name="host" label={L("generated.host.1c2a5c80")} rules={[{ required: true }]}><Input /></Form.Item>
                <Form.Item name="port" label={L("generated.port")} rules={[{ required: true }]}><InputNumber min={1} max={65535} style={{ width: "100%" }} /></Form.Item>
                <Form.Item name="database" label={L("generated.database")} rules={[{ required: true }]}><Input /></Form.Item>
                <Form.Item name="username" label={L("generated.username")} rules={[{ required: true }]}><Input /></Form.Item>
                <Form.Item name="sslmode" label={L("generated.sslMode")}><Select options={["disable", "allow", "prefer", "require", "verify-ca", "verify-full"].map((value) => ({ value, label: value }))} /></Form.Item>
                <Form.Item name="password_env" label={L("generated.passwordSecretName")} tooltip={L("generated.aLocalSecretIdentifierTheWebWritesThePasswordToTheProtected")}><Input /></Form.Item>
              </div>
              <Form.Item name="database_password" label={savedDatabase?.password_configured ? L("generated.replaceDatabasePassword") : L("generated.databasePassword")}>
                <Input.Password autoComplete="new-password" />
              </Form.Item>
              <Form.Item name="clear_database_password" valuePropName="checked"><Switch /> <span className="settings-inline-label">{L("generated.clearSavedPassword")}</span></Form.Item>
            </>
          ) : null}
        </Form>
        <Space wrap className="settings-form-actions">
          <Button type="primary" loading={saveMutation.isPending} onClick={() => saveMutation.mutate("database")}>{L("generated.saveDatabaseConfiguration")}</Button>
          <Button icon={<CheckCircleOutlined />} loading={databaseCheckMutation.isPending} onClick={() => databaseCheckMutation.mutate()}>{L("generated.testConnection")}</Button>
          {databaseBackend === "postgresql" ? (
            <Tooltip title={L("generated.createsTheKnowledgeSchemaVectorExtensionVectorColumnAndHnswIndex")}>
              <Button icon={<DatabaseOutlined />} loading={databaseMigrateMutation.isPending} onClick={() => databaseMigrateMutation.mutate()}>{L("generated.checkAndMigratePgvector")}</Button>
            </Tooltip>
          ) : null}
        </Space>
        {databaseCheck ? <Alert className="settings-result-alert" showIcon type={checkTone(databaseCheck.status)} title={databaseCheck.status === "ok" ? L("generated.databaseCheckPassed") : databaseCheck.status === "failed" ? L("generated.databaseCheckFailed") : L("generated.databaseWorksWithFollowUpRequired")} description={checkDescription(databaseCheck, L)} /> : null}
      </Card>

      <Card className="settings-card compact" bordered={false}>
        <h3>{L("generated.activeRuntimeState")}</h3>
        <Descriptions column={1} size="small">
          <Descriptions.Item label={L("generated.backend")}>{storageBackendLabel(activeDatabase?.mode, L)}</Descriptions.Item>
          <Descriptions.Item label={L("generated.connection")}>{activeDatabase?.connected ? L("generated.healthy") : activeDatabase?.error || L("generated.notEstablished")}</Descriptions.Item>
          <Descriptions.Item label="pgvector">{activeDatabase?.pgvector_available ? `${L("generated.available.359cc99e")} ${activeDatabase.pgvector_version || ""}` : L("generated.notEnabled")}</Descriptions.Item>
          <Descriptions.Item label={L("generated.retrievalBackend")}>{storageBackendLabel(activeDatabase?.vector_retrieval_backend, L)}</Descriptions.Item>
          <Descriptions.Item label={L("generated.location")}>{activeDatabase?.location || "-"}</Descriptions.Item>
        </Descriptions>
        <Alert
          type={databaseBackend === "postgresql" ? "info" : databaseBackend === "sqlite" ? "success" : "warning"}
          showIcon
          title={databaseBackend === "postgresql" ? L("generated.recommendedForDurableKaliOperationAndVectorRetrieval") : databaseBackend === "sqlite" ? L("generated.suitableForFirstSingleNodeDeployment") : L("generated.persistenceDisabled")}
          description={databaseBackend === "postgresql" ? L("generated.afterTheFirstMigrationVerifyPgvectorStatusSavingNeverHotSwapsA") : L("generated.youCanMigrateToPostgresqlLaterTheDatabaseIsNeverHotSwapped")}
        />
      </Card>
    </div>
  );

  const embeddingTab = (
    <div className="runtime-settings-grid">
      <Card className="settings-card" bordered={false}>
        <div className="settings-section-head">
          <div>
            <h3>{L("generated.embeddingRag")}</h3>
            <p className="muted">{L("generated.knowledgeIsLoadedIntoAgentContextByDefaultVectorSearchRetrievesCandidates")}</p>
          </div>
          <Tag color={activeEmbedding?.enabled ? "green" : "default"}>{embeddingProviderLabel(activeEmbedding?.provider, L)}</Tag>
        </div>
        <Form form={embeddingForm} layout="vertical" initialValues={embeddingDefaults} requiredMark={false}>
          <Form.Item name="provider" label={L("generated.embeddingProvider")} rules={[{ required: true }]}>
            <Select options={[
              { value: "ollama", label: L("generated.ollamaRecommendedLocalBgeM3") },
              { value: "openai_compatible", label: L("generated.openaiCompatible") },
              { value: "hash", label: L("generated.hashOfflineDevelopmentFallback") },
              { value: "disabled", label: L("generated.disabledLexicalRetrievalOnly") },
            ]} />
          </Form.Item>
          {embeddingProvider !== "disabled" && embeddingProvider !== "hash" ? (
            <>
              <div className="settings-form-two-column">
                <Form.Item name="model" label={L("generated.model")} rules={[{ required: true }]}><Input placeholder="bge-m3" /></Form.Item>
                <Form.Item name="dimension" label={L("generated.vectorDimension")} rules={[{ required: true }]}><InputNumber min={8} max={8192} style={{ width: "100%" }} /></Form.Item>
                <Form.Item name="base_url" label={L("generated.baseUrl")} rules={[{ required: true }]}><Input placeholder="http://127.0.0.1:11434" /></Form.Item>
                <Form.Item name="api_path" label={L("generated.apiPathOptional")}><Input placeholder={embeddingProvider === "ollama" ? "/api/embed" : "/v1/embeddings"} /></Form.Item>
                <Form.Item name="batch_size" label={L("generated.batchSize")}><InputNumber min={1} max={256} style={{ width: "100%" }} /></Form.Item>
                <Form.Item name="timeout_seconds" label={L("generated.timeoutSeconds")}><InputNumber min={1} max={300} style={{ width: "100%" }} /></Form.Item>
              </div>
              {embeddingProvider === "openai_compatible" ? (
                <>
                  <Form.Item name="auth_env" label={L("generated.apiKeySecretName")}><Input placeholder="NETSEC_EMBEDDING_API_KEY" /></Form.Item>
                  <Form.Item name="embedding_api_key" label={runtimeConfig?.saved.embedding.api_key_configured ? L("generated.replaceApiKey") : L("generated.apiKey")}><Input.Password autoComplete="new-password" /></Form.Item>
                  <Form.Item name="clear_embedding_api_key" valuePropName="checked"><Switch /> <span className="settings-inline-label">{L("generated.clearSavedApiKey")}</span></Form.Item>
                </>
              ) : null}
              <Form.Item name="normalize" valuePropName="checked"><Switch /> <span className="settings-inline-label">{L("generated.normalizeVectors")}</span></Form.Item>
            </>
          ) : null}
        </Form>
        {embeddingProvider === "disabled" ? (
          <Alert
            className="settings-result-alert"
            type="info"
            showIcon
            title={L("generated.lexicalRetrievalOnly")}
            description={L("generated.knowledgeStillEntersAgentContextButVectorRecallIsDisabledAfterEnabling")}
          />
        ) : null}
        <Space wrap className="settings-form-actions">
          <Button type="primary" loading={saveMutation.isPending} onClick={() => saveMutation.mutate("embedding")}>{L("generated.saveEmbeddingConfiguration")}</Button>
          <Button icon={<SearchOutlined />} loading={embeddingCheckMutation.isPending} disabled={embeddingProvider === "disabled"} onClick={() => embeddingCheckMutation.mutate()}>{embeddingProvider === "ollama" ? L("generated.probeOllamaAndModel") : L("generated.testEmbedding")}</Button>
          <Tooltip title={runtimeConfig?.pending_restart ? L("generated.restartTheControlPlaneBeforeRebuildingTheIndexAfterSavingConfiguration") : ""}>
            <Button icon={<ReloadOutlined />} disabled={Boolean(runtimeConfig?.pending_restart)} onClick={() => runAction(reindexKnowledge, L("generated.knowledgeReindexFailed"))}>{L("generated.rebuildVectorIndex")}</Button>
          </Tooltip>
        </Space>
        {embeddingCheck ? <Alert className="settings-result-alert" showIcon type={checkTone(embeddingCheck.status)} title={embeddingCheck.status === "ok" ? L("generated.embeddingCheckPassed") : embeddingCheck.status === "failed" ? L("generated.embeddingCheckFailed") : L("generated.embeddingWorksButConfigurationNeedsAdjustment")} description={checkDescription(embeddingCheck, L)} /> : null}
      </Card>

      <Card className="settings-card compact" bordered={false}>
        <h3>{L("generated.knowledgeIndex")}</h3>
        {activeEmbedding?.index_stale ? (
          <Alert
            className="settings-result-alert"
            type="warning"
            showIcon
            title={L("generated.vectorIndexRebuildRequired")}
            description={L("generated.theActiveEmbeddingModelDoesNotMatchTheLatestIndexOrNo")}
          />
        ) : null}
        <Descriptions column={1} size="small">
          <Descriptions.Item label={L("generated.sources.d462267a")}>{knowledgeCatalog.length}</Descriptions.Item>
          <Descriptions.Item label={L("generated.activeSources")}>{knowledgeCatalog.filter((item) => item.source.status === "active").length}</Descriptions.Item>
          <Descriptions.Item label={L("generated.latestIndex")}>{indexSummary}</Descriptions.Item>
          <Descriptions.Item label={L("generated.runtimeModel")}>{embeddingProviderLabel(activeEmbedding?.provider, L)} / {activeEmbedding?.model || "-"}</Descriptions.Item>
          <Descriptions.Item label={L("generated.providerStatus")}>{activeEmbedding?.provider_available ? L("generated.available.359cc99e") : activeEmbedding?.enabled ? L("generated.notReady.112be9b3") : L("generated.disabled.decf04d6")}</Descriptions.Item>
          <Descriptions.Item label={L("generated.indexRuns.e5d6cf8f")}>{activeEmbedding?.index_run_count ?? 0}</Descriptions.Item>
          <Descriptions.Item label={L("generated.embeddings.61cb548e")}>{activeEmbedding?.latest_index?.embedding_count ?? 0}</Descriptions.Item>
          <Descriptions.Item label={L("generated.retrievalBackend")}>{storageBackendLabel(runtimeConfig?.active.database.vector_retrieval_backend, L)}</Descriptions.Item>
        </Descriptions>
        <Space wrap>
          <Button type="primary" onClick={() => onOpenWorkspace("knowledge")}>{L("generated.manageKnowledge")}</Button>
          <Button onClick={() => void runtimeConfigQuery.refetch()}>{L("generated.refreshRuntimeStatus")}</Button>
        </Space>
      </Card>
    </div>
  );

  const retrievalTab = (
    <div className="runtime-settings-grid">
      <Card
        className="settings-card"
        bordered={false}
        title={L("settings.knowledgeRetrieval.title")}
        extra={<Tag color={retrievalStrategy === "bm25" ? "green" : "blue"}>{retrievalStrategy === "bm25" ? L("settings.knowledgeRetrieval.bm25") : L("settings.knowledgeRetrieval.hybrid")}</Tag>}
      >
        <p className="muted">{L("settings.knowledgeRetrieval.description")}</p>
        <Form form={retrievalForm} layout="vertical" initialValues={retrievalDefaults} requiredMark={false}>
          <Form.Item name="strategy" label={L("settings.knowledgeRetrieval.strategy")} rules={[{ required: true }]}>
            <Select
              options={[
                { value: "bm25", label: L("settings.knowledgeRetrieval.bm25") },
                { value: "hybrid", label: L("settings.knowledgeRetrieval.hybrid") },
              ]}
            />
          </Form.Item>
          <Form.Item name="graph_expansion_enabled" label={L("settings.knowledgeRetrieval.graph")} valuePropName="checked">
            <Switch />
          </Form.Item>
          <p className="muted">{L("settings.knowledgeRetrieval.graphHint")}</p>
        </Form>
        <Alert
          showIcon
          type={retrievalStrategy === "bm25" ? "success" : "info"}
          title={retrievalStrategy === "bm25" ? L("settings.knowledgeRetrieval.bm25Summary") : L("settings.knowledgeRetrieval.hybridSummary")}
          description={L("settings.knowledgeRetrieval.description")}
        />
        <Space wrap className="settings-form-actions">
          <Button type="primary" loading={saveMutation.isPending} onClick={() => saveMutation.mutate("retrieval")}>
            {L("settings.knowledgeRetrieval.save")}
          </Button>
        </Space>
      </Card>
      <Card className="settings-card compact" bordered={false} title={L("generated.activeRuntimeState")}>
        <Descriptions column={1} size="small">
          <Descriptions.Item label={L("settings.knowledgeRetrieval.strategy")}>
            {activeRetrieval?.strategy === "hybrid"
              ? L("settings.knowledgeRetrieval.hybridSummary")
              : L("settings.knowledgeRetrieval.bm25Summary")}
          </Descriptions.Item>
          <Descriptions.Item label={L("settings.knowledgeRetrieval.semanticState")}>
            {activeRetrieval?.semantic_enabled ? L("settings.knowledgeRetrieval.enabled") : L("settings.knowledgeRetrieval.disabled")}
          </Descriptions.Item>
          <Descriptions.Item label={L("settings.knowledgeRetrieval.rerankerState")}>
            {activeRetrieval?.reranker_enabled ? L("settings.knowledgeRetrieval.enabled") : L("settings.knowledgeRetrieval.disabled")}
          </Descriptions.Item>
          <Descriptions.Item label={L("settings.knowledgeRetrieval.externalSearchState")}>
            {activeRetrieval?.external_search_enabled ? L("settings.knowledgeRetrieval.enabled") : L("settings.knowledgeRetrieval.disabled")}
          </Descriptions.Item>
          <Descriptions.Item label={L("settings.knowledgeRetrieval.graph")}>
            {activeRetrieval?.graph_expansion_enabled ? L("settings.knowledgeRetrieval.enabled") : L("settings.knowledgeRetrieval.disabled")}
          </Descriptions.Item>
        </Descriptions>
      </Card>
    </div>
  );

  const pendingRestartLabels = (runtimeConfig?.pending_sections || [])
    .map((section) => section === "database"
      ? L("generated.database")
      : section === "embedding"
        ? L("generated.embeddingRag")
        : section === "retrieval"
          ? L("settings.knowledgeRetrieval.tab")
          : section)
    .join(locale === "zh-CN" ? "、" : ", ");

  return (
    <Panel id="settings-data" title={L("generated.dataKnowledge")} eyebrow={L("generated.persistenceRag")} span="span-12">
      {runtimeConfig ? (
        <div className="settings-contract-strip">
          <span>
            <strong>{L("settings.contract.source")}:</strong>{" "}
            {configSourceLabel(runtimeConfig.saved.source, L)}
          </span>
          <span>
            <strong>{L("settings.contract.effectiveValue")}:</strong>{" "}
            {storageBackendLabel(runtimeConfig.active.database.mode, L)} ·{" "}
            {L(
              runtimeConfig.active.retrieval.strategy === "bm25"
                ? "settings.knowledgeRetrieval.bm25"
                : "settings.knowledgeRetrieval.hybrid",
            )}
          </span>
          <span>
            <strong>{L("settings.contract.readback")}:</strong>{" "}
            {runtimeConfig.pending_restart
              ? L("settings.contract.pendingRestart")
              : runtimeConfig.reindex_required
                ? L("settings.contract.pendingReindex")
                : L("settings.contract.active")}
          </span>
          <span>
            <strong>{L("settings.contract.consumer")}:</strong>{" "}
            {L("settings.contract.dataConsumer")}
          </span>
          <span>
            <strong>{L("settings.contract.applyMode")}:</strong>{" "}
            {runtimeConfig.pending_restart && runtimeConfig.reindex_required
              ? L("settings.contract.dataApplyRestartReindex")
              : runtimeConfig.pending_restart
                ? L("settings.contract.dataApplyRestart")
                : runtimeConfig.reindex_required
                  ? L("settings.contract.dataApplyReindex")
                  : L("settings.contract.dataApplyActive")}
          </span>
        </div>
      ) : null}
      {runtimeConfigQuery.isError ? <Alert type="error" showIcon title={L("generated.unableToLoadRuntimeConfiguration")} description={userFacingErrorMessage(runtimeConfigQuery.error, L)} /> : null}
      {runtimeConfig?.pending_restart ? (
        <Alert
          className="settings-runtime-banner"
          type="warning"
          showIcon
          title={L("generated.savedConfigurationIsPending")}
          description={L("generated.restartTheControlPlaneAfterActiveMissionsAreSafelyStoppedPending", { value1: pendingRestartLabels, value2: pendingRestartLabels })}
        />
      ) : null}
      <Tabs
        destroyOnHidden
        size="small"
        tabBarGutter={12}
        items={[
          { key: "database", label: <span><DatabaseOutlined /> {L("generated.database")}</span>, children: databaseTab },
          { key: "retrieval", label: <span><SearchOutlined /> {L("settings.knowledgeRetrieval.tab")}</span>, children: retrievalTab },
          { key: "embedding", label: <span><SearchOutlined /> {L("generated.embeddingRag")}</span>, children: embeddingTab },
          {
            key: "vector_reranker",
            label: <span>{runtimeVectorRerankerIcon} {L("settings.knowledgeBackends.vectorReranker")}</span>,
            children: <RuntimeVectorRerankerSettings L={L} />,
          },
          {
            key: "search_index",
            label: <span>{runtimeKnowledgeBackendTabIcons.search_index} {L("settings.knowledgeBackends.search")}</span>,
            children: <RuntimeKnowledgeBackendsSettings section="search_index" L={L} />,
          },
          {
            key: "knowledge_graph",
            label: <span>{runtimeKnowledgeBackendTabIcons.knowledge_graph} {L("settings.knowledgeBackends.graph")}</span>,
            children: <RuntimeKnowledgeBackendsSettings section="knowledge_graph" L={L} />,
          },
          {
            key: "object_storage",
            label: <span>{runtimeKnowledgeBackendTabIcons.object_storage} {L("settings.knowledgeBackends.storage")}</span>,
            children: <RuntimeKnowledgeBackendsSettings section="object_storage" L={L} />,
          },
        ]}
      />
    </Panel>
  );
}
