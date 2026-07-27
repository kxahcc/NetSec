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
import {
  ApartmentOutlined,
  CheckCircleOutlined,
  CloudServerOutlined,
  FolderOpenOutlined,
} from "@ant-design/icons";

import { api } from "../../api";
import { netsecQueryKeys } from "../../product/query-keys";
import type {
  RuntimeConfigurationCheckResponse,
  RuntimeConfigurationMutationResponse,
  RuntimeConfigurationStatus,
  RuntimeDatabaseConfig,
  RuntimeEmbeddingConfig,
  RuntimeKnowledgeGraphConfig,
  RuntimeObjectStorageConfig,
  RuntimeSearchIndexConfig,
} from "../../types";
import type { Localizer } from "../../i18n";

type SearchFormValues = RuntimeSearchIndexConfig & {
  search_index_password?: string;
  clear_search_index_password?: boolean;
};

type GraphFormValues = RuntimeKnowledgeGraphConfig & {
  knowledge_graph_password?: string;
  clear_knowledge_graph_password?: boolean;
};

type ObjectStorageFormValues = RuntimeObjectStorageConfig & {
  object_storage_access_key?: string;
  clear_object_storage_access_key?: boolean;
  object_storage_secret_key?: string;
  clear_object_storage_secret_key?: boolean;
};

const searchDefaults: SearchFormValues = {
  provider: "disabled",
  base_url: "http://127.0.0.1:9200",
  index_name: "netsec-knowledge-v1",
  username: null,
  password_env: "NETSEC_SEARCH_INDEX_PASSWORD",
  verify_tls: true,
  timeout_seconds: 10,
};

const graphDefaults: GraphFormValues = {
  provider: "sql",
  uri: "bolt://127.0.0.1:7687",
  database: "neo4j",
  username: "neo4j",
  password_env: "NETSEC_NEO4J_PASSWORD",
  encrypted: false,
  timeout_seconds: 10,
};

const objectStorageDefaults: ObjectStorageFormValues = {
  provider: "local",
  local_path: "knowledge/objects",
  endpoint_url: null,
  bucket: "netsec",
  prefix: "knowledge/objects",
  region_name: null,
  access_key_env: "NETSEC_OBJECT_STORAGE_ACCESS_KEY",
  secret_key_env: "NETSEC_OBJECT_STORAGE_SECRET_KEY",
  secure: true,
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

function searchPayload(values: RuntimeSearchIndexConfig): RuntimeSearchIndexConfig {
  const normalized = { ...searchDefaults, ...values };
  return {
    provider: normalized.provider,
    base_url: normalized.base_url,
    index_name: normalized.index_name,
    username: normalized.username || null,
    password_env: normalized.password_env,
    verify_tls: Boolean(normalized.verify_tls),
    timeout_seconds: Number(normalized.timeout_seconds),
  };
}

function graphPayload(values: RuntimeKnowledgeGraphConfig): RuntimeKnowledgeGraphConfig {
  const normalized = { ...graphDefaults, ...values };
  return {
    provider: normalized.provider,
    uri: normalized.uri,
    database: normalized.database,
    username: normalized.username,
    password_env: normalized.password_env,
    encrypted: Boolean(normalized.encrypted),
    timeout_seconds: Number(normalized.timeout_seconds),
  };
}

function objectStoragePayload(values: RuntimeObjectStorageConfig): RuntimeObjectStorageConfig {
  return {
    provider: values.provider,
    local_path: values.local_path,
    endpoint_url: values.endpoint_url || null,
    bucket: values.bucket,
    prefix: values.prefix,
    region_name: values.region_name || null,
    access_key_env: values.access_key_env,
    secret_key_env: values.secret_key_env,
    secure: Boolean(values.secure),
  };
}

function tone(status?: string) {
  if (status === "ok") return "success" as const;
  if (status === "failed") return "error" as const;
  return "warning" as const;
}

function CheckResult({ check, L }: { check: RuntimeConfigurationCheckResponse | null; L: Localizer }) {
  if (!check) return null;
  const title = check.status === "ok"
    ? L("settings.knowledgeBackends.connectionPassed")
    : check.status === "failed"
      ? L("settings.knowledgeBackends.connectionFailed")
      : L("settings.knowledgeBackends.connectionWarning");
  const technicalError = typeof check.details.error === "string" ? check.details.error : "";
  return (
    <Alert
      className="settings-result-alert"
      showIcon
      type={tone(check.status)}
      title={title}
      description={technicalError || localizedCheckDescription(check, L)}
    />
  );
}

function localizedCheckDescription(check: RuntimeConfigurationCheckResponse, L: Localizer): string {
  const provider = String(check.details.provider || "");
  if (check.component === "search_index") {
    if (provider === "disabled") return L("settings.knowledgeBackends.check.searchDisabled");
    if (check.status === "ok") return L("settings.knowledgeBackends.check.searchAvailable");
  }
  if (check.component === "knowledge_graph") {
    if (provider === "sql") {
      return L(check.status === "ok"
        ? "settings.knowledgeBackends.check.graphSqlAvailable"
        : "settings.knowledgeBackends.check.graphSqlPending");
    }
    if (check.status === "ok") return L("settings.knowledgeBackends.check.graphAvailable");
  }
  if (check.component === "object_storage" && check.status === "ok") {
    return L("settings.knowledgeBackends.check.storageAvailable");
  }
  if (check.status === "failed") return L("settings.knowledgeBackends.check.failed");
  return L("settings.knowledgeBackends.check.warning");
}

function backendLabel(value: string, L: Localizer): string {
  const labels: Record<string, string> = {
    disabled: L("settings.knowledgeBackends.disabled"),
    local: L("settings.knowledgeBackends.localCas"),
    sql: L("settings.knowledgeBackends.sqlGraph"),
    opensearch: "OpenSearch",
    neo4j: "Neo4j",
    s3: "S3 / MinIO",
  };
  return labels[value] || value;
}

function PendingTag({ section, runtimeConfig, L }: {
  section: string;
  runtimeConfig: RuntimeConfigurationStatus;
  L: Localizer;
}) {
  return runtimeConfig.pending_sections.includes(section) ? (
    <Tag color="gold">{L("settings.knowledgeBackends.pendingRestart")}</Tag>
  ) : null;
}

export function RuntimeKnowledgeBackendsSettings({ section, L }: {
  section: "search_index" | "knowledge_graph" | "object_storage";
  L: Localizer;
}) {
  const { message } = App.useApp();
  const queryClient = useQueryClient();
  const [searchForm] = Form.useForm<SearchFormValues>();
  const [graphForm] = Form.useForm<GraphFormValues>();
  const [objectForm] = Form.useForm<ObjectStorageFormValues>();
  const [check, setCheck] = useState<RuntimeConfigurationCheckResponse | null>(null);
  const runtimeQuery = useQuery({
    queryKey: netsecQueryKeys.global.runtimeConfig,
    queryFn: () => api.runtimeConfig() as Promise<RuntimeConfigurationStatus>,
  });
  const runtimeConfig = runtimeQuery.data;

  useEffect(() => {
    if (!runtimeConfig) return;
    searchForm.setFieldsValue({
      ...searchDefaults,
      ...runtimeConfig.saved.search_index,
      search_index_password: "",
      clear_search_index_password: false,
    });
    graphForm.setFieldsValue({
      ...graphDefaults,
      ...runtimeConfig.saved.knowledge_graph,
      knowledge_graph_password: "",
      clear_knowledge_graph_password: false,
    });
    objectForm.setFieldsValue({
      ...objectStorageDefaults,
      ...runtimeConfig.saved.object_storage,
      object_storage_access_key: "",
      object_storage_secret_key: "",
      clear_object_storage_access_key: false,
      clear_object_storage_secret_key: false,
    });
  }, [graphForm, objectForm, runtimeConfig, searchForm]);

  const invalidateRuntime = async () => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.runtimeConfig }),
      queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.systemStatus }),
    ]);
  };

  const saveMutation = useMutation({
    mutationFn: async () => {
      if (!runtimeConfig) throw new Error("Runtime configuration has not loaded");
      const searchValues = section === "search_index"
        ? await searchForm.validateFields()
        : ({ ...searchDefaults, ...runtimeConfig.saved.search_index } as SearchFormValues);
      const graphValues = section === "knowledge_graph"
        ? await graphForm.validateFields()
        : ({ ...graphDefaults, ...runtimeConfig.saved.knowledge_graph } as GraphFormValues);
      const objectValues = section === "object_storage"
        ? await objectForm.validateFields()
        : ({ ...objectStorageDefaults, ...runtimeConfig.saved.object_storage } as ObjectStorageFormValues);
      return api.updateRuntimeConfig({
        database: databasePayload(runtimeConfig.saved.database),
        embedding: embeddingPayload(runtimeConfig.saved.embedding),
        search_index: searchPayload(searchValues),
        knowledge_graph: graphPayload(graphValues),
        object_storage: objectStoragePayload(objectValues),
        search_index_password: section === "search_index" ? searchValues.search_index_password || null : null,
        clear_search_index_password: section === "search_index" && Boolean(searchValues.clear_search_index_password),
        knowledge_graph_password: section === "knowledge_graph" ? graphValues.knowledge_graph_password || null : null,
        clear_knowledge_graph_password: section === "knowledge_graph" && Boolean(graphValues.clear_knowledge_graph_password),
        object_storage_access_key: section === "object_storage" ? objectValues.object_storage_access_key || null : null,
        clear_object_storage_access_key: section === "object_storage" && Boolean(objectValues.clear_object_storage_access_key),
        object_storage_secret_key: section === "object_storage" ? objectValues.object_storage_secret_key || null : null,
        clear_object_storage_secret_key: section === "object_storage" && Boolean(objectValues.clear_object_storage_secret_key),
        actor_id: "operator",
      }) as Promise<RuntimeConfigurationMutationResponse>;
    },
    onSuccess: async () => {
      searchForm.setFieldValue("search_index_password", "");
      graphForm.setFieldValue("knowledge_graph_password", "");
      objectForm.setFieldValue("object_storage_access_key", "");
      objectForm.setFieldValue("object_storage_secret_key", "");
      await invalidateRuntime();
      message.success(L("settings.knowledgeBackends.saved"));
    },
    onError: (error) => message.error(error instanceof Error ? error.message : String(error)),
  });

  const checkMutation = useMutation({
    mutationFn: async () => {
      if (section === "search_index") {
        const values = await searchForm.validateFields();
        return api.checkRuntimeSearchIndex({
          search_index: searchPayload(values),
          search_index_password: values.search_index_password || null,
        });
      }
      if (section === "knowledge_graph") {
        const values = await graphForm.validateFields();
        return api.checkRuntimeKnowledgeGraph({
          knowledge_graph: graphPayload(values),
          knowledge_graph_password: values.knowledge_graph_password || null,
        });
      }
      const values = await objectForm.validateFields();
      return api.checkRuntimeObjectStorage({
        object_storage: objectStoragePayload(values),
        access_key: values.object_storage_access_key || null,
        secret_key: values.object_storage_secret_key || null,
      });
    },
    onSuccess: (result) => setCheck(result as RuntimeConfigurationCheckResponse),
    onError: (error) => message.error(error instanceof Error ? error.message : String(error)),
  });

  const searchProvider = Form.useWatch("provider", searchForm) || runtimeConfig?.saved.search_index.provider || "disabled";
  const graphProvider = Form.useWatch("provider", graphForm) || runtimeConfig?.saved.knowledge_graph.provider || "sql";
  const objectProvider = Form.useWatch("provider", objectForm) || runtimeConfig?.saved.object_storage.provider || "local";

  if (!runtimeConfig) {
    return <Card loading className="settings-card" bordered={false} />;
  }

  const actions = (
    <Space wrap className="settings-form-actions">
      <Button type="primary" loading={saveMutation.isPending} onClick={() => saveMutation.mutate()}>
        {L("settings.knowledgeBackends.save")}
      </Button>
      <Button icon={<CheckCircleOutlined />} loading={checkMutation.isPending} onClick={() => checkMutation.mutate()}>
        {L("settings.knowledgeBackends.test")}
      </Button>
    </Space>
  );

  if (section === "search_index") {
    const saved = runtimeConfig.saved.search_index;
    const active = runtimeConfig.active.search_index;
    return (
      <div className="runtime-settings-grid">
        <Card className="settings-card" bordered={false} title={L("settings.knowledgeBackends.searchTitle")} extra={<PendingTag section={section} runtimeConfig={runtimeConfig} L={L} />}>
          <p className="muted">{L("settings.knowledgeBackends.searchDescription")}</p>
          <Form form={searchForm} layout="vertical" initialValues={searchDefaults} requiredMark="optional">
            <Form.Item name="provider" label={L("settings.knowledgeBackends.searchProvider")} rules={[{ required: true }]}>
              <Select options={[{ value: "disabled", label: L("settings.knowledgeBackends.disabled") }, { value: "opensearch", label: "OpenSearch" }]} />
            </Form.Item>
            {searchProvider === "opensearch" ? <>
              <div className="settings-form-two-column">
                <Form.Item name="base_url" label={L("settings.knowledgeBackends.baseUrl")} rules={[{ required: true }]}><Input /></Form.Item>
                <Form.Item name="index_name" label={L("settings.knowledgeBackends.indexName")} rules={[{ required: true }]}><Input /></Form.Item>
                <Form.Item name="username" label={L("settings.knowledgeBackends.username")}><Input /></Form.Item>
                <Form.Item name="password_env" label={L("settings.knowledgeBackends.passwordSecret")} rules={[{ required: true }]}><Input /></Form.Item>
                <Form.Item name="timeout_seconds" label={L("settings.knowledgeBackends.timeout")}><InputNumber min={1} max={120} style={{ width: "100%" }} /></Form.Item>
                <Form.Item name="verify_tls" valuePropName="checked"><Switch /> <span className="settings-inline-label">{L("settings.knowledgeBackends.verifyTls")}</span></Form.Item>
              </div>
              <Form.Item name="search_index_password" label={saved.password_configured ? L("settings.knowledgeBackends.replacePassword") : L("settings.knowledgeBackends.password")}><Input.Password autoComplete="new-password" /></Form.Item>
              <Form.Item name="clear_search_index_password" valuePropName="checked"><Switch /> <span className="settings-inline-label">{L("settings.knowledgeBackends.clearPassword")}</span></Form.Item>
            </> : null}
          </Form>
          {actions}
          <CheckResult check={check} L={L} />
        </Card>
        <Card className="settings-card compact" bordered={false} title={L("settings.knowledgeBackends.active")}>
          <Descriptions column={1} size="small">
            <Descriptions.Item label={L("settings.knowledgeBackends.searchProvider")}>{backendLabel(active.provider, L)}</Descriptions.Item>
            <Descriptions.Item label={L("settings.knowledgeBackends.baseUrl")}>{active.base_url || "-"}</Descriptions.Item>
            <Descriptions.Item label={L("settings.knowledgeBackends.indexName")}>{active.index_name || "-"}</Descriptions.Item>
          </Descriptions>
        </Card>
      </div>
    );
  }

  if (section === "knowledge_graph") {
    const saved = runtimeConfig.saved.knowledge_graph;
    const active = runtimeConfig.active.knowledge_graph;
    const counts = active.sql_graph || { entity_count: 0, relation_count: 0, mention_count: 0 };
    return (
      <div className="runtime-settings-grid">
        <Card className="settings-card" bordered={false} title={L("settings.knowledgeBackends.graphTitle")} extra={<PendingTag section={section} runtimeConfig={runtimeConfig} L={L} />}>
          <p className="muted">{L("settings.knowledgeBackends.graphDescription")}</p>
          <Form form={graphForm} layout="vertical" initialValues={graphDefaults} requiredMark="optional">
            <Form.Item name="provider" label={L("settings.knowledgeBackends.graphProvider")} rules={[{ required: true }]}>
              <Select options={[{ value: "sql", label: L("settings.knowledgeBackends.sqlGraph") }, { value: "neo4j", label: L("settings.knowledgeBackends.neo4j") }]} />
            </Form.Item>
            {graphProvider === "neo4j" ? <>
              <div className="settings-form-two-column">
                <Form.Item name="uri" label={L("settings.knowledgeBackends.uri")} rules={[{ required: true }]}><Input /></Form.Item>
                <Form.Item name="database" label={L("settings.knowledgeBackends.database")} rules={[{ required: true }]}><Input /></Form.Item>
                <Form.Item name="username" label={L("settings.knowledgeBackends.username")} rules={[{ required: true }]}><Input /></Form.Item>
                <Form.Item name="password_env" label={L("settings.knowledgeBackends.passwordSecret")} rules={[{ required: true }]}><Input /></Form.Item>
                <Form.Item name="timeout_seconds" label={L("settings.knowledgeBackends.timeout")}><InputNumber min={1} max={120} style={{ width: "100%" }} /></Form.Item>
                <Form.Item name="encrypted" valuePropName="checked"><Switch /> <span className="settings-inline-label">{L("settings.knowledgeBackends.encrypted")}</span></Form.Item>
              </div>
              <Form.Item name="knowledge_graph_password" label={saved.password_configured ? L("settings.knowledgeBackends.replacePassword") : L("settings.knowledgeBackends.password")}><Input.Password autoComplete="new-password" /></Form.Item>
              <Form.Item name="clear_knowledge_graph_password" valuePropName="checked"><Switch /> <span className="settings-inline-label">{L("settings.knowledgeBackends.clearPassword")}</span></Form.Item>
            </> : null}
          </Form>
          {actions}
          <CheckResult check={check} L={L} />
        </Card>
        <Card className="settings-card compact" bordered={false} title={L("settings.knowledgeBackends.active")}>
          <Descriptions column={1} size="small">
            <Descriptions.Item label={L("settings.knowledgeBackends.graphProvider")}>{backendLabel(active.provider, L)}</Descriptions.Item>
            <Descriptions.Item label={L("settings.knowledgeBackends.uri")}>{active.provider === "neo4j" ? active.uri : "SQL"}</Descriptions.Item>
            <Descriptions.Item label={L("settings.knowledgeBackends.graph")}>{L("settings.knowledgeBackends.graphCounts", { entities: counts.entity_count, relations: counts.relation_count, mentions: counts.mention_count })}</Descriptions.Item>
          </Descriptions>
        </Card>
      </div>
    );
  }

  const saved = runtimeConfig.saved.object_storage;
  const active = runtimeConfig.active.object_storage;
  return (
    <div className="runtime-settings-grid">
      <Card className="settings-card" bordered={false} title={L("settings.knowledgeBackends.storageTitle")} extra={<PendingTag section={section} runtimeConfig={runtimeConfig} L={L} />}>
        <p className="muted">{L("settings.knowledgeBackends.storageDescription")}</p>
        <Form form={objectForm} layout="vertical" initialValues={objectStorageDefaults} requiredMark="optional">
          <Form.Item name="provider" label={L("settings.knowledgeBackends.storageProvider")} rules={[{ required: true }]}>
            <Select options={[{ value: "local", label: L("settings.knowledgeBackends.localCas") }, { value: "s3", label: L("settings.knowledgeBackends.s3") }]} />
          </Form.Item>
          {objectProvider === "local" ? (
            <Form.Item name="local_path" label={L("settings.knowledgeBackends.localPath")} rules={[{ required: true }]}><Input /></Form.Item>
          ) : <>
            <div className="settings-form-two-column">
              <Form.Item name="endpoint_url" label={L("settings.knowledgeBackends.endpoint")}><Input placeholder="http://127.0.0.1:9000" /></Form.Item>
              <Form.Item name="bucket" label={L("settings.knowledgeBackends.bucket")} rules={[{ required: true }]}><Input /></Form.Item>
              <Form.Item name="prefix" label={L("settings.knowledgeBackends.prefix")} rules={[{ required: true }]}><Input /></Form.Item>
              <Form.Item name="region_name" label={L("settings.knowledgeBackends.region")}><Input /></Form.Item>
              <Form.Item name="access_key_env" label={L("settings.knowledgeBackends.accessKeySecret")} rules={[{ required: true }]}><Input /></Form.Item>
              <Form.Item name="secret_key_env" label={L("settings.knowledgeBackends.secretKeySecret")} rules={[{ required: true }]}><Input /></Form.Item>
              <Form.Item name="secure" valuePropName="checked"><Switch /> <span className="settings-inline-label">{L("settings.knowledgeBackends.secure")}</span></Form.Item>
            </div>
            <Form.Item name="object_storage_access_key" label={saved.access_key_configured ? L("settings.knowledgeBackends.replaceAccessKey") : L("settings.knowledgeBackends.accessKey")}><Input.Password autoComplete="new-password" /></Form.Item>
            <Form.Item name="object_storage_secret_key" label={saved.secret_key_configured ? L("settings.knowledgeBackends.replaceSecretKey") : L("settings.knowledgeBackends.secretKey")}><Input.Password autoComplete="new-password" /></Form.Item>
            <Space wrap>
              <Form.Item name="clear_object_storage_access_key" valuePropName="checked"><Switch /> <span className="settings-inline-label">{L("settings.knowledgeBackends.clearAccessKey")}</span></Form.Item>
              <Form.Item name="clear_object_storage_secret_key" valuePropName="checked"><Switch /> <span className="settings-inline-label">{L("settings.knowledgeBackends.clearSecretKey")}</span></Form.Item>
            </Space>
          </>}
        </Form>
        {actions}
        <CheckResult check={check} L={L} />
      </Card>
      <Card className="settings-card compact" bordered={false} title={L("settings.knowledgeBackends.active")}>
        <Descriptions column={1} size="small">
          <Descriptions.Item label={L("settings.knowledgeBackends.storageProvider")}>{backendLabel(active.provider, L)}</Descriptions.Item>
          <Descriptions.Item label={active.provider === "local" ? L("settings.knowledgeBackends.localPath") : L("settings.knowledgeBackends.bucket")}>{active.provider === "local" ? active.local_path : active.bucket}</Descriptions.Item>
          <Descriptions.Item label={L("settings.knowledgeBackends.active")}>
            <Tag color={active.initialized ? "green" : "orange"} icon={active.provider === "local" ? <FolderOpenOutlined /> : <CloudServerOutlined />}>
              {active.initialized ? L("settings.knowledgeBackends.initialized") : L("settings.knowledgeBackends.notInitialized")}
            </Tag>
          </Descriptions.Item>
        </Descriptions>
      </Card>
    </div>
  );
}

export const runtimeKnowledgeBackendTabIcons = {
  search_index: <CloudServerOutlined />,
  knowledge_graph: <ApartmentOutlined />,
  object_storage: <FolderOpenOutlined />,
};
