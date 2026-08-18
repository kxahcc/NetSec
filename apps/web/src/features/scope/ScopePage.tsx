import type { Dispatch, SetStateAction } from "react";
import { useEffect, useMemo, useState } from "react";
import {
  ArrowLeftOutlined,
  CheckCircleOutlined,
  DeleteOutlined,
  EditOutlined,
  FolderOpenOutlined,
  PlusOutlined,
  QuestionCircleOutlined,
  ReloadOutlined,
  SaveOutlined,
  RadarChartOutlined,
} from "@ant-design/icons";
import { Alert, Button, Card, Collapse, Flex, Form, Input, InputNumber, Modal, Select, Space, Switch, Tag, Tooltip, Typography } from "antd";
import { useQueryClient } from "@tanstack/react-query";

import { WorkspaceOverview } from "../../components/product-workspace";
import { Panel } from "../../components/ui";
import { useAuth } from "../../features/auth/auth-context";
import { api } from "../../api";
import type { EngagementSummary, LayeredQuotas, QuotaStateResponse } from "../../types";

type EngagementFormState = {
  engagementId: string;
  rootDomains: string;
  cidrs: string;
  asns: string;
  riskMode: string;
};

type QuotaFormState = {
  quotas: Record<string, string>;
  reason: string;
};

type RunAction = (action: () => Promise<unknown> | unknown, label?: string) => void;

const ROE_METHOD_OPTIONS = ["GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"];
const DEFAULT_ROE_METHODS = [...ROE_METHOD_OPTIONS];
const DEFAULT_DESTRUCTIVE_MAX = 4;
const DESTRUCTIVE_LEVELS = [0, 1, 2, 3, 4];

export function ScopePage({
  L,
  t,
  currentEngagementId,
  activeEngagement,
  engagementForm,
  setEngagementForm,
  engagements,
  riskModes,
  riskModeLabel,
  quotaState,
  quotaForm,
  setQuotaForm,
  quotaKeys,
  quotaLabelKeys,
  baselineQuotas,
  displayedQuotas,
  notice,
  runAction,
  onBackToCockpit,
  onOpenTasks,
  onRefresh,
  selectExistingEngagement,
  createEngagement,
  createDemoEngagement,
  adjustEngagementQuotas,
}: {
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;
  t: (key: string) => string;
  currentEngagementId: string;
  activeEngagement: EngagementSummary | null;
  engagementForm: EngagementFormState;
  setEngagementForm: Dispatch<SetStateAction<EngagementFormState>>;
  engagements: EngagementSummary[];
  riskModes: string[];
  riskModeLabel: (mode?: string | null) => string;
  quotaState: QuotaStateResponse | null;
  quotaForm: QuotaFormState;
  setQuotaForm: Dispatch<SetStateAction<QuotaFormState>>;
  quotaKeys: string[];
  quotaLabelKeys: Record<string, string>;
  baselineQuotas: LayeredQuotas;
  displayedQuotas: LayeredQuotas;
  notice: string;
  runAction: RunAction;
  onBackToCockpit: () => void;
  onOpenTasks: (engagementId?: string) => void;
  onRefresh: () => void;
  selectExistingEngagement: (engagementId: string) => Promise<unknown> | unknown;
  createEngagement: () => Promise<unknown> | unknown;
  createDemoEngagement: () => Promise<unknown> | unknown;
  adjustEngagementQuotas: () => Promise<unknown> | unknown;
}) {
  const { user } = useAuth();
  const queryClient = useQueryClient();

  const [projectName, setProjectName] = useState("");
  const [targetUrls, setTargetUrls] = useState("");
  const [proofChannels, setProofChannels] = useState("");
  const [benchmarkMode, setBenchmarkMode] = useState(false);
  const [createRoeMethods, setCreateRoeMethods] = useState<string[]>(DEFAULT_ROE_METHODS);
  const [createRoeDestructive, setCreateRoeDestructive] = useState(DEFAULT_DESTRUCTIVE_MAX);
  const [createRoeAuth, setCreateRoeAuth] = useState(true);
  const [createRoeCanary, setCreateRoeCanary] = useState(true);
  const [createRoeOob, setCreateRoeOob] = useState(true);
  const [createRoeDenied, setCreateRoeDenied] = useState("");
  const [createRoeNotes, setCreateRoeNotes] = useState("");
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState("");

  const [roeScopeRoots, setRoeScopeRoots] = useState("");
  const [roeDenied, setRoeDenied] = useState("");
  const [roeMethods, setRoeMethods] = useState<string[]>(DEFAULT_ROE_METHODS);
  const [roeDestructive, setRoeDestructive] = useState(DEFAULT_DESTRUCTIVE_MAX);
  const [roeAuth, setRoeAuth] = useState(true);
  const [roeCanary, setRoeCanary] = useState(true);
  const [roeOob, setRoeOob] = useState(true);
  const [roeProofChannels, setRoeProofChannels] = useState("");
  const [roeNotes, setRoeNotes] = useState("");
  const [roeSaving, setRoeSaving] = useState(false);
  const [roeMessage, setRoeMessage] = useState("");

  const currentProofChannels = useMemo(
    () =>
      (activeEngagement?.scope_snapshot?.proof_channels as string[] | undefined) || [],
    [activeEngagement],
  );
  const currentBenchmark = Boolean(
    (activeEngagement?.scope_snapshot as Record<string, unknown> | undefined)?.benchmark_mode,
  );

  useEffect(() => {
    if (!activeEngagement) return;
    const roots = (activeEngagement.scope_snapshot?.allowed_roots as string[] | undefined) || [];
    setRoeScopeRoots(roots.join("\n"));
    setRoeProofChannels(currentProofChannels.join("\n"));
    setRoeMessage("");
    void api.getRoe(activeEngagement.engagement_id).then((response) => {
      const roe = (response as { roe?: Record<string, unknown> | null }).roe;
      if (!roe) return;
      const methods = Array.isArray(roe.allowed_methods)
        ? (roe.allowed_methods as unknown[]).map(String).filter(Boolean)
        : DEFAULT_ROE_METHODS;
      setRoeMethods(methods);
      setRoeDestructive(Number(roe.destructive_max_score ?? DEFAULT_DESTRUCTIVE_MAX));
      setRoeAuth(Boolean(roe.allow_authenticated ?? true));
      setRoeCanary(Boolean(roe.allow_canary ?? true));
      setRoeOob(Boolean(roe.allow_oob ?? true));
      setRoeDenied(Array.isArray(roe.denied_patterns) ? (roe.denied_patterns as string[]).join("\n") : "");
      setRoeNotes(String(roe.notes || ""));
      setRoeProofChannels(Array.isArray(roe.proof_channels) ? (roe.proof_channels as string[]).join("\n") : "");
    }).catch(() => undefined);
  }, [activeEngagement, currentProofChannels]);

  async function handleCreate() {
    setCreateError("");
    const urls = splitLines(targetUrls);
    if (!urls.length && !csv(engagementForm.rootDomains).length && !csv(engagementForm.cidrs).length && !csv(engagementForm.asns).length) {
      setCreateError(L("scope.createRequiresTarget"));
      return;
    }
    if (!projectName.trim()) {
      setCreateError(L("scope.projectNameRequired"));
      return;
    }
    setCreating(true);
    try {
      const payload = (await api.createEngagement({
        engagement_id: engagementForm.engagementId.trim() || undefined,
        title: projectName.trim() || undefined,
        root_domains: csv(engagementForm.rootDomains),
        root_urls: urls,
        cidrs: csv(engagementForm.cidrs),
        asns: csv(engagementForm.asns),
        risk_mode: engagementForm.riskMode,
        proof_channels: splitLines(proofChannels),
        benchmark_mode: benchmarkMode,
        allowed_methods: createRoeMethods,
        destructive_max_score: createRoeDestructive,
        allow_authenticated: createRoeAuth,
        allow_canary: createRoeCanary,
        allow_oob: createRoeOob,
        denied_patterns: splitLines(createRoeDenied),
        roe_notes: createRoeNotes.trim(),
      })) as EngagementSummary;
      await selectExistingEngagement(payload.engagement_id);
    } catch (error) {
      setCreateError(error instanceof Error ? error.message : String(error));
    } finally {
      setCreating(false);
    }
  }

  async function handleSaveRoe() {
    if (!currentEngagementId) {
      setRoeMessage(L("scope.roeNeedsProject"));
      return;
    }
    setRoeSaving(true);
    setRoeMessage("");
    try {
      await api.upsertRoe(currentEngagementId, {
        actor_id: user?.username || "operator",
        scope_roots: splitLines(roeScopeRoots),
        denied_patterns: splitLines(roeDenied),
        proof_channels: splitLines(roeProofChannels),
        allowed_methods: roeMethods,
        destructive_max_score: roeDestructive,
        allow_authenticated: roeAuth,
        allow_canary: roeCanary,
        allow_oob: roeOob,
        notes: roeNotes,
      });
      setRoeMessage(L("scope.roeSaved"));
    } catch (error) {
      setRoeMessage(error instanceof Error ? error.message : String(error));
    } finally {
      setRoeSaving(false);
    }
  }

  function handleRenameProject(engagement: EngagementSummary) {
    const currentTitle = stripProjectPrefix(engagement.scope_snapshot?.title?.trim() || "");
    Modal.confirm({
      title: L("scope.renameProject"),
      content: (
        <Space.Compact style={{ width: "100%" }}>
          <Input disabled value="Proj ·" style={{ width: 92 }} />
          <Input defaultValue={currentTitle} placeholder={L("scope.projectName")} maxLength={200} id="project-rename-input" />
        </Space.Compact>
      ),
      okText: L("generated.confirmAction"),
      cancelText: L("common.cancel"),
      onOk: async () => {
        const input = document.getElementById("project-rename-input") as HTMLInputElement | null;
        const nextTitle = stripProjectPrefix(input?.value?.trim() || "");
        if (!nextTitle) return;
        await api.renameEngagement(engagement.engagement_id, nextTitle);
        await queryClient.invalidateQueries({ queryKey: ["netsec", "engagements"] });
        await onRefresh();
      },
    });
  }

  function handleDeleteProject(engagement: EngagementSummary) {
    Modal.confirm({
      title: L("scope.deleteProject"),
      content: `${engagement.engagement_id} (${projectDisplayTitle(engagement)})`,
      okButtonProps: { danger: true },
      okText: L("generated.delete"),
      cancelText: L("generated.cancel.68f563da"),
      onOk: async () => {
        await api.deleteEngagement(engagement.engagement_id);
        await queryClient.invalidateQueries({ queryKey: ["netsec", "engagements"] });
        await onRefresh();
      },
    });
  }

  return (
    <>
      <WorkspaceOverview
        eyebrow={L("generated.engagement")}
        title={L("nav.scope")}
        description={L("nav.scope.desc")}
        metrics={[
          { label: L("generated.currentEngagement"), value: activeEngagement ? projectDisplayTitle(activeEngagement) : (currentEngagementId || L("generated.none.7bc15827")) },
          { label: L("generated.allowedRoots.f774fbd5"), value: String(activeEngagement?.scope_snapshot?.allowed_roots?.length || 0) },
          { label: L("generated.riskMode"), value: riskModeLabel(engagementForm.riskMode) },
          { label: L("generated.quotaChanges"), value: String(quotaState?.adjustment_count || 0) },
        ]}
        actions={
          <Space wrap>
            <Button icon={<ArrowLeftOutlined />} onClick={onBackToCockpit}>
              {L("generated.backToCockpit")}
            </Button>
            <Button icon={<ReloadOutlined />} onClick={onRefresh}>
              {t("common.refresh")}
            </Button>
          </Space>
        }
      />

      <Panel title={L("scope.createTitle")} eyebrow={L("scope.createEyebrow")} span="span-7">
            <Typography.Paragraph type="secondary">
              {L("scope.createHint")}
            </Typography.Paragraph>
            <Form layout="vertical" component="div" className="settings-antd-form">
              <div className="form-grid two-col antd-form-grid">
                <Form.Item label={L("scope.projectName")} required>
                  <Input
                    placeholder={L("scope.projectNamePlaceholder")}
                    value={projectName}
                    onChange={(event) => setProjectName(event.target.value)}
                  />
                </Form.Item>
                <Form.Item label={L("generated.riskMode")}>
                  <Select
                    value={engagementForm.riskMode}
                    onChange={(value) => setEngagementForm({ ...engagementForm, riskMode: value })}
                    options={riskModes.map((mode) => ({ value: mode, label: riskModeLabel(mode) }))}
                  />
                </Form.Item>
                <Form.Item label={<Tooltip title={L("scope.targetUrlsHint")}>
                      <Space size={4}>
                        <span>{L("scope.targetUrls")}</span>
                        <QuestionCircleOutlined style={{ color: "var(--ant-color-text-quaternary, #bfbfbf)", cursor: "help" }} />
                      </Space>
                    </Tooltip>} style={{ gridColumn: "1 / -1" }}>
                  <Input.TextArea
                    rows={3}
                    placeholder={"http://192.168.78.1:19390/\nhttps://example.com/app"}
                    value={targetUrls}
                    onChange={(event) => setTargetUrls(event.target.value)}
                  />
                </Form.Item>
                <Form.Item label={L("generated.rootDomains")}>
                  <Input value={engagementForm.rootDomains} onChange={(event) => setEngagementForm({ ...engagementForm, rootDomains: event.target.value })} />
                </Form.Item>
                <Form.Item label="CIDR">
                  <Input value={engagementForm.cidrs} onChange={(event) => setEngagementForm({ ...engagementForm, cidrs: event.target.value })} />
                </Form.Item>
                <Form.Item label="ASN">
                  <Input value={engagementForm.asns} onChange={(event) => setEngagementForm({ ...engagementForm, asns: event.target.value })} />
                </Form.Item>
                <Form.Item label={<Tooltip title={L("scope.benchmarkHint")}>
                      <Space size={4}>
                        <span>{L("scope.benchmarkMode")}</span>
                        <QuestionCircleOutlined style={{ color: "var(--ant-color-text-quaternary, #bfbfbf)", cursor: "help" }} />
                      </Space>
                    </Tooltip>}>
                  <Switch checked={benchmarkMode} onChange={setBenchmarkMode} />
                </Form.Item>
                <Form.Item label={<Tooltip title={L("scope.proofHint")}>
                      <Space size={4}>
                        <span>{L("scope.proofChannels")}</span>
                        <QuestionCircleOutlined style={{ color: "var(--ant-color-text-quaternary, #bfbfbf)", cursor: "help" }} />
                      </Space>
                    </Tooltip>} style={{ gridColumn: "1 / -1" }}>
                  <Input.TextArea
                    rows={2}
                    placeholder={"http://192.168.78.1:19391/upload"}
                    value={proofChannels}
                    onChange={(event) => setProofChannels(event.target.value)}
                  />
                </Form.Item>
                <div className="roe-create-box" style={{ gridColumn: "1 / -1" }}>
                  <Typography.Text strong>{L("scope.roeTitle")}</Typography.Text>
                  <Typography.Paragraph type="secondary" style={{ fontSize: 12, marginBottom: 8 }}>
                    {L("scope.roeCreateHint")}
                  </Typography.Paragraph>
                  <div className="form-grid two-col antd-form-grid">
                    <Form.Item label={L("scope.roeDenied")}>
                      <Input.TextArea rows={2} value={createRoeDenied} onChange={(event) => setCreateRoeDenied(event.target.value)} />
                    </Form.Item>
                    <Form.Item label={L("scope.roeMethods")}>
                      <Select
                        mode="multiple"
                        value={createRoeMethods}
                        onChange={setCreateRoeMethods}
                        options={ROE_METHOD_OPTIONS.map((method) => ({ value: method, label: method }))}
                      />
                    </Form.Item>
                    <Form.Item label={L("scope.roeDestructive")}>
                      <Select
                        value={createRoeDestructive}
                        onChange={setCreateRoeDestructive}
                        options={DESTRUCTIVE_LEVELS.map((level) => ({ value: level, label: L(`scope.destructive.level${level}`) }))}
                      />
                    </Form.Item>
                    <Form.Item label={L("scope.roePermissions")}>
                      <Space direction="vertical">
                        <Space><Switch size="small" checked={createRoeAuth} onChange={setCreateRoeAuth} /><span>{L("scope.roeAllowAuth")}</span></Space>
                        <Space><Switch size="small" checked={createRoeCanary} onChange={setCreateRoeCanary} /><span>{L("scope.roeAllowCanary")}</span></Space>
                        <Space><Switch size="small" checked={createRoeOob} onChange={setCreateRoeOob} /><span>{L("scope.roeAllowOob")}</span></Space>
                      </Space>
                    </Form.Item>
                    <Form.Item label={L("scope.roeNotes")} style={{ gridColumn: "1 / -1" }}>
                      <Input.TextArea rows={2} value={createRoeNotes} onChange={(event) => setCreateRoeNotes(event.target.value)} />
                    </Form.Item>
                  </div>
                </div>
                <Collapse
                  ghost
                  size="small"
                  style={{ gridColumn: "1 / -1" }}
                  items={[
                    {
                      key: "advanced",
                      label: L("scope.advancedOptions"),
                      children: (
                        <Form.Item label={L("scope.engagementIdOptional")} style={{ marginBottom: 0 }}>
                          <Input
                            placeholder={L("scope.idPlaceholder")}
                            value={engagementForm.engagementId}
                            onChange={(event) => setEngagementForm({ ...engagementForm, engagementId: event.target.value })}
                          />
                        </Form.Item>
                      ),
                    },
                  ]}
                />
              </div>
            </Form>
            {createError && <Alert type="error" showIcon message={createError} style={{ marginBottom: 12 }} />}
            <Space className="button-row" wrap>
              <Button type="primary" icon={<PlusOutlined />} loading={creating} onClick={() => runAction(handleCreate, L("error.createEngagement"))}>
                {L("scope.createAndStart")}
              </Button>
              <Button onClick={() => runAction(createDemoEngagement, L("ui.createDemoFailed"))}>
                {L("ui.demoMode")}
              </Button>
            </Space>
            <div className="soft-result-card">
              <strong>
                {L("generated.current.aadf8eae")}: {activeEngagement ? projectDisplayTitle(activeEngagement) : (currentEngagementId || L("generated.none"))}
              </strong>
              <span>{notice}</span>
            </div>
          </Panel>



          <Panel title={L("scope.myProjects")} eyebrow={L("scope.projectsEyebrow")} span="span-5">
            {engagements.length ? (
              <div className="scope-project-list" style={{ display: "grid", gap: 10, maxHeight: 560, overflow: "auto" }}>
                {engagements.map((engagement) => (
                  <Card key={engagement.engagement_id} size="small" className="project-card mission-card">
                    <Flex vertical gap={6} style={{ minWidth: 0 }}>
                      <Typography.Text strong ellipsis style={{ fontSize: 14 }}>{projectDisplayTitle(engagement)}</Typography.Text>
                      <Tooltip title={engagement.engagement_id}>
                        <Typography.Text type="secondary" style={{ fontSize: 13, cursor: "help" }}>
                          {projTaskTitle(engagement)}
                        </Typography.Text>
                      </Tooltip>
                      <Space size={8} wrap>
                        <Tag color="blue">{engagement.current_phase}</Tag>
                        <Tag>{riskModeLabel(engagement.scope_snapshot?.risk_mode)}</Tag>
                        {Boolean(engagement.scope_snapshot?.benchmark_mode) && <Tag color="gold">Benchmark</Tag>}
                        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                          {L("scope.projectCreatedAt")}: {formatCreatedAt(engagement.created_at)}
                        </Typography.Text>
                      </Space>
                      <Space className="mission-card-actions" wrap>
                        <Button type="primary" icon={<CheckCircleOutlined />} onClick={() => runAction(() => selectExistingEngagement(engagement.engagement_id), L("generated.loadEngagementFailed"))}>
                          {L("scope.selectThis")}
                        </Button>
                        <Button icon={<FolderOpenOutlined />} onClick={() => onOpenTasks(engagement.engagement_id)}>
                          {L("scope.openInTaskCenter")}
                        </Button>
                        <Button icon={<EditOutlined />} onClick={() => handleRenameProject(engagement)}>
                          {L("scope.renameProject")}
                        </Button>
                        <Button danger icon={<DeleteOutlined />} onClick={() => handleDeleteProject(engagement)}>
                          {L("scope.deleteProject")}
                        </Button>
                      </Space>
                    </Flex>
                  </Card>
                ))}
              </div>
            ) : (
              <Alert type="info" showIcon message={L("scope.noProject")} />
            )}
          </Panel>
          <Panel title={L("scope.roeTitle")} eyebrow="RoE" span="span-7">
              <Typography.Paragraph type="secondary">
                {L("scope.roeHint")}
              </Typography.Paragraph>
              <Form layout="vertical" component="div" className="settings-antd-form">
                <div className="form-grid one-col antd-form-grid">
                  <Form.Item label={L("scope.roeScopeRoots")}>
                    <Input.TextArea rows={3} value={roeScopeRoots} onChange={(event) => setRoeScopeRoots(event.target.value)} />
                  </Form.Item>
                  <Form.Item label={L("scope.roeDenied")}>
                    <Input value={roeDenied} onChange={(event) => setRoeDenied(event.target.value)} />
                  </Form.Item>
                  <Form.Item label={L("scope.roeMethods")}>
                    <Select
                      mode="multiple"
                      value={roeMethods}
                      onChange={setRoeMethods}
                      options={ROE_METHOD_OPTIONS.map((method) => ({ value: method, label: method }))}
                    />
                  </Form.Item>
                  <Form.Item label={L("scope.roeDestructive")}>
                    <Select
                      value={roeDestructive}
                      onChange={setRoeDestructive}
                      options={DESTRUCTIVE_LEVELS.map((level) => ({ value: level, label: L(`scope.destructive.level${level}`) }))}
                    />
                  </Form.Item>
                  <Form.Item label={L("scope.roePermissions")}>
                    <Space direction="vertical">
                      <Space><Switch size="small" checked={roeAuth} onChange={setRoeAuth} /><span>{L("scope.roeAllowAuth")}</span></Space>
                      <Space><Switch size="small" checked={roeCanary} onChange={setRoeCanary} /><span>{L("scope.roeAllowCanary")}</span></Space>
                      <Space><Switch size="small" checked={roeOob} onChange={setRoeOob} /><span>{L("scope.roeAllowOob")}</span></Space>
                    </Space>
                  </Form.Item>
                  <Form.Item label={L("scope.proofChannels")}>
                    <Input.TextArea rows={2} value={roeProofChannels} onChange={(event) => setRoeProofChannels(event.target.value)} />
                  </Form.Item>
                  <Form.Item label={L("scope.roeNotes")}>
                    <Input.TextArea rows={2} value={roeNotes} onChange={(event) => setRoeNotes(event.target.value)} />
                  </Form.Item>
                </div>
              </Form>
              {roeMessage && (
                <Alert
                  type={roeMessage === L("scope.roeSaved") ? "success" : "error"}
                  showIcon
                  message={roeMessage}
                  style={{ marginBottom: 12 }}
                />
              )}
              <Button type="primary" icon={<SaveOutlined />} loading={roeSaving} onClick={() => runAction(handleSaveRoe, L("scope.roeSaveFailed"))}>
                {L("scope.roeSave")}
              </Button>
            </Panel>

          <Panel title={L("generated.runtimeQuotas")} eyebrow={L("generated.activeProbingLimits")} span="span-5">
            <Form layout="vertical" component="div" className="settings-antd-form">
              <div className="quota-grid antd-form-grid">
                {quotaKeys.map((key) => (
                  <Form.Item
                    key={key}
                    label={
                      <Tooltip title={`${L("generated.baseline")} ${quotaValue(baselineQuotas, key)}`}>
                        <span style={{ cursor: "help" }}>{L(quotaLabelKeys[key] || "scope.quota.unknown")}</span>
                      </Tooltip>
                    }
                  >
                    <InputNumber
                      min={0}
                      precision={0}
                      placeholder={String(quotaValue(displayedQuotas, key))}
                      value={quotaForm.quotas[key] !== undefined ? Number(quotaForm.quotas[key]) : quotaValue(displayedQuotas, key)}
                      onChange={(value) => setQuotaForm((current) => ({ ...current, quotas: { ...current.quotas, [key]: String(value ?? "") } }))}
                    />
                    <div className="ant-form-item-extra">
                      {L("generated.active.a6c715a2")}: {quotaValue(displayedQuotas, key)}
                    </div>
                  </Form.Item>
                ))}
              </div>
              <Form.Item label={L("generated.decisionReason")}>
                <Input value={quotaForm.reason} onChange={(event) => setQuotaForm((current) => ({ ...current, reason: event.target.value }))} />
              </Form.Item>
            </Form>
            <Button type="primary" icon={<SaveOutlined />} onClick={() => runAction(adjustEngagementQuotas, L("generated.saveQuotasFailed"))}>
              {L("generated.saveQuotas")}
            </Button>
          </Panel>
    </>
  );
}

function quotaValue(quotas: LayeredQuotas, key: string): number {
  return (quotas as unknown as Record<string, number>)[key] ?? 0;
}

function csv(value: string): string[] {
  return value
    .split(/[,\s]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function splitLines(value: string): string[] {
  return value
    .split(/\r?\n/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function projectDisplayTitle(engagement: { engagement_id: string; scope_snapshot?: { allowed_roots?: string[]; title?: string } }): string {
  const title = engagement.scope_snapshot?.title?.trim();
  if (title) return title;
  return projTaskTitle(engagement);
}

function projTaskTitle(engagement: { engagement_id: string; scope_snapshot?: { allowed_roots?: string[] } }): string {
  const roots = engagement.scope_snapshot?.allowed_roots || [];
  if (roots.length) {
    const first = roots[0].replace(/^https?:\/\//, "").replace(/\/$/, "");
    return `Proj \u00b7 ${first}`;
  }
  return `Proj \u00b7 ${engagement.engagement_id}`;
}

function formatCreatedAt(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString();
}

function stripProjectPrefix(value: string): string {
  return value
    .replace(/^\s*Proj\s*[·\u00b7\-\u2013]\s*/i, "")
    .replace(/^\s*Proj\s+/i, "")
    .trim();
}