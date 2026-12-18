import type { ChangeEvent, Dispatch, SetStateAction } from "react";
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
import { useQuery, useQueryClient } from "@tanstack/react-query";

import { WorkspaceOverview } from "../../components/product-workspace";
import { Badge, Panel } from "../../components/ui";
import { useAuth } from "../../features/auth/auth-context";
import { useI18n } from "../../i18n";
import { api } from "../../api";
import { STAGE_PREFIX, stripStagePrefix } from "../../product/stage-labels";
import { projectDisplayTitle, projectTargetLabel } from "../../product/project-presentation";
import { netsecQueryKeys } from "../../product/query-keys";
import { runtimeTaskTone } from "../../ui-format";
import { runtimeV3StatusLabel, runtimeV3StatusTone, runtimeV3TaskTypeLabel } from "../../components/runtime-v3-format";
import type { EngagementSummary, LayeredQuotas, Mission, QuotaStateResponse, RuntimeV3RunSummary } from "../../types";
import { formatTimestamp } from "../../product/time-format";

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
  missions,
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
  /** Every project's conversations, so this page reports the same task state as the task center. */
  missions: Mission[];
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
  const [createObjectives, setCreateObjectives] = useState("");
  const [createLabProfileContent, setCreateLabProfileContent] = useState("");
  const [createLabProfileName, setCreateLabProfileName] = useState("");
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState("");
  const [templateLoadedFrom, setTemplateLoadedFrom] = useState("");
  const [projectSearch, setProjectSearch] = useState("");
  const [projectStatusFilter, setProjectStatusFilter] = useState<string>("all");
  const [projectSort, setProjectSort] = useState<"latest" | "oldest" | "name_asc" | "name_desc">("latest");
  const [projectVisibleLimit, setProjectVisibleLimit] = useState(40);
  const runtimeRunsQuery = useQuery({
    queryKey: ["runtime-v3-runs", "all"],
    queryFn: () => api.runtimeV3Runs(200) as Promise<RuntimeV3RunSummary[]>,
    refetchInterval: 10_000,
    staleTime: 5_000,
  });
  const runtimeRuns = Array.isArray(runtimeRunsQuery.data) ? runtimeRunsQuery.data : [];
  const latestRunByEngagement = useMemo(() => {
    const latest = new Map<string, RuntimeV3RunSummary>();
    for (const run of runtimeRuns) {
      const engagementId = run.engagement_id || "";
      if (!engagementId) continue;
      const current = latest.get(engagementId);
      // The API orders runs by updated_at descending; the first run for an
      // engagement is its latest one.
      if (!current) latest.set(engagementId, run);
    }
    return latest;
  }, [runtimeRuns]);
  const runOwnershipAvailable = runtimeRuns.some((run) => Boolean(run.engagement_id));
  const projectRunStatus = (engagement: EngagementSummary): string => {
    if (engagement.cancelled) return "cancelled";
    const latest = latestRunByEngagement.get(engagement.engagement_id);
    if (latest) return latest.status;
    if (runtimeRunsQuery.isSuccess && (!runtimeRuns.length || runOwnershipAvailable)) return "not_started";
    return "unknown";
  };
  const { responseLanguage } = useI18n();
  const activeQuotaSignature = quotaState?.active_quotas
    ? quotaKeys
        .map((key) => {
          const quotaKey = key as keyof LayeredQuotas;
          return `${quotaKey}:${String(quotaState.active_quotas[quotaKey] ?? "")}`;
        })
        .join("|")
    : "";

  // The quota form starts from local defaults while the project query is still
  // loading. Sync it when the authoritative quota snapshot arrives (or changes
  // after an adjustment), but do not overwrite an in-progress edit on every
  // render: the signature only changes when the server values change.
  useEffect(() => {
    if (!quotaState?.active_quotas) return;
    setQuotaForm((current) => ({
      ...current,
      quotas: Object.fromEntries(
        quotaKeys.map((key) => {
          const quotaKey = key as keyof LayeredQuotas;
          return [quotaKey, String(quotaState.active_quotas[quotaKey] ?? "")];
        }),
      ) as Record<keyof LayeredQuotas, string>,
    }));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeQuotaSignature, currentEngagementId]);

  /**
   * Load an existing project's authorization as the starting point for a new one.
   *
   * "使用此项目" used to only switch the console's current project, so an operator who wanted
   * to run the same scope twice (or with one field changed) had to retype every field -- even
   * though the platform created the project from exactly this form and stores the scope it was
   * created with.  The immutable scope snapshot is the source: targets, risk mode, benchmark
   * flag, proof channels, denied patterns, notes and objectives; the RoE record, when the
   * project has one, adds the method/permission limits.
   */
  async function handleUseProjectSettings(engagement: EngagementSummary) {
    const snapshot = engagement.scope_snapshot;
    const urls: string[] = [];
    const domains: string[] = [];
    const cidrs: string[] = [];
    const asns: string[] = [];
    for (const root of snapshot?.allowed_roots || []) {
      const value = String(root || "").trim();
      if (!value) continue;
      if (/^https?:\/\//i.test(value)) urls.push(value);
      else if (/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(value)) cidrs.push(value);
      else if (/^as\d+$/i.test(value)) asns.push(value.toUpperCase());
      else domains.push(value);
    }
    setProjectName(stripProjectPrefix(snapshot?.title || projectDisplayTitle(engagement)));
    setTargetUrls(urls.join("\n"));
    setEngagementForm({
      ...engagementForm,
      // A new project needs its own id: keeping the source id would collide on create.
      engagementId: "",
      rootDomains: domains.join("\n"),
      cidrs: cidrs.join("\n"),
      asns: asns.join("\n"),
      riskMode: snapshot?.risk_mode || engagementForm.riskMode,
    });
    setBenchmarkMode(Boolean(snapshot?.benchmark_mode));
    setProofChannels((snapshot?.proof_channels || []).join("\n"));
    setCreateRoeDenied((snapshot?.denied_patterns || []).join("\n"));
    setCreateRoeNotes(snapshot?.roe_notes || "");
    setCreateObjectives(snapshot?.objectives || "");
    try {
      const roe = (await api.getRoe(engagement.engagement_id)) as {
        roe?: {
          allowed_methods?: string[];
          destructive_max_score?: number;
          allow_authenticated?: boolean;
          allow_canary?: boolean;
          allow_oob?: boolean;
        } | null;
      };
      if (roe?.roe) {
        if (roe.roe.allowed_methods?.length) setCreateRoeMethods([...roe.roe.allowed_methods]);
        if (typeof roe.roe.destructive_max_score === "number") setCreateRoeDestructive(roe.roe.destructive_max_score);
        if (typeof roe.roe.allow_authenticated === "boolean") setCreateRoeAuth(roe.roe.allow_authenticated);
        if (typeof roe.roe.allow_canary === "boolean") setCreateRoeCanary(roe.roe.allow_canary);
        if (typeof roe.roe.allow_oob === "boolean") setCreateRoeOob(roe.roe.allow_oob);
      }
    } catch {
      // No RoE record (projects created without one): the snapshot's fields already loaded.
    }
    setCreateError("");
    setTemplateLoadedFrom(projectDisplayTitle(engagement));
  }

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
        objectives: createObjectives.trim(),
        lab_profile_content: createLabProfileContent.trim(),
        // The console language is the operator's expectation for this
        // engagement: agent summaries, next actions and report narrative are
        // authored in it from the first worker turn.
        response_language: responseLanguage,
      })) as EngagementSummary;
      const objective = createObjectives.trim()
        || `Assess the authorized targets for ${projectName.trim()} and produce evidence-backed findings.`;
      await api.startRuntimeV3EngagementRun(payload.engagement_id, {
        objective,
        task_type: benchmarkMode ? "benchmark" : "web",
        title: projectName.trim(),
        actor_id: "operator",
        metadata: { source: "scope_create_and_start" },
      });
      await selectExistingEngagement(payload.engagement_id);
    } catch (error) {
      setCreateError(error instanceof Error ? error.message : String(error));
    } finally {
      setCreating(false);
    }
  }

  function handleLabProfileFile(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file) return;
    if (file.size > 200_000) {
      setCreateError(L("scope.labProfileTooLarge"));
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      setCreateLabProfileContent(String(reader.result || ""));
      setCreateLabProfileName(file.name);
    };
    reader.readAsText(file);
  }

  function handleRenameProject(engagement: EngagementSummary) {
    const currentTitle = stripProjectPrefix(engagement.scope_snapshot?.title?.trim() || "");
    Modal.confirm({
      title: L("scope.renameProject"),
      content: (
        <Space.Compact style={{ width: "100%" }}>
          <Input disabled value={`${STAGE_PREFIX.project} ·`} style={{ width: 92 }} />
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
        await queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.engagements });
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
        await queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.engagements });
        await onRefresh();
      },
    });
  }

  const projectSearchText = projectSearch.trim().toLowerCase();
  const visibleProjects = engagements.filter((engagement) => {
    if (
      projectSearchText &&
      ![
        projectDisplayTitle(engagement),
        projectTargetLabel(engagement),
        engagement.engagement_id,
      ].some((value) => value.toLowerCase().includes(projectSearchText))
    ) {
      return false;
    }
    if (projectStatusFilter !== "all") {
      if (projectRunStatus(engagement) !== projectStatusFilter) return false;
    }
    return true;
  }).sort((left, right) => {
    if (projectSort === "name_asc" || projectSort === "name_desc") {
      const compared = projectDisplayTitle(left).localeCompare(
        projectDisplayTitle(right),
        undefined,
        { numeric: true },
      );
      return projectSort === "name_asc" ? compared : -compared;
    }
    const latestActivity = (engagement: EngagementSummary) => {
      const projectMissions = missions.filter((mission) => mission.engagement_id === engagement.engagement_id);
      return Math.max(
        new Date(engagement.created_at).getTime(),
        ...projectMissions.map((mission) => new Date(mission.updated_at).getTime()),
      );
    };
    const compared = latestActivity(left) - latestActivity(right);
    return projectSort === "latest" ? -compared : compared;
  });
  const pagedProjects = visibleProjects.slice(0, projectVisibleLimit);

  return (
    <>
      <WorkspaceOverview
        eyebrow={L("generated.engagement")}
        title={L("nav.scope")}
        description={L("nav.scope.desc")}
        metrics={[
          {
            label: L("scope.projectCount"),
            value: String(engagements.length),
            hint: activeEngagement ? projectDisplayTitle(activeEngagement) : (currentEngagementId || undefined),
          },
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
                    placeholder={"http://<主机>:<端口>/路径\nhttps://app.example.com/login"}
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
                    placeholder={"http://<提交入口地址>（例如 https://judge.example.com/submit）"}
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
                      <Space orientation="vertical">
                        <Space><Switch size="small" checked={createRoeAuth} onChange={setCreateRoeAuth} /><span>{L("scope.roeAllowAuth")}</span></Space>
                        <Space><Switch size="small" checked={createRoeCanary} onChange={setCreateRoeCanary} /><span>{L("scope.roeAllowCanary")}</span></Space>
                        <Space><Switch size="small" checked={createRoeOob} onChange={setCreateRoeOob} /><span>{L("scope.roeAllowOob")}</span></Space>
                      </Space>
                    </Form.Item>
                    <Form.Item label={L("scope.roeNotes")} style={{ gridColumn: "1 / -1" }}>
                      <Input.TextArea rows={2} value={createRoeNotes} onChange={(event) => setCreateRoeNotes(event.target.value)} />
                    </Form.Item>
                    <Form.Item label={L("scope.objectives")} style={{ gridColumn: "1 / -1" }}>
                      <Input.TextArea rows={2} placeholder={L("scope.objectivesPlaceholder")} value={createObjectives} onChange={(event) => setCreateObjectives(event.target.value)} />
                    </Form.Item>
                    <Form.Item label={L("scope.labProfile")} style={{ gridColumn: "1 / -1" }}>
                      <Space orientation="vertical" style={{ width: "100%" }}>
                        <input id="lab-profile-file" type="file" accept=".yaml,.yml" style={{ display: "none" }} onChange={handleLabProfileFile} />
                        <Space wrap>
                          <Button onClick={() => document.getElementById("lab-profile-file")?.click()}>
                            {L("scope.labProfileSelect")}
                          </Button>
                          {createLabProfileName ? (
                            <Typography.Text type="secondary">{L("scope.labProfileLoaded", { name: createLabProfileName })}</Typography.Text>
                          ) : (
                            <Typography.Text type="secondary">{L("scope.labProfileHint")}</Typography.Text>
                          )}
                          {createLabProfileContent ? (
                            <Button size="small" onClick={() => {
                              setCreateLabProfileContent("");
                              setCreateLabProfileName("");
                            }}>
                              {L("scope.labProfileClear")}
                            </Button>
                          ) : null}
                        </Space>
                      </Space>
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
            {templateLoadedFrom ? (
              <Alert
                type="info"
                showIcon
                style={{ marginBottom: 12 }}
                message={L("scope.templateLoaded", { value1: templateLoadedFrom })}
              />
            ) : null}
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



          <div className="scope-side-column">
          <Panel title={L("scope.myProjects")} eyebrow={L("scope.projectsEyebrow")} span="span-5">
            <Space style={{ marginBottom: 12, width: "100%" }} wrap>
              <Input
                size="small"
                allowClear
                style={{ width: 190 }}
                placeholder={L("scope.searchProjects")}
                value={projectSearch}
                onChange={(event) => setProjectSearch(event.target.value)}
              />
              <Select
                size="small"
                style={{ width: 132 }}
                value={projectStatusFilter}
                onChange={setProjectStatusFilter}
                options={[
                  { value: "all", label: L("generated.allProgress") },
                  { value: "planned", label: runtimeV3StatusLabel(L, "planned") },
                  { value: "running", label: runtimeV3StatusLabel(L, "running") },
                  { value: "paused", label: runtimeV3StatusLabel(L, "paused") },
                  { value: "partial", label: runtimeV3StatusLabel(L, "partial") },
                  { value: "succeeded", label: runtimeV3StatusLabel(L, "succeeded") },
                  { value: "failed", label: runtimeV3StatusLabel(L, "failed") },
                  { value: "cancelled", label: runtimeV3StatusLabel(L, "cancelled") },
                  { value: "not_started", label: L("settings.status.not_started") },
                ]}
              />
              <Select
                size="small"
                style={{ width: 138 }}
                value={projectSort}
                onChange={setProjectSort}
                options={[
                  { value: "latest", label: L("task.sortLatestActivity") },
                  { value: "oldest", label: L("task.sortOldestActivity") },
                  { value: "name_asc", label: L("task.sortNameAsc") },
                  { value: "name_desc", label: L("task.sortNameDesc") },
                ]}
              />
            </Space>
            {visibleProjects.length ? (
              <div className="scope-project-list" style={{ display: "grid", gap: 10, maxHeight: 560, overflow: "auto" }}>
                {pagedProjects.map((engagement) => (
                  <Card key={engagement.engagement_id} size="small" className="project-card mission-card">
                    <Flex vertical gap={6} style={{ minWidth: 0 }}>
                      <Typography.Text strong ellipsis style={{ fontSize: 14 }}>{projectDisplayTitle(engagement)}</Typography.Text>
                      {projectDisplayTitle(engagement) !== `Proj \u00b7 ${projectTargetLabel(engagement)}` ? (
                        <Tooltip title={engagement.engagement_id}>
                          <Typography.Text type="secondary" style={{ fontSize: 13, cursor: "help" }}>
                            {projectTargetLabel(engagement)}
                          </Typography.Text>
                        </Tooltip>
                      ) : null}
                      <Space size={8} wrap>
                        {/* Project state comes from the latest Runtime V3 run in the
                            engagement; retired V2 mission-stage labels do not drive it. */}
                        {(() => {
                          if (runtimeRunsQuery.isPending && !engagement.cancelled) {
                            return <Badge tone="neutral">{L("common.loading")}</Badge>;
                          }
                          const latestRun = latestRunByEngagement.get(engagement.engagement_id);
                          const status = projectRunStatus(engagement);
                          if (status === "unknown") {
                            return <Badge tone="neutral">—</Badge>;
                          }
                          const label = status === "not_started"
                            ? L("settings.status.not_started")
                            : runtimeV3StatusLabel(L, status);
                          return (
                            <>
                              <Badge tone={runtimeTaskTone(status)}>{label}</Badge>
                              {latestRun ? (
                                <Tag color={runtimeV3StatusTone(latestRun.status)}>
                                  {runtimeV3TaskTypeLabel(L, latestRun.task_type)}
                                </Tag>
                              ) : null}
                            </>
                          );
                        })()}
                        <Tag>{riskModeLabel(engagement.scope_snapshot?.risk_mode)}</Tag>
                        {Boolean(engagement.scope_snapshot?.benchmark_mode) && <Tag color="gold">Benchmark</Tag>}
                        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                          {L("scope.projectCreatedAt")}: {formatCreatedAt(engagement.created_at)}
                        </Typography.Text>
                      </Space>
                      <Space className="mission-card-actions" wrap>
                        <Tooltip title={L("scope.useThisProjectHint")}>
                          <Button
                            type="primary"
                            icon={<CheckCircleOutlined />}
                            onClick={() => runAction(() => handleUseProjectSettings(engagement), L("generated.loadEngagementFailed"))}
                          >
                            {L("scope.selectThis")}
                          </Button>
                        </Tooltip>
                        <Button onClick={() => runAction(() => selectExistingEngagement(engagement.engagement_id), L("generated.loadEngagementFailed"))}>
                          {L("scope.switchToProject")}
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
                {visibleProjects.length > projectVisibleLimit ? (
                  <Button type="link" onClick={() => setProjectVisibleLimit((current) => current + 40)}>
                    {L("common.loadMore")}
                  </Button>
                ) : null}
              </div>
            ) : (
              <Alert
                type="info"
                showIcon
                message={engagements.length ? L("scope.noMatchingProjects") : L("scope.noProject")}
              />
            )}
          </Panel>
          <Panel title={L("generated.runtimeQuotas")} eyebrow={L("generated.activeProbingLimits")} span="span-5">
            {/* The panel is a set of per-activity ceilings, not one "active probing" number:
                each row caps how much of that kind of work this project may do. */}
            <p className="muted">{L("scope.quotaHint")}</p>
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
          </div>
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

function formatCreatedAt(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return formatTimestamp(value);
}

function stripProjectPrefix(value: string): string {
  // Shared with the task centre: prefix stripping must agree across pages.
  return stripStagePrefix(value);
}
