import {
  AimOutlined,
  CheckCircleOutlined,
  EditOutlined,
  PlayCircleOutlined,
  ReloadOutlined,
  ThunderboltOutlined,
} from "@ant-design/icons";
import {
  Alert,
  App as AntApp,
  Button,
  Checkbox,
  Drawer,
  Empty,
  Space,
  Tag,
  Typography,
} from "antd";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useState } from "react";

import { api } from "../../api";
import { AssessmentAdmissionBanner } from "../../components/assessment-admission-banner";
import { ProductCoverageMatrix } from "../../components/product-coverage-matrix";
import { ProductRunCard } from "../../components/product-run-card";
import { ProductLoadingPanel } from "../../components/product-state-panel";
import {
  runtimeV3CapabilityLabel,
  runtimeV3ProviderLabel,
  runtimeV3RoleLabel,
} from "../../components/runtime-v3-format";
import { useI18n } from "../../i18n";
import { userFacingErrorMessage } from "../../product/error-message";
import { rememberSelectedRun } from "../../product/handoff";
import { formatCount } from "../../product/number-format";
import { productApi } from "../../product/product-api";
import { productQueryKeys } from "../../product/product-query-keys";
import type { WorkspaceId } from "../../product/workspaces";
import type {
  AssessmentPerspectiveId,
  AssessmentPlanView,
  AssessmentSuggestedAction,
  AssessmentTemplateView,
  AssessmentWorkItemView,
  ProductTriggerRuleView,
  ProductView,
} from "../../types/product-v3";
import type { RuntimeV3CatalogResponse } from "../../types/runtime-v3";
import { AssessmentQuickStartDrawer } from "./AssessmentQuickStartDrawer";
import { ProjectTriggerPanel } from "./ProjectTriggerPanel";
import { TriggerRuleDrawer } from "./TriggerRuleDrawer";

const { Text, Paragraph } = Typography;

const STATUS_TONE: Record<string, string> = {
  available: "green",
  partial: "gold",
  blocked: "default",
};
const WORK_ITEM_TONE: Record<string, string> = {
  planned: "default",
  running: "blue",
  paused: "gold",
  terminal: "green",
  capacity_blocked: "red",
};

const EMPTY_PLANS: AssessmentPlanView[] = [];
const EMPTY_WORK_ITEMS: AssessmentWorkItemView[] = [];

export function ProjectOverviewPanel({
  project,
  onOpenWorkspace,
}: {
  project: ProductView;
  onOpenWorkspace?: (workspace: WorkspaceId) => void;
}) {
  const { L } = useI18n();
  const { message } = AntApp.useApp();
  const queryClient = useQueryClient();
  const projectId = project.project_id;
  const [focusOpen, setFocusOpen] = useState(false);
  const [focusValue, setFocusValue] = useState<AssessmentPerspectiveId[]>([]);
  const [savingFocus, setSavingFocus] = useState(false);
  const [quickStartOpen, setQuickStartOpen] = useState(false);
  const [quickStartTemplate, setQuickStartTemplate] = useState<AssessmentTemplateView | null>(null);
  const [triggerDrawerOpen, setTriggerDrawerOpen] = useState(false);
  const [editingTriggerRule, setEditingTriggerRule] = useState<ProductTriggerRuleView | null>(null);
  const [busyWorkItemId, setBusyWorkItemId] = useState("");
  const [actionError, setActionError] = useState("");

  const overviewQuery = useQuery({
    queryKey: productQueryKeys.overview(projectId),
    queryFn: () => productApi.getProjectOverview(projectId),
    refetchInterval: 8000,
  });
  const templatesQuery = useQuery({
    queryKey: productQueryKeys.assessmentTemplates(projectId),
    queryFn: () => productApi.getAssessmentTemplates(projectId),
  });
  const readModelQuery = useQuery({
    queryKey: productQueryKeys.readModel(projectId),
    queryFn: () => productApi.getProjectReadModel(projectId),
  });
  const relationsQuery = useQuery({
    queryKey: productQueryKeys.projectRelations(projectId),
    queryFn: () => productApi.getProjectRelations(projectId, { limit: 1 }),
    select: (data) => data.total,
  });
  const catalogQuery = useQuery({
    queryKey: ["runtime-v3-catalog", projectId],
    queryFn: () => api.runtimeV3Catalog(projectId) as Promise<RuntimeV3CatalogResponse>,
    enabled: Boolean(projectId),
  });
  const overview = overviewQuery.data || null;
  const templates = templatesQuery.data || [];
  const plans = overview?.active_plans || EMPTY_PLANS;
  const workItems = overview?.work_items || EMPTY_WORK_ITEMS;
  const roleByProfileId = useMemo(
    () => new Map((catalogQuery.data?.roles || []).map((role) => [role.profile_id, role.role])),
    [catalogQuery.data?.roles],
  );
  const profileLabel = (profileId: string) => {
    const role = roleByProfileId.get(profileId);
    return role ? runtimeV3RoleLabel(L, role) : L("runtimeV3.profile.unknown");
  };

  useEffect(() => {
    if (!overview) return;
    setFocusValue(overview.assessment_focus);
  }, [overview?.assessment_focus]);

  const invalidateProject = async () => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: productQueryKeys.projects }),
      queryClient.invalidateQueries({ queryKey: productQueryKeys.project(projectId) }),
      queryClient.invalidateQueries({ queryKey: productQueryKeys.overview(projectId) }),
      queryClient.invalidateQueries({ queryKey: productQueryKeys.readModel(projectId) }),
      queryClient.invalidateQueries({ queryKey: productQueryKeys.admission(projectId) }),
      queryClient.invalidateQueries({ queryKey: productQueryKeys.projectRelations(projectId) }),
      queryClient.invalidateQueries({ queryKey: productQueryKeys.triggerRules(projectId) }),
      queryClient.invalidateQueries({ queryKey: productQueryKeys.triggerDispatches(projectId) }),
    ]);
  };

  const saveFocus = async () => {
    setSavingFocus(true);
    setActionError("");
    try {
      await productApi.updateProject(projectId, {
        assessment_focus: focusValue,
        reason: "assessment focus updated from project overview",
      });
      await invalidateProject();
      message.success(L("r4.focus.saved"));
      setFocusOpen(false);
    } catch (caught) {
      setActionError((caught as Error).message || L("r4.focus.saveFailed"));
    } finally {
      setSavingFocus(false);
    }
  };

  const openQuickStart = (templateId: string) => {
    const template = templates.find((item) => item.template_id === templateId);
    if (!template) return;
    if (template.availability !== "ready") {
      message.warning(L(template.blocked_reason_key || "r4.quickStart.blocked"));
      return;
    }
    setQuickStartTemplate(template);
    setQuickStartOpen(true);
  };

  const handleSuggestion = (action: AssessmentSuggestedAction) => {
    if (action.kind === "configure_assessment_focus") {
      setFocusOpen(true);
      return;
    }
    if (action.kind === "run_template" && action.template_id) {
      openQuickStart(action.template_id);
    }
  };

  const launchWorkItem = async (view: AssessmentWorkItemView) => {
    setBusyWorkItemId(view.item.work_item_id);
    setActionError("");
    try {
      const launched = await productApi.launchWorkItem(view.item.work_item_id);
      rememberSelectedRun(launched.run_id);
      message.success(L("r4.quickStart.launched"));
      await invalidateProject();
      onOpenWorkspace?.("project_tasks");
    } catch (caught) {
      const text = (caught as Error).message || L("r4.workItem.launchFailed");
      setActionError(text);
      message.error(text);
    } finally {
      setBusyWorkItemId("");
    }
  };

  const archiveWorkItem = async (view: AssessmentWorkItemView) => {
    setBusyWorkItemId(view.item.work_item_id);
    setActionError("");
    try {
      await productApi.archiveWorkItem(view.item.work_item_id);
      message.success(L("r4.workItem.archived"));
      await invalidateProject();
    } catch (caught) {
      setActionError((caught as Error).message || L("r4.workItem.saveFailed"));
    } finally {
      setBusyWorkItemId("");
    }
  };

  const openCreateTrigger = () => {
    setEditingTriggerRule(null);
    setTriggerDrawerOpen(true);
  };

  const openEditTrigger = (rule: ProductTriggerRuleView) => {
    setEditingTriggerRule(rule);
    setTriggerDrawerOpen(true);
  };

  const focusOptions = (overview?.perspectives || []).map((item) => ({
    value: item.perspective_id,
    label: (
      <span className="r4-focus-option">
        <strong>{L(item.display_name_key)}</strong>
        <Tag color={STATUS_TONE[item.status]}>{L(`r4.perspective.status.${item.status}`)}</Tag>
      </span>
    ),
  }));
  const selectedFocus = overview?.assessment_focus || [];
  const findingCount = readModelQuery.data?.findings.length || 0;
  const relationCount = relationsQuery.data || 0;
  const focusKeyById = Object.fromEntries(
    (overview?.perspectives || []).map((item) => [item.perspective_id, item.display_name_key]),
  );

  return (
    <section className="panel r4-overview-panel">
      <div className="panel-head">
        <div>
          <p className="eyebrow">{L("r4.overview.eyebrow")}</p>
          <h2>{L("r4.overview.title")}</h2>
          <Paragraph type="secondary">{L("r4.overview.description")}</Paragraph>
        </div>
        <Space wrap>
          <Button icon={<EditOutlined />} onClick={() => setFocusOpen(true)}>{L("r4.overview.editFocus")}</Button>
          <Button icon={<ReloadOutlined />} loading={overviewQuery.isFetching} onClick={() => void invalidateProject()}>{L("r3.common.refresh")}</Button>
        </Space>
      </div>
      {overviewQuery.isError ? (
        <Alert
          type="warning"
          showIcon
          message={L("r3.state.failedTitle")}
          description={userFacingErrorMessage(overviewQuery.error, L)}
          action={<Button size="small" onClick={() => void overviewQuery.refetch()}>{L("r3.common.retry")}</Button>}
        />
      ) : null}
      {overviewQuery.isLoading ? <ProductLoadingPanel label={L("r3.state.loadingTitle")} /> : null}
      {actionError ? <Alert type="error" showIcon closable message={actionError} onClose={() => setActionError("")} /> : null}
      {overview ? (
        <>
          <div className="r4-metric-strip">
            <div><span>{L("r4.overview.metricFocus")}</span><strong>{formatCount(overview.assessment_focus.length)}</strong></div>
            <div><span>{L("r4.overview.metricCoverage")}</span><strong>{formatCount(overview.coverage_summary.covered_dimensions)} / {formatCount(overview.coverage_summary.expected_dimensions)}</strong></div>
            <div><span>{L("r4.overview.metricFindings")}</span><strong>{formatCount(findingCount)}</strong></div>
            <div><span>{L("r4.overview.metricRelations")}</span><strong>{formatCount(relationCount)}</strong></div>
            <div><span>{L("r4.overview.metricRuns")}</span><strong>{formatCount(overview.active_run_count)}</strong></div>
          </div>

          <div className="r4-overview-block">
            <div className="r4-block-head">
              <div>
                <EyebrowTitle title={L("r4.overview.focusTitle")} hint={L("r4.overview.focusHint")} />
              </div>
            </div>
            <div className="r4-focus-row">
              {selectedFocus.length ? selectedFocus.map((id) => (
                <Tag key={id} color="blue">{L(focusKeyById[id] || `assessment.perspective.${id}`)}</Tag>
              )) : <Text type="secondary">{L("r4.overview.focusEmpty")}</Text>}
            </div>
          </div>

          <div className="r4-overview-block">
            <div className="r4-block-head">
              <div>
                <EyebrowTitle title={L("r4.overview.perspectivesTitle")} hint={L("r4.overview.perspectivesHint")} />
              </div>
            </div>
            <div className="r4-perspective-grid">
              {overview.perspectives.map((perspective) => (
                <article className={`r4-perspective-card ${perspective.status}`} key={perspective.perspective_id}>
                  <div className="r4-card-top">
                    <div>
                      <strong>{L(perspective.display_name_key)}</strong>
                      <Text type="secondary">{L(perspective.description_key)}</Text>
                    </div>
                    <Tag color={STATUS_TONE[perspective.status]}>{L(`r4.perspective.status.${perspective.status}`)}</Tag>
                  </div>
                  {perspective.dimensions.length ? (
                    <ProductCoverageMatrix dimensions={perspective.dimensions} compact />
                  ) : (
                    <Text type="secondary">{L(perspective.reason_key || "assessment.perspective.reason.missingCapability")}</Text>
                  )}
                  {perspective.missing_capabilities.length ? (
                    <Text type="secondary" title={perspective.missing_capabilities.join(", ")}>
                      {L("r4.perspective.missingCapabilities", {
                        value: perspective.missing_capabilities
                          .map((item) => runtimeV3CapabilityLabel(L, item))
                          .join("、"),
                      })}
                    </Text>
                  ) : null}
                  {perspective.missing_providers.length ? (
                    <Text type="secondary" title={perspective.missing_providers.join(", ")}>
                      {L("r4.perspective.missingProviders", {
                        value: perspective.missing_providers
                          .map((item) => runtimeV3ProviderLabel(L, item))
                          .join("、"),
                      })}
                    </Text>
                  ) : null}
                  {perspective.perspective_id === "attack_surface" && perspective.status !== "blocked" ? (
                    <Button size="small" type="link" onClick={() => onOpenWorkspace?.("assets")}>{L("r4.perspective.openSurface")}</Button>
                  ) : null}
                </article>
              ))}
            </div>
          </div>

          <AssessmentAdmissionBanner projectId={projectId} />

          <div className="r4-overview-block">
            <div className="r4-block-head"><strong>{L("r4.overview.suggestionsTitle")}</strong></div>
            {overview.suggested_actions.length ? (
              <div className="r4-suggestion-grid">
                {overview.suggested_actions.map((action) => (
                  <article className="r4-suggestion-card" key={action.action_id}>
                    <div>
                      <strong>{L(action.title_key)}</strong>
                      <Text type="secondary">{L(action.reason_key)}</Text>
                    </div>
                    <Button
                      type="primary"
                      size="small"
                      icon={<PlayCircleOutlined />}
                      disabled={action.availability !== "ready"}
                      onClick={() => handleSuggestion(action)}
                    >
                      {action.kind === "configure_assessment_focus" ? L("r4.suggestion.configureFocus") : L("r4.suggestion.use")}
                    </Button>
                  </article>
                ))}
              </div>
            ) : <Text type="secondary">{L("r4.overview.suggestionsEmpty")}</Text>}
          </div>

          <div className="r4-overview-block">
            <div className="r4-block-head"><strong>{L("r4.overview.plansTitle")}</strong></div>
            {plans.length ? (
              <div className="r4-plan-grid">
                {plans.map((plan) => (
                  <article className="r4-plan-card" key={plan.plan.plan_id}>
                    <div className="r4-card-top">
                      <strong>{plan.plan.title}</strong>
                      <Tag>{L(`r4.plan.status.${plan.status}`)}</Tag>
                    </div>
                    <Text type="secondary">{plan.plan.objective || L("r3.common.notAvailable")}</Text>
                    <span>{formatCount(plan.work_items.length)} · {L("r3.projects.overviewRuns")} {formatCount(plan.active_run_count)}</span>
                  </article>
                ))}
              </div>
            ) : <Text type="secondary">{L("r4.overview.plansEmpty")}</Text>}
          </div>

          <div className="r4-overview-block">
            <div className="r4-block-head">
              <strong>{L("r4.overview.workItemsTitle")}</strong>
              {workItems.length || templates.some((template) => template.availability === "ready") ? (
                <Button
                  size="small"
                  icon={<ThunderboltOutlined />}
                  onClick={openCreateTrigger}
                >
                  {L("r4.trigger.create")}
                </Button>
              ) : null}
            </div>
            {workItems.length ? (
              <div className="r4-work-item-grid">
                {workItems.map((view) => (
                  <article className="r4-work-item-card" key={view.item.work_item_id}>
                    <div className="r4-card-top">
                      <div>
                        <strong>{view.item.title}</strong>
                        <Text type="secondary">{view.item.objective}</Text>
                      </div>
                      <Tag color={WORK_ITEM_TONE[view.status] || "default"}>
                        {L(`r4.workItem.status.${view.status}`)}
                      </Tag>
                    </div>
                    <div className="r4-work-item-meta">
                      <Tag>{L(`r4.workItem.origin.${view.item.origin}`)}</Tag>
                      {view.item.agent_profile_id ? (
                        <Tag title={view.item.agent_profile_id}>{profileLabel(view.item.agent_profile_id)}</Tag>
                      ) : null}
                    </div>
                    {view.last_run ? (
                      <ProductRunCard
                        run={view.last_run}
                        compact
                        onSelect={() => {
                          rememberSelectedRun(view.last_run!.run_id);
                          onOpenWorkspace?.("project_tasks");
                        }}
                      />
                    ) : (
                      <Text type="secondary">
                        {view.status === "capacity_blocked" ? L("r4.workItem.capacityBlocked") : L("r4.workItem.noRun")}
                      </Text>
                    )}
                    <Space wrap>
                      {!view.last_run || view.status === "terminal" ? (
                        <Button
                          size="small"
                          type="primary"
                          icon={<PlayCircleOutlined />}
                          loading={busyWorkItemId === view.item.work_item_id}
                          disabled={view.status === "running" || view.status === "paused" || view.status === "capacity_blocked"}
                          onClick={() => void launchWorkItem(view)}
                        >
                          {L("r4.workItem.launch")}
                        </Button>
                      ) : null}
                      {view.last_run ? (
                        <Button
                          size="small"
                          onClick={() => {
                            rememberSelectedRun(view.last_run!.run_id);
                            onOpenWorkspace?.("project_tasks");
                          }}
                        >
                          {L("r4.workItem.openRun")}
                        </Button>
                      ) : null}
                      <Button
                        size="small"
                        disabled={view.status === "running" || view.status === "paused"}
                        onClick={() => void archiveWorkItem(view)}
                      >
                        {L("r4.workItem.archive")}
                      </Button>
                    </Space>
                  </article>
                ))}
              </div>
            ) : <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={L("r4.overview.workItemsEmpty")} />}
          </div>

          <ProjectTriggerPanel
            projectId={projectId}
            workItems={workItems}
            templates={templates}
            onCreateRule={openCreateTrigger}
            onEditRule={openEditTrigger}
            onChanged={invalidateProject}
            onOpenWorkspace={onOpenWorkspace}
          />
        </>
      ) : null}

      <Drawer
        open={focusOpen}
        title={L("r4.focus.drawerTitle")}
        width={460}
        destroyOnHidden
        onClose={() => { if (!savingFocus) setFocusOpen(false); }}
        extra={(
          <Button type="primary" icon={<CheckCircleOutlined />} loading={savingFocus} onClick={() => void saveFocus()}>
            {L("r4.focus.save")}
          </Button>
        )}
      >
        <div className="r4-focus-drawer">
          <Paragraph type="secondary">{L("r4.focus.drawerHint")}</Paragraph>
          <Checkbox.Group
            value={focusValue}
            options={focusOptions}
            onChange={(values) => setFocusValue(values as AssessmentPerspectiveId[])}
          />
        </div>
      </Drawer>

      <AssessmentQuickStartDrawer
        open={quickStartOpen}
        project={project}
        template={quickStartTemplate}
        plans={plans}
        onClose={() => setQuickStartOpen(false)}
        onSaved={invalidateProject}
        onLaunched={() => onOpenWorkspace?.("project_tasks")}
      />
      <TriggerRuleDrawer
        open={triggerDrawerOpen}
        projectId={projectId}
        rule={editingTriggerRule}
        workItems={workItems}
        templates={templates}
        onClose={() => setTriggerDrawerOpen(false)}
        onSaved={invalidateProject}
      />
    </section>
  );
}

function EyebrowTitle({ title, hint }: { title: string; hint: string }) {
  return (
    <div className="r4-block-title">
      <AimOutlined />
      <div>
        <strong>{title}</strong>
        <Text type="secondary">{hint}</Text>
      </div>
    </div>
  );
}
