import { RocketOutlined, SaveOutlined } from "@ant-design/icons";
import { Alert, App as AntApp, Button, Drawer, Input, Select, Space, Tag, Typography } from "antd";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useMemo, useState } from "react";

import { api } from "../../api";
import {
  runtimeV3DeliveryModeLabel,
  runtimeV3RoleLabel,
  runtimeV3TaskTypeLabel,
} from "../../components/runtime-v3-format";
import { useI18n } from "../../i18n";
import { userFacingErrorMessage } from "../../product/error-message";
import { rememberSelectedRun } from "../../product/handoff";
import { productApi } from "../../product/product-api";
import { productQueryKeys } from "../../product/product-query-keys";
import type {
  AssessmentPlanView,
  AssessmentTemplateView,
  ProductView,
} from "../../types/product-v3";
import type { RuntimeV3CatalogResponse } from "../../types/runtime-v3";

const { Text, Paragraph } = Typography;

const NEW_PLAN = "__new_plan__";
const NO_PLAN = "__no_plan__";
const RESOURCE_SCOPE_TEMPLATES = new Set(["cloud", "supply_chain"]);

function lines(value: string): string[] {
  return value.split(/\r?\n/).map((item) => item.trim()).filter(Boolean);
}

export function AssessmentQuickStartDrawer({
  open,
  project,
  template,
  plans,
  onClose,
  onSaved,
  onLaunched,
}: {
  open: boolean;
  project: ProductView | null;
  template: AssessmentTemplateView | null;
  plans: AssessmentPlanView[];
  onClose: () => void;
  onSaved: () => Promise<void> | void;
  onLaunched: (runId: string) => void;
}) {
  const { L, locale } = useI18n();
  const { message } = AntApp.useApp();
  const projectId = project?.project_id || "";
  const roots = project?.config_snapshot.scope_snapshot.allowed_roots || [];
  const [title, setTitle] = useState("");
  const [objective, setObjective] = useState("");
  const [resourceScopeTargets, setResourceScopeTargets] = useState("");
  const [planChoice, setPlanChoice] = useState(NO_PLAN);
  const [planTitle, setPlanTitle] = useState("");
  const [agentProfileId, setAgentProfileId] = useState("");
  const [persistedPlanId, setPersistedPlanId] = useState("");
  const [persistedWorkItemId, setPersistedWorkItemId] = useState("");
  const [submitting, setSubmitting] = useState<"" | "save" | "launch">("");
  const [error, setError] = useState("");
  const catalogQuery = useQuery({
    queryKey: ["runtime-v3-catalog", projectId],
    queryFn: () => api.runtimeV3Catalog(projectId) as Promise<RuntimeV3CatalogResponse>,
    enabled: open && Boolean(projectId),
  });
  const admissionQuery = useQuery({
    queryKey: productQueryKeys.admission(projectId),
    queryFn: () => productApi.getProjectAdmission(projectId),
    enabled: open && Boolean(projectId),
    refetchInterval: 5000,
  });

  useEffect(() => {
    if (!open || !template) return;
    setTitle(L(template.title_key));
    setObjective(L(template.description_key));
    setResourceScopeTargets("");
    setPlanChoice(plans[0]?.plan.plan_id || NEW_PLAN);
    setPlanTitle(L(template.title_key));
    setAgentProfileId(template.suggested_agent_profile_ids[0] || "");
    setPersistedPlanId("");
    setPersistedWorkItemId("");
    setError("");
  }, [L, open, plans, template]);
  const needsResourceScope = Boolean(
    template?.default_assessment_focus.some((focus) => RESOURCE_SCOPE_TEMPLATES.has(focus)),
  );

  const roleOptions = useMemo(() => {
    const roles = catalogQuery.data?.roles || [];
    return roles.map((role) => ({
      value: role.profile_id,
      label: runtimeV3RoleLabel(L, role.role),
      title: role.profile_id,
    }));
  }, [L, catalogQuery.data?.roles]);

  const planOptions = useMemo(
    () => [
      ...plans.map((item) => ({
        value: item.plan.plan_id,
        label: `${L("r4.quickStart.existingPlan")} · ${item.plan.title}`,
      })),
      { value: NEW_PLAN, label: L("r4.quickStart.newPlan") },
      { value: NO_PLAN, label: L("r4.quickStart.standalone") },
    ],
    [L, plans],
  );

  const submit = async (launch: boolean) => {
    if (!project || !template) return;
    if (template.availability !== "ready") {
      setError(L("r4.quickStart.blocked"));
      return;
    }
    if (!title.trim() || !objective.trim()) {
      setError(L("r4.quickStart.failed"));
      return;
    }
    if (planChoice === NEW_PLAN && !planTitle.trim()) {
      setError(L("r4.quickStart.failed"));
      return;
    }
    const resourceScopes = lines(resourceScopeTargets);
    if (needsResourceScope && !resourceScopes.length) {
      setError(L("r4.quickStart.resourceScopeRequired"));
      return;
    }
    setSubmitting(launch ? "launch" : "save");
    setError("");
    try {
      let planId = persistedPlanId || (planChoice === NO_PLAN || planChoice === NEW_PLAN ? "" : planChoice);
      if (planChoice === NEW_PLAN && !persistedPlanId) {
        const createdPlan = await productApi.createAssessmentPlan(projectId, {
          title: planTitle.trim(),
          objective,
          assessment_focus: template.default_assessment_focus,
          coverage_blueprint_refs: template.coverage_blueprint_refs,
          default_delivery_contract: template.default_delivery_contract,
        });
        planId = createdPlan.plan.plan_id;
        setPersistedPlanId(planId);
      }
      let workItemId = persistedWorkItemId;
      if (!workItemId) {
        const createdItem = await productApi.createWorkItem(projectId, {
          plan_id: planId,
          title: title.trim(),
          objective: objective.trim(),
          assessment_focus: template.default_assessment_focus,
          coverage_blueprint_refs: template.coverage_blueprint_refs,
          origin: "template",
          agent_profile_id: agentProfileId || template.suggested_agent_profile_ids[0] || "",
          delivery_contract: template.default_delivery_contract,
          resource_scope_targets: resourceScopes,
          max_steps: 96,
          metadata: { template_id: template.template_id },
        });
        workItemId = createdItem.item.work_item_id;
        setPersistedWorkItemId(workItemId);
      }
      if (!launch) {
        message.success(L("r4.quickStart.saved"));
        await onSaved();
        onClose();
        return;
      }
      const launched = await productApi.launchWorkItem(workItemId, "", locale);
      rememberSelectedRun(launched.run_id);
      message.success(L("r4.quickStart.launched"));
      await onSaved();
      onClose();
      onLaunched(launched.run_id);
    } catch (caught) {
      setError(userFacingErrorMessage(caught, L));
    } finally {
      setSubmitting("");
    }
  };

  const blocked = !template || template.availability !== "ready";
  const capacityBlocked = admissionQuery.data?.can_start === false;
  const savedPendingLaunch = Boolean(persistedWorkItemId);
  const rawBlockedScope = admissionQuery.data?.blocked_scope || "global";
  const blockedScopeKey = `r4.admission.scope.${rawBlockedScope}`;
  const localizedBlockedScope = L(blockedScopeKey);
  const blockedScope = localizedBlockedScope === blockedScopeKey ? rawBlockedScope : localizedBlockedScope;
  return (
    <Drawer
      open={open}
      title={L("r4.quickStart.title")}
      width={580}
      destroyOnHidden
      onClose={() => { if (!submitting) onClose(); }}
      extra={(
        <Space>
          <Button onClick={onClose} disabled={Boolean(submitting)}>{L("r4.quickStart.cancel")}</Button>
          <Button
            icon={<SaveOutlined />}
            loading={submitting === "save"}
            disabled={blocked || Boolean(submitting)}
            onClick={() => void submit(false)}
          >
            {L("r4.quickStart.save")}
          </Button>
          <Button
            type="primary"
            icon={<RocketOutlined />}
            loading={submitting === "launch"}
            disabled={blocked || capacityBlocked || Boolean(submitting)}
            onClick={() => void submit(true)}
          >
            {L(savedPendingLaunch ? "r4.quickStart.retryLaunch" : "r4.quickStart.launch")}
          </Button>
        </Space>
      )}
    >
      <div className="r4-quickstart-form">
        <Paragraph type="secondary">{L("r4.quickStart.description")}</Paragraph>
        {blocked ? (
          <Alert
            type="warning"
            showIcon
            message={L("r4.quickStart.blocked")}
            description={template?.blocked_reason_key ? L(template.blocked_reason_key) : L("r4.quickStart.failed")}
          />
        ) : null}
        {error ? <Alert type="error" showIcon message={error} /> : null}
        {savedPendingLaunch ? <Alert type="info" showIcon message={L("r4.quickStart.savedPendingLaunch")} /> : null}
        {capacityBlocked ? (
          <Alert
            type="warning"
            showIcon
            message={L("r4.overview.admissionBlocked", { scope: blockedScope })}
            description={L("r4.workItem.capacityBlocked")}
          />
        ) : null}
        <label>
          <span>{L("r4.quickStart.template")}</span>
          <Input value={template ? L(template.title_key) : ""} readOnly />
        </label>
        <label>
          <span>{L("r4.quickStart.workItemTitle")}</span>
          <Input value={title} onChange={(event) => setTitle(event.target.value)} maxLength={240} disabled={savedPendingLaunch} />
        </label>
        <label>
          <span>{L("r4.quickStart.objective")}</span>
          <Input.TextArea value={objective} onChange={(event) => setObjective(event.target.value)} autoSize={{ minRows: 3, maxRows: 7 }} disabled={savedPendingLaunch} />
        </label>
        <label>
          <span>{L("r4.quickStart.resourceScope")}{needsResourceScope ? " *" : ""}</span>
          <Input.TextArea
            value={resourceScopeTargets}
            onChange={(event) => setResourceScopeTargets(event.target.value)}
            autoSize={{ minRows: 2, maxRows: 5 }}
            placeholder={L("r4.quickStart.resourceScopePlaceholder")}
            disabled={savedPendingLaunch}
          />
          <Text type="secondary">{L("r4.quickStart.resourceScopeHint")}</Text>
        </label>
        <label>
          <span>{L("r4.quickStart.plan")}</span>
          <Select value={planChoice} options={planOptions} onChange={setPlanChoice} disabled={savedPendingLaunch} />
        </label>
        {planChoice === NEW_PLAN ? (
          <label>
            <span>{L("r4.quickStart.planTitle")}</span>
            <Input value={planTitle} onChange={(event) => setPlanTitle(event.target.value)} maxLength={240} disabled={savedPendingLaunch} />
          </label>
        ) : null}
        <label>
          <span>{L("r4.quickStart.agentProfile")}</span>
          <Select
            value={agentProfileId || undefined}
            options={roleOptions}
            loading={catalogQuery.isFetching}
            showSearch
            optionFilterProp="label"
            disabled={savedPendingLaunch}
            onChange={setAgentProfileId}
          />
        </label>
        <div className="r4-quickstart-summary">
          <div>
            <Text type="secondary">{L("r4.quickStart.targets")}</Text>
            <div className="r4-tag-wrap">{roots.map((root) => <Tag key={root}>{root}</Tag>)}</div>
          </div>
          <div>
            <Text type="secondary">{L("r4.quickStart.delivery")}</Text>
            <div>
              <Tag color="blue">
                {runtimeV3TaskTypeLabel(L, template?.default_delivery_contract?.task_type || "general")}
              </Tag>
              <Tag>
                {runtimeV3DeliveryModeLabel(L, template?.default_delivery_contract?.verification_mode)}
              </Tag>
            </div>
          </div>
        </div>
      </div>
    </Drawer>
  );
}
