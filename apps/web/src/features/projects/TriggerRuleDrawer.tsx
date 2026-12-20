import { SaveOutlined } from "@ant-design/icons";
import {
  Alert,
  App as AntApp,
  Button,
  Drawer,
  Input,
  InputNumber,
  Select,
  Space,
  Switch,
  Tag,
  Typography,
} from "antd";
import { useEffect, useMemo, useState } from "react";

import {
  runtimeV3DeliveryModeLabel,
  runtimeV3EventLabel,
} from "../../components/runtime-v3-format";
import { useI18n } from "../../i18n";
import { productApi } from "../../product/product-api";
import type {
  AssessmentTemplateView,
  AssessmentWorkItemView,
  ProductTriggerRuleCreateRequest,
  ProductTriggerRuleUpdateRequest,
  ProductTriggerRuleView,
  TriggerConditionKind,
} from "../../types/product-v3";
import {
  isReadOnlyVerificationMode,
  triggerActionErrorMessage,
} from "./trigger-format";

const { Text, Paragraph } = Typography;

const EVENT_TYPES = [
  "run.finished",
  "report.completed",
  "verdict.recorded",
  "evaluator.feedback",
  "run.paused",
  "run.cancelled",
];

type TargetSource = "work_item" | "template";

export function TriggerRuleDrawer({
  open,
  projectId,
  rule,
  workItems,
  templates,
  onClose,
  onSaved,
}: {
  open: boolean;
  projectId: string;
  rule: ProductTriggerRuleView | null;
  workItems: AssessmentWorkItemView[];
  templates: AssessmentTemplateView[];
  onClose: () => void;
  onSaved: () => Promise<void> | void;
}) {
  const { L } = useI18n();
  const { message } = AntApp.useApp();
  const editing = Boolean(rule);
  const [source, setSource] = useState<TargetSource>("work_item");
  const [workItemId, setWorkItemId] = useState("");
  const [templateId, setTemplateId] = useState("");
  const [templateTitle, setTemplateTitle] = useState("");
  const [templateObjective, setTemplateObjective] = useState("");
  const [conditionKind, setConditionKind] = useState<TriggerConditionKind>("manual");
  const [intervalSeconds, setIntervalSeconds] = useState(3600);
  const [eventType, setEventType] = useState("run.finished");
  const [cooldownSeconds, setCooldownSeconds] = useState(300);
  const [maxRunsPerDay, setMaxRunsPerDay] = useState(4);
  const [maxTotalRuns, setMaxTotalRuns] = useState(20);
  const [budgetTokens, setBudgetTokens] = useState(0);
  const [requiresConfirmation, setRequiresConfirmation] = useState(true);
  const [stopCondition, setStopCondition] = useState("");
  const [enabled, setEnabled] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!open) return;
    setError("");
    if (rule) {
      const definition = rule.rule;
      setSource(definition.template_id ? "template" : "work_item");
      setWorkItemId(definition.work_item_id);
      setTemplateId(definition.template_id);
      setTemplateTitle(String(definition.metadata.work_item_title || ""));
      setTemplateObjective(String(definition.metadata.work_item_objective || ""));
      setConditionKind(definition.condition_kind);
      setIntervalSeconds(definition.interval_seconds || 3600);
      setEventType(definition.event_type || "run.finished");
      setCooldownSeconds(definition.cooldown_seconds);
      setMaxRunsPerDay(definition.max_runs_per_day);
      setMaxTotalRuns(definition.max_total_runs);
      setBudgetTokens(definition.budget_tokens);
      setRequiresConfirmation(definition.requires_confirmation);
      setStopCondition(definition.stop_condition);
      setEnabled(definition.enabled);
      return;
    }
    setSource(
      workItems.length || !templates.some((template) => template.availability === "ready")
        ? "work_item"
        : "template",
    );
    setWorkItemId("");
    setTemplateId("");
    setTemplateTitle("");
    setTemplateObjective("");
    setConditionKind("manual");
    setIntervalSeconds(3600);
    setEventType("run.finished");
    setCooldownSeconds(300);
    setMaxRunsPerDay(4);
    setMaxTotalRuns(20);
    setBudgetTokens(0);
    setRequiresConfirmation(true);
    setStopCondition("");
    setEnabled(false);
  }, [open, rule]);

  const workItemOptions = useMemo(
    () =>
      workItems.map((view) => ({
        value: view.item.work_item_id,
        label: view.item.title,
      })),
    [workItems],
  );
  const templateOptions = useMemo(
    () =>
      templates.map((template) => ({
        value: template.template_id,
        label: `${L(template.title_key)}${
          template.availability === "ready" ? "" : ` · ${L("r4.quickStart.blocked")}`
        }`,
        disabled:
          template.availability !== "ready" && template.template_id !== templateId,
      })),
    [L, templateId, templates],
  );
  const eventOptions = useMemo(() => {
    const values = EVENT_TYPES.includes(eventType)
      ? EVENT_TYPES
      : [eventType, ...EVENT_TYPES];
    return values.map((value) => ({
      value,
      label: runtimeV3EventLabel(L, value),
    }));
  }, [L, eventType]);
  const conditionOptions = useMemo(
    () =>
      (["manual", "time", "event"] as TriggerConditionKind[]).map((value) => ({
        value,
        label: L(`r4.trigger.condition.${value}`),
      })),
    [L],
  );
  const stopOptions = useMemo(
    () => [
      { value: "", label: L("r4.trigger.stop.none") },
      { value: "budget_exhausted", label: L("r4.trigger.stop.budget_exhausted") },
      { value: "total_run_limit", label: L("r4.trigger.stop.total_run_limit") },
    ],
    [L],
  );

  const selectedWorkItem = workItems.find(
    (view) => view.item.work_item_id === workItemId,
  );
  const selectedTemplate = templates.find(
    (template) => template.template_id === templateId,
  );
  const selectedContract =
    source === "template"
      ? selectedTemplate?.default_delivery_contract || null
      : selectedWorkItem?.item.delivery_contract || null;
  const selectedMode = selectedContract?.verification_mode || "";
  const readOnlyDelivery = isReadOnlyVerificationMode(selectedMode);
  const automaticDeliveryBlocked =
    conditionKind !== "manual" && enabled && Boolean(selectedMode) && !readOnlyDelivery;
  const templateBlocked =
    source === "template" &&
    enabled &&
    selectedTemplate?.availability !== "ready";
  const targetReady =
    source === "work_item"
      ? Boolean(selectedWorkItem)
      : Boolean(selectedTemplate) && Boolean(templateTitle.trim());
  const conditionReady =
    conditionKind === "manual" ||
    (conditionKind === "time" && intervalSeconds >= 60) ||
    (conditionKind === "event" && Boolean(eventType));
  const canSave =
    targetReady &&
    conditionReady &&
    !automaticDeliveryBlocked &&
    !templateBlocked &&
    !saving;

  const chooseTemplate = (value: string) => {
    setTemplateId(value);
    const template = templates.find((candidate) => candidate.template_id === value);
    if (!template) return;
    if (!templateTitle.trim()) setTemplateTitle(L(template.title_key));
    if (!templateObjective.trim()) setTemplateObjective(L(template.description_key));
  };

  const save = async () => {
    if (!canSave) return;
    setSaving(true);
    setError("");
    const metadata: Record<string, unknown> = {
      ...(rule?.rule.metadata || {}),
    };
    if (source === "template") {
      metadata.work_item_title = templateTitle.trim();
      metadata.work_item_objective = templateObjective.trim();
    }
    const common = {
      condition_kind: conditionKind,
      interval_seconds: conditionKind === "time" ? intervalSeconds : null,
      event_type: conditionKind === "event" ? eventType : "",
      cooldown_seconds: cooldownSeconds,
      max_runs_per_day: maxRunsPerDay,
      max_total_runs: maxTotalRuns,
      budget_tokens: budgetTokens,
      requires_confirmation: requiresConfirmation,
      stop_condition: stopCondition,
      enabled,
      metadata,
    };
    try {
      if (rule) {
        const update: ProductTriggerRuleUpdateRequest = {
          ...common,
          reason: "trigger rule updated from project overview",
        };
        await productApi.updateTriggerRule(rule.rule.rule_id, update);
      } else {
        const create: ProductTriggerRuleCreateRequest = {
          project_id: projectId,
          ...(source === "work_item"
            ? { work_item_id: workItemId }
            : { template_id: templateId }),
          ...common,
        };
        await productApi.createTriggerRule(projectId, create);
      }
      message.success(L("r4.trigger.saved"));
      await onSaved();
      onClose();
    } catch (caught) {
      setError(triggerActionErrorMessage(L, caught, "r4.trigger.saveFailed"));
    } finally {
      setSaving(false);
    }
  };

  return (
    <Drawer
      open={open}
      title={L(editing ? "r4.trigger.drawerEdit" : "r4.trigger.drawerCreate")}
      width={620}
      destroyOnHidden
      onClose={() => { if (!saving) onClose(); }}
      extra={(
        <Space>
          <Button onClick={onClose} disabled={saving}>{L("r4.quickStart.cancel")}</Button>
          <Button
            type="primary"
            icon={<SaveOutlined />}
            loading={saving}
            disabled={!canSave}
            onClick={() => void save()}
          >
            {L("r4.trigger.save")}
          </Button>
        </Space>
      )}
    >
      <div className="r4-trigger-form">
        <Paragraph type="secondary">{L("r4.trigger.drawerHint")}</Paragraph>
        <Alert type="info" showIcon message={L("r4.trigger.safetyHint")} />
        {error ? <Alert type="error" showIcon message={error} /> : null}
        {automaticDeliveryBlocked ? (
          <Alert type="warning" showIcon message={L("r4.trigger.automaticReadOnly")} />
        ) : null}
        {templateBlocked ? (
          <Alert type="warning" showIcon message={L("r4.quickStart.blocked")} />
        ) : null}

        <label>
          <span>{L("r4.trigger.target")}</span>
          <Select
            value={source}
            disabled={editing}
            options={[
              { value: "work_item", label: L("r4.trigger.workItemSource") },
              { value: "template", label: L("r4.trigger.templateSource") },
            ]}
            onChange={(value) => setSource(value as TargetSource)}
          />
          {editing ? <Text type="secondary">{L("r4.trigger.targetLockedOnEdit")}</Text> : null}
        </label>

        {source === "work_item" ? (
          <label>
            <span>{L("r4.trigger.workItem")}</span>
            <Select
              value={workItemId || undefined}
              disabled={editing}
              showSearch
              optionFilterProp="label"
              placeholder={L("r4.trigger.chooseWorkItem")}
              options={workItemOptions}
              onChange={setWorkItemId}
            />
          </label>
        ) : (
          <>
            <label>
              <span>{L("r4.trigger.template")}</span>
              <Select
                value={templateId || undefined}
                disabled={editing}
                showSearch
                optionFilterProp="label"
                placeholder={L("r4.trigger.chooseTemplate")}
                options={templateOptions}
                onChange={chooseTemplate}
              />
            </label>
            <label>
              <span>{L("r4.trigger.templateTitle")}</span>
              <Input
                value={templateTitle}
                maxLength={240}
                onChange={(event) => setTemplateTitle(event.target.value)}
              />
            </label>
            <label>
              <span>{L("r4.trigger.templateObjective")}</span>
              <Input.TextArea
                value={templateObjective}
                autoSize={{ minRows: 2, maxRows: 5 }}
                onChange={(event) => setTemplateObjective(event.target.value)}
              />
            </label>
          </>
        )}

        {selectedMode ? (
          <div className="r4-trigger-delivery-preview">
            <Text type="secondary">{L("r4.quickStart.delivery")}</Text>
            <Tag color={readOnlyDelivery ? "green" : "gold"}>
              {runtimeV3DeliveryModeLabel(L, selectedMode)}
            </Tag>
            <Tag>{L(readOnlyDelivery ? "r4.trigger.deliveryReadOnly" : "r4.trigger.deliveryWrite")}</Tag>
          </div>
        ) : null}

        <div className="r4-trigger-form-grid">
          <label>
            <span>{L("r4.trigger.condition")}</span>
            <Select
              value={conditionKind}
              options={conditionOptions}
              onChange={(value) => setConditionKind(value as TriggerConditionKind)}
            />
          </label>
          {conditionKind === "time" ? (
            <label>
              <span>{L("r4.trigger.interval")}</span>
              <InputNumber
                value={intervalSeconds}
                min={60}
                max={2_592_000}
                precision={0}
                style={{ width: "100%" }}
                onChange={(value) => setIntervalSeconds(Number(value || 60))}
              />
            </label>
          ) : null}
          {conditionKind === "event" ? (
            <label>
              <span>{L("r4.trigger.eventType")}</span>
              <Select
                value={eventType}
                options={eventOptions}
                onChange={setEventType}
              />
            </label>
          ) : null}
        </div>
        {conditionKind === "time" ? (
          <Text type="secondary">{L("r4.trigger.intervalHint")}</Text>
        ) : null}

        <div className="r4-trigger-form-grid">
          <label>
            <span>{L("r4.trigger.cooldownSeconds")}</span>
            <InputNumber
              value={cooldownSeconds}
              min={0}
              max={86_400}
              precision={0}
              style={{ width: "100%" }}
              onChange={(value) => setCooldownSeconds(Number(value || 0))}
            />
          </label>
          <label>
            <span>{L("r4.trigger.maxPerDay")}</span>
            <InputNumber
              value={maxRunsPerDay}
              min={1}
              max={100}
              precision={0}
              style={{ width: "100%" }}
              onChange={(value) => setMaxRunsPerDay(Number(value || 1))}
            />
          </label>
          <label>
            <span>{L("r4.trigger.maxTotal")}</span>
            <InputNumber
              value={maxTotalRuns}
              min={1}
              max={10_000}
              precision={0}
              style={{ width: "100%" }}
              onChange={(value) => setMaxTotalRuns(Number(value || 1))}
            />
          </label>
          <label>
            <span>{L("r4.trigger.budgetTokens")}</span>
            <InputNumber
              value={budgetTokens}
              min={0}
              precision={0}
              style={{ width: "100%" }}
              onChange={(value) => setBudgetTokens(Number(value || 0))}
            />
          </label>
        </div>

        <label>
          <span>{L("r4.trigger.stopCondition")}</span>
          <Select value={stopCondition} options={stopOptions} onChange={setStopCondition} />
        </label>

        <div className="r4-trigger-switch-row">
          <div>
            <strong>{L("r4.trigger.requiresConfirmation")}</strong>
            <Text type="secondary">{L("r4.trigger.confirmHint")}</Text>
          </div>
          <Switch
            checked={requiresConfirmation}
            aria-label={L("r4.trigger.requiresConfirmation")}
            onChange={setRequiresConfirmation}
          />
        </div>
        <div className="r4-trigger-switch-row">
          <div>
            <strong>{L("r4.trigger.enabledSwitch")}</strong>
            <Text type="secondary">{L("r4.trigger.enabledHint")}</Text>
          </div>
          <Switch
            checked={enabled}
            aria-label={L("r4.trigger.enabledSwitch")}
            onChange={setEnabled}
          />
        </div>
      </div>
    </Drawer>
  );
}
