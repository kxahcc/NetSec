import type { Dispatch, SetStateAction } from "react";
import { ArrowLeftOutlined, PlusOutlined, ReloadOutlined, SaveOutlined } from "@ant-design/icons";
import { Button, Form, Input, InputNumber, Select, Space } from "antd";

import { WorkspaceOverview } from "../../components/product-workspace";
import { Panel } from "../../components/ui";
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
  onRefresh: () => void;
  selectExistingEngagement: (engagementId: string) => Promise<unknown> | unknown;
  createEngagement: () => Promise<unknown> | unknown;
  createDemoEngagement: () => Promise<unknown> | unknown;
  adjustEngagementQuotas: () => Promise<unknown> | unknown;
}) {
  return (
    <>
      <WorkspaceOverview
        eyebrow={L("generated.engagement")}
        title={L("generated.scopeRiskModeAndQuotas")}
        description={L("generated.thisPageManagesAuthorizedScopeAndRuntimeQuotasModelsMcpKnowledgeAnd")}
        metrics={[
          { label: L("generated.currentEngagement"), value: currentEngagementId || L("generated.none.7bc15827") },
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

      <Panel title={L("generated.createOrSelectEngagement")} eyebrow="Scope" span="span-5">
        <Form layout="vertical" component="div" className="settings-antd-form">
          <div className="form-grid one-col antd-form-grid">
            <Form.Item label={L("generated.existingEngagements")}>
              <Select
                allowClear
                placeholder={L("generated.createOrSelect")}
                value={currentEngagementId}
                onChange={(value) => value && runAction(() => selectExistingEngagement(value), L("generated.loadEngagementFailed"))}
                options={engagements.map((engagement) => ({
                  value: engagement.engagement_id,
                  label: `${engagement.engagement_id}${engagement.demo_mode ? L("ui.demoSuffix") : ""} / ${engagement.current_phase}`,
                }))}
              />
            </Form.Item>
            <Form.Item label="Engagement ID">
              <Input value={engagementForm.engagementId} onChange={(event) => setEngagementForm({ ...engagementForm, engagementId: event.target.value })} />
            </Form.Item>
            <Form.Item label={L("generated.rootDomains")}>
              <Input value={engagementForm.rootDomains} onChange={(event) => setEngagementForm({ ...engagementForm, rootDomains: event.target.value })} />
            </Form.Item>
            <Form.Item label="CIDR">
              <Input placeholder="192.0.2.0/24" value={engagementForm.cidrs} onChange={(event) => setEngagementForm({ ...engagementForm, cidrs: event.target.value })} />
            </Form.Item>
            <Form.Item label="ASN">
              <Input placeholder="AS64512" value={engagementForm.asns} onChange={(event) => setEngagementForm({ ...engagementForm, asns: event.target.value })} />
            </Form.Item>
            <Form.Item label={L("generated.riskMode")}>
              <Select
                value={engagementForm.riskMode}
                onChange={(value) => setEngagementForm({ ...engagementForm, riskMode: value })}
                options={riskModes.map((mode) => ({ value: mode, label: riskModeLabel(mode) }))}
              />
            </Form.Item>
          </div>
        </Form>
        <Space className="button-row" wrap>
          <Button type="primary" icon={<PlusOutlined />} onClick={() => runAction(createEngagement, t("error.createEngagement"))}>
            {L("generated.createEngagement")}
          </Button>
          <Button onClick={() => runAction(createDemoEngagement, L("ui.createDemoFailed"))}>
            L("ui.demoMode")
          </Button>
          <Button icon={<ReloadOutlined />} onClick={onRefresh}>{t("common.refresh")}</Button>
        </Space>
        <div className="soft-result-card">
          <strong>
            {L("generated.current.aadf8eae")}: {currentEngagementId || L("generated.none")}
          </strong>
          <span>{notice}</span>
        </div>
      </Panel>

      <Panel title={L("generated.runtimeQuotas")} eyebrow={L("generated.activeProbingLimits")} span="span-7">
        <Form layout="vertical" component="div" className="settings-antd-form">
          <div className="quota-grid antd-form-grid">
            {quotaKeys.map((key) => (
              <Form.Item
                key={key}
                label={L(quotaLabelKeys[key] || "scope.quota.unknown")}
                extra={`${L("generated.baseline")} ${quotaValue(baselineQuotas, key)} / ${L("generated.active.a6c715a2")} ${quotaValue(displayedQuotas, key)}`}
              >
                <InputNumber
                  min={0}
                  precision={0}
                  value={Number(quotaForm.quotas[key] || 0)}
                  onChange={(value) => setQuotaForm((current) => ({ ...current, quotas: { ...current.quotas, [key]: String(value ?? 0) } }))}
                />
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
