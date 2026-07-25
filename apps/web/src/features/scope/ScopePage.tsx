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
  quotaLabels,
  quotaLabelsZh,
  baselineQuotas,
  displayedQuotas,
  notice,
  runAction,
  onBackToCockpit,
  onRefresh,
  selectExistingEngagement,
  createEngagement,
  adjustEngagementQuotas,
}: {
  L: (zh: string, en: string) => string;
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
  quotaLabels: Record<string, string>;
  quotaLabelsZh: Record<string, string>;
  baselineQuotas: LayeredQuotas;
  displayedQuotas: LayeredQuotas;
  notice: string;
  runAction: RunAction;
  onBackToCockpit: () => void;
  onRefresh: () => void;
  selectExistingEngagement: (engagementId: string) => Promise<unknown> | unknown;
  createEngagement: () => Promise<unknown> | unknown;
  adjustEngagementQuotas: () => Promise<unknown> | unknown;
}) {
  return (
    <>
      <WorkspaceOverview
        eyebrow={L("授权项目", "Engagement")}
        title={L("Scope、风险模式与配额", "Scope, risk mode and quotas")}
        description={L(
          "这里维护授权边界和执行配额；模型、MCP、Knowledge 和 Kali 工具配置在设置中管理。",
          "This page manages authorized scope and runtime quotas; models, MCP, Knowledge and Kali tools are configured in Settings.",
        )}
        metrics={[
          { label: L("当前项目", "Current engagement"), value: currentEngagementId || L("未选择", "none") },
          { label: L("允许根", "Allowed roots"), value: String(activeEngagement?.scope_snapshot?.allowed_roots?.length || 0) },
          { label: L("风险模式", "Risk mode"), value: riskModeLabel(engagementForm.riskMode) },
          { label: L("配额调整", "Quota changes"), value: String(quotaState?.adjustment_count || 0) },
        ]}
        actions={
          <Space wrap>
            <Button icon={<ArrowLeftOutlined />} onClick={onBackToCockpit}>
              {L("回到对话", "Back to cockpit")}
            </Button>
            <Button icon={<ReloadOutlined />} onClick={onRefresh}>
              {t("common.refresh")}
            </Button>
          </Space>
        }
      />

      <Panel title={L("创建或选择任务", "Create or select engagement")} eyebrow="Scope" span="span-5">
        <Form layout="vertical" component="div" className="settings-antd-form">
          <div className="form-grid one-col antd-form-grid">
            <Form.Item label={L("已有任务", "Existing engagements")}>
              <Select
                allowClear
                placeholder={L("创建或选择…", "Create or select...")}
                value={currentEngagementId}
                onChange={(value) => value && runAction(() => selectExistingEngagement(value), L("加载授权项目失败", "Load engagement failed"))}
                options={engagements.map((engagement) => ({
                  value: engagement.engagement_id,
                  label: `${engagement.engagement_id} / ${engagement.current_phase}`,
                }))}
              />
            </Form.Item>
            <Form.Item label="Engagement ID">
              <Input value={engagementForm.engagementId} onChange={(event) => setEngagementForm({ ...engagementForm, engagementId: event.target.value })} />
            </Form.Item>
            <Form.Item label={L("根域名", "Root domains")}>
              <Input value={engagementForm.rootDomains} onChange={(event) => setEngagementForm({ ...engagementForm, rootDomains: event.target.value })} />
            </Form.Item>
            <Form.Item label="CIDR">
              <Input placeholder="192.0.2.0/24" value={engagementForm.cidrs} onChange={(event) => setEngagementForm({ ...engagementForm, cidrs: event.target.value })} />
            </Form.Item>
            <Form.Item label="ASN">
              <Input placeholder="AS64512" value={engagementForm.asns} onChange={(event) => setEngagementForm({ ...engagementForm, asns: event.target.value })} />
            </Form.Item>
            <Form.Item label={L("风险模式", "Risk mode")}>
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
            {L("创建授权项目", "Create engagement")}
          </Button>
          <Button icon={<ReloadOutlined />} onClick={onRefresh}>{t("common.refresh")}</Button>
        </Space>
        <div className="soft-result-card">
          <strong>
            {L("当前", "Current")}: {currentEngagementId || L("无", "none")}
          </strong>
          <span>{notice}</span>
        </div>
      </Panel>

      <Panel title={L("运行配额", "Runtime quotas")} eyebrow={L("主动探测上限", "Active probing limits")} span="span-7">
        <Form layout="vertical" component="div" className="settings-antd-form">
          <div className="quota-grid antd-form-grid">
            {quotaKeys.map((key) => (
              <Form.Item
                key={key}
                label={L(quotaLabelsZh[key], quotaLabels[key])}
                extra={`${L("基线", "Baseline")} ${quotaValue(baselineQuotas, key)} / ${L("当前", "Active")} ${quotaValue(displayedQuotas, key)}`}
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
          <Form.Item label={L("调整原因", "Decision reason")}>
            <Input value={quotaForm.reason} onChange={(event) => setQuotaForm((current) => ({ ...current, reason: event.target.value }))} />
          </Form.Item>
        </Form>
        <Button type="primary" icon={<SaveOutlined />} onClick={() => runAction(adjustEngagementQuotas, L("保存配额失败", "Save quotas failed"))}>
          {L("保存配额", "Save quotas")}
        </Button>
      </Panel>
    </>
  );
}

function quotaValue(quotas: LayeredQuotas, key: string): number {
  return (quotas as unknown as Record<string, number>)[key] ?? 0;
}
