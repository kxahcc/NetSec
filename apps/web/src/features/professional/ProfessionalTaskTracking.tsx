import { EditOutlined, FolderOpenOutlined, RocketOutlined } from "@ant-design/icons";
import { Alert, Button, Empty, Space, Tag, Typography } from "antd";

import { ProductAgentTree } from "../../components/product-agent-tree";
import { ProductEvaluatorTrace } from "../../components/product-evaluator-trace";
import { ProductRunCard } from "../../components/product-run-card";
import { RuntimeV3RunPanel } from "../../components/runtime-v3-run-panel";
import {
  runtimeV3PackLabel,
  runtimeV3StatusLabel,
  runtimeV3StatusTone,
  runtimeV3TerminalReasonLabel,
  runtimeV3ToneColor,
} from "../../components/runtime-v3-format";
import { useI18n } from "../../i18n";
import type { ProductRunBrief, WorkSessionView } from "../../types/product-v3";
import type { RuntimeV3RunViewModel } from "../../types/runtime-v3";
import { deliveryLabel, presetLabel } from "./professional-support";

const { Paragraph, Text } = Typography;

export function ProfessionalTaskTracking({
  sessionView,
  runs,
  activeRunId,
  activeRun,
  runView,
  submitting,
  error,
  runError,
  onRetryRun,
  onSelectRun,
  onLaunchAnother,
  onEdit,
  onOpenTasks,
}: {
  sessionView: WorkSessionView;
  runs: ProductRunBrief[];
  activeRunId: string;
  activeRun: ProductRunBrief | null;
  runView: RuntimeV3RunViewModel | null;
  submitting: boolean;
  error: string;
  runError?: string;
  onRetryRun?: () => void;
  onSelectRun: (runId: string) => void;
  onLaunchAnother: () => void;
  onEdit: () => void;
  onOpenTasks: () => void;
}) {
  const { L } = useI18n();
  return (
    <>
      <div className="panel-head">
        <div>
          <p className="eyebrow">{L("r3.professional.taskTitle")}</p>
          <h2>{sessionView.session.title}</h2>
        </div>
        <Space wrap>
          <Tag>{deliveryLabel(L, sessionView.session.delivery_contract?.verification_mode || "")}</Tag>
          <Tag>{presetLabel(L, sessionView.session.delivery_contract?.preset_id || "")}</Tag>
          <Button icon={<EditOutlined />} onClick={onEdit}>{L("r3.professional.editTask")}</Button>
          <Button icon={<RocketOutlined />} loading={submitting} onClick={onLaunchAnother}>
            {L("r3.professional.launchAnother")}
          </Button>
          <Button icon={<FolderOpenOutlined />} onClick={onOpenTasks}>{L("r3.tasks.openSource")}</Button>
        </Space>
      </div>
      <Paragraph>{sessionView.session.objective}</Paragraph>
      <div className="r3-tag-list">
        {sessionView.session.delivery_contract?.capability_packs.slice(0, 8).map((pack) => <Tag key={pack}>{runtimeV3PackLabel(L, pack)}</Tag>)}
        {(sessionView.session.delivery_contract?.capability_packs.length || 0) > 8 ? (
          <Tag>+{sessionView.session.delivery_contract!.capability_packs.length - 8}</Tag>
        ) : null}
      </div>
      {error ? <Alert type="error" showIcon message={L("r3.professional.launchFailed")} description={error} className="r3-form-alert" /> : null}
      {runError ? (
        <Alert
          type="warning"
          showIcon
          message={L("r3.state.failedTitle")}
          description={runError}
          action={onRetryRun ? <Button size="small" onClick={onRetryRun}>{L("r3.common.retry")}</Button> : undefined}
        />
      ) : null}
      {activeRun?.operation_id ? (
        <section className="r3-subpanel r3-operation-card">
          <Space wrap>
            <Text strong>{L("r3.professional.operationTitle")}</Text>
            <Tag color="purple">{activeRun.operation_id}</Tag>
            <Tag color={runtimeV3ToneColor(runtimeV3StatusTone(activeRun.status))}>
              {runtimeV3StatusLabel(L, activeRun.status)}
            </Tag>
          </Space>
          <Text type="secondary">
            {L("r3.professional.operationCurrentRun", { runId: activeRun.run_id })}
            {runView?.summary.terminal_reason
              ? ` · ${L("r3.professional.operationWaitReason")}: ${runtimeV3TerminalReasonLabel(L, runView.summary.terminal_reason)}`
              : ""}
          </Text>
        </section>
      ) : null}
      <div className="r3-professional-run-list">
        {runs.length ? runs.map((run) => (
          <ProductRunCard
            key={run.run_id}
            run={run}
            selected={run.run_id === activeRunId}
            onSelect={onSelectRun}
            compact
          />
        )) : <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={L("r3.agent.noRuns")} />}
      </div>
      {activeRunId ? (
        <div className="r3-professional-run-tracking">
          <div className="r3-professional-side-panels">
            <section className="r3-subpanel">
              <Text strong>{L("r3.professional.evaluatorTitle")}</Text>
              <ProductEvaluatorTrace
                feedback={runView?.evaluator_feedback || []}
                configured={Boolean(sessionView.session.delivery_contract?.evaluator_required)}
                runId={activeRunId}
              />
            </section>
            <section className="r3-subpanel">
              <Text strong>{L("r3.tasks.agentTreeTitle")}</Text>
              <ProductAgentTree runId={activeRunId} />
            </section>
          </div>
          <RuntimeV3RunPanel runId={activeRunId} />
        </div>
      ) : null}
    </>
  );
}
