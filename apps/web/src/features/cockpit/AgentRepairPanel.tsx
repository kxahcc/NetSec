import { CloseOutlined, EyeOutlined, ReloadOutlined } from "@ant-design/icons";
import { Button, Collapse, Descriptions, Space, Typography } from "antd";
import { useCallback, useState } from "react";

import { Badge } from "../../components/ui";
import {
  actionTypeLabel,
  failureCategoryLabel,
  nextActionLabel,
  roleLabel,
  workerLabel,
} from "../../components/agent-conversation-utils";
import type { AgentActionCandidate } from "../../types";
import { compact } from "../../ui-format";
import type { Localizer } from "./cockpitTypes";

const { Text } = Typography;

export function AgentRepairPanel({
  L,
  actions,
  onRetry,
  onReject,
}: {
  L: Localizer;
  actions: AgentActionCandidate[];
  onRetry: (action: AgentActionCandidate) => Promise<void> | void;
  onReject: (action: AgentActionCandidate) => Promise<void> | void;
}) {
  const [pendingActionId, setPendingActionId] = useState<string | null>(null);
  const pending = Array.from(
    actions
      .filter((action) => ["awaiting_user", "ready_for_retry"].includes(action.status))
      .reduce((items, action) => {
        const signature = [
          action.action_type,
          String(action.suggested_profile_updates?.["runtime.task_id"] || action.action_id),
          [...action.affected_asset_ids].sort().join(","),
          [...action.tool_names].sort().join(","),
        ].join("|");
        if (!items.has(signature)) items.set(signature, action);
        return items;
      }, new Map<string, AgentActionCandidate>())
      .values(),
  );
  const submit = useCallback(
    async (action: AgentActionCandidate, decision: "retry" | "reject") => {
      setPendingActionId(action.action_id);
      try {
        if (decision === "retry") {
          await onRetry(action);
        } else {
          await onReject(action);
        }
      } finally {
        setPendingActionId(null);
      }
    },
    [onReject, onRetry],
  );

  if (!pending.length) return null;

  return (
    <section className="inspector-card human-gate-card repair-gate-card" id="agent-repair-panel">
      <div className="inspector-head">
        <div>
          <p className="eyebrow">{L("generated.repairReflection")}</p>
          <h3>{L("generated.reviewBlockerAndRepair")}</h3>
        </div>
        <Badge tone="warn">{pending.length}</Badge>
      </div>
      <div className="gate-list">
        {pending.map((action) => {
          const actionPending = pendingActionId === action.action_id;
          const inspectBeforeRetry = action.action_type === "inspect_host_runtime";
          const blocker = String(action.suggested_profile_updates?.["runtime.blocker_category"] || action.risk || "");
          const waitingForUser = action.status === "awaiting_user" || blocker === "operator_gate";
          const workerKind = String(action.suggested_profile_updates?.["runtime.worker_kind"] || "");
          return (
            <div className="gate-card" key={action.action_id}>
              <Space orientation="vertical" size={6} style={{ width: "100%" }}>
                <Space size={8} wrap>
                  <strong>{roleLabel(action.agent_role, L)}</strong>
                  {workerKind ? <Badge tone="neutral">{workerLabel(workerKind, L)}</Badge> : null}
                  <Badge tone={waitingForUser ? "neutral" : "warn"}>
                    {waitingForUser ? L("generated.waitingForYourConfirmation") : L("generated.autoRetrying")}
                  </Badge>
                </Space>
                <Text>{compact(repairOperatorAction(action, L), 240)}</Text>
                <Space className="gate-actions" size={8} wrap>
                  <Button
                    size="small"
                    type="primary"
                    loading={actionPending}
                    icon={inspectBeforeRetry ? <EyeOutlined /> : <ReloadOutlined />}
                    onClick={() => void submit(action, "retry")}
                  >
                    {inspectBeforeRetry ? L("agent.repair.openHostEvidence") : L("generated.retryAndContinue")}
                  </Button>
                  <Button
                    size="small"
                    danger
                    disabled={actionPending}
                    icon={<CloseOutlined />}
                    onClick={() => void submit(action, "reject")}
                  >
                    {L("generated.reject")}
                  </Button>
                </Space>
                <Collapse
                  ghost
                  size="small"
                  items={[
                    {
                      key: "details",
                      label: L("generated.reviewFailureAttributionAndRecovery"),
                      children: (
                        <Descriptions size="small" column={1}>
                          <Descriptions.Item label={L("generated.stage")}>{repairActionType(action, L)}</Descriptions.Item>
                          <Descriptions.Item label={L("generated.blocker")}>
                            {blocker ? failureCategoryLabel(blocker, L) : "-"}
                          </Descriptions.Item>
                          <Descriptions.Item label={L("generated.repairActions")}>{repairAgentInstruction(action, L)}</Descriptions.Item>
                        </Descriptions>
                      ),
                    },
                  ]}
                />
              </Space>
            </div>
          );
        })}
      </div>
    </section>
  );
}

function repairOperatorAction(action: AgentActionCandidate, L: Localizer): string {
  if (action.action_type === "install_or_configure_kali_tool") {
    return L("generated.installOrConfigureMissingKaliTools", {
      value1: action.tool_names.join(", ") || "-",
    });
  }
  if (action.action_type === "inspect_host_runtime") {
    return L("agent.repair.collectTargetEvidence");
  }
  const rawDiagnostics = [
    String(action.operator_action || ""),
    String(action.agent_instruction || ""),
    String(action.suggested_profile_updates?.["runtime.blocker_category"] || ""),
  ].join(" ");
  if (rawDiagnostics.includes("context_assembly") || rawDiagnostics.includes("worker_stage:context_assembly")) {
    return L("agent.repair.contextAssemblyTimeout");
  }
  return nextActionLabel(action.operator_action, L);
}

function repairActionType(action: AgentActionCandidate, L: Localizer): string {
  if (action.action_type === "install_or_configure_kali_tool") {
    return L("generated.localToolEnvironmentRepair");
  }
  if (action.action_type === "inspect_host_runtime") {
    return L("agent.repair.hostEvidenceReview");
  }
  return actionTypeLabel(action.action_type, L);
}

function repairAgentInstruction(action: AgentActionCandidate, L: Localizer): string {
  if (action.action_type === "install_or_configure_kali_tool") {
    return L("generated.recheckToolAvailabilityThenRetrySameApprovedAssets");
  }
  if (action.action_type === "inspect_host_runtime") {
    return L("agent.repair.recheckSameHostTask");
  }
  return nextActionLabel(action.agent_instruction || "-", L);
}
