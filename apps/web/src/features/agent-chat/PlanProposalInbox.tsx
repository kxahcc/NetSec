import { CheckOutlined, CloseOutlined } from "@ant-design/icons";
import { App as AntApp, Button, Space, Tag, Typography } from "antd";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useMemo, useState } from "react";

import { api } from "../../api";
import { PagedItems } from "../../components/paged-items";
import {
  runtimeV3AssessmentTemplateLabel,
  runtimeV3RequirementLabel,
  runtimeV3RoleLabel,
} from "../../components/runtime-v3-format";
import { useI18n } from "../../i18n";
import { userFacingErrorMessage } from "../../product/error-message";
import { formatTimestamp } from "../../product/time-format";
import { productApi } from "../../product/product-api";
import { productQueryKeys } from "../../product/product-query-keys";
import type { AssessmentPlanProposalView } from "../../types/product-v3";
import type { RuntimeV3CatalogResponse } from "../../types/runtime-v3";

const { Text } = Typography;

export function PlanProposalInbox({
  projectId,
  workSessionId = "",
}: {
  projectId: string;
  workSessionId?: string;
}) {
  const { L } = useI18n();
  const { message } = AntApp.useApp();
  const queryClient = useQueryClient();
  const [busyId, setBusyId] = useState("");
  const query = useQuery({
    queryKey: ["product-v3", "plan-proposals", projectId, "pending_confirmation"],
    queryFn: () => productApi.listPlanProposals(projectId, "pending_confirmation"),
    enabled: Boolean(projectId),
    refetchInterval: 6000,
  });
  const catalogQuery = useQuery({
    queryKey: ["runtime-v3-catalog", projectId],
    queryFn: () => api.runtimeV3Catalog(projectId) as Promise<RuntimeV3CatalogResponse>,
    enabled: Boolean(projectId),
  });
  const roleByProfileId = useMemo(
    () => new Map((catalogQuery.data?.roles || []).map((role) => [role.profile_id, role.role])),
    [catalogQuery.data?.roles],
  );
  const proposals = (query.data || []).filter(
    (item) => !workSessionId || item.proposal.work_session_id === workSessionId,
  );
  if (!proposals.length) return null;

  const invalidate = async () => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ["product-v3", "plan-proposals", projectId] }),
      queryClient.invalidateQueries({ queryKey: productQueryKeys.overview(projectId) }),
      queryClient.invalidateQueries({ queryKey: productQueryKeys.projects }),
      queryClient.invalidateQueries({ queryKey: productQueryKeys.readModel(projectId) }),
      queryClient.invalidateQueries({ queryKey: productQueryKeys.workSessions(projectId) }),
    ]);
  };

  const decide = async (item: AssessmentPlanProposalView, accept: boolean) => {
    const id = item.proposal.proposal_id;
    setBusyId(id);
    try {
      if (accept) {
        const result = await productApi.acceptPlanProposal(id);
        message.success(
          result.created_object_kind === "assessment_plan"
            ? L("r4.proposal.acceptedPlan")
            : L("r4.proposal.acceptedWorkItem"),
        );
      } else {
        await productApi.rejectPlanProposal(id, "rejected by operator in Agent Chat");
        message.success(L("r4.proposal.rejected"));
      }
      await invalidate();
    } catch (error) {
      message.error(userFacingErrorMessage(error, L));
    } finally {
      setBusyId("");
    }
  };

  return (
    <div className="r4-proposal-list">
      <div className="r4-proposal-list-head">
        <strong>{L("r4.proposal.title")}</strong>
        <Text type="secondary">{L("r4.proposal.description")}</Text>
      </div>
      <PagedItems
        items={proposals}
        pageSize={3}
        className="r4-proposal-paged-list"
        pagerClassName="product-list-pager"
        resetKey={`${projectId}:${workSessionId}`}
        getKey={(item) => item.proposal.proposal_id}
        renderItem={(item) => {
        const requirements = item.blocked_reason_key === "assessment.proposal.reason.targetMissing"
          ? []
          : item.requirements;
        const role = item.proposal.agent_profile_id
          ? roleByProfileId.get(item.proposal.agent_profile_id)
          : "";
        return (
        <article className="r4-proposal-card" key={item.proposal.proposal_id}>
          <div className="r4-card-top">
            <div>
              <strong>{item.proposal.title}</strong>
              <Text type="secondary">{item.proposal.objective || L("r3.common.notAvailable")}</Text>
            </div>
            <Space wrap>
              <Tag color="blue">{L(`r4.proposal.intent.${item.proposal.intent}`)}</Tag>
              <Tag color={item.current_availability === "ready" ? "green" : "red"}>
                {item.current_availability === "ready" ? L("r4.perspective.status.available") : L("r4.suggestion.blocked")}
              </Tag>
            </Space>
          </div>
          {item.current_availability !== "ready" ? (
            <Text type="secondary">
              {item.blocked_reason_key ? L(item.blocked_reason_key) : L("r4.quickStart.blocked")}
              {requirements.length ? (
                <span title={requirements.join(", ")}>
                  {` · ${L("r4.quickStart.requirements", {
                    value: requirements.map((value) => runtimeV3RequirementLabel(L, value)).join("、"),
                  })}`}
                </span>
              ) : ""}
            </Text>
          ) : null}
          <div className="r4-proposal-meta">
            {item.proposal.template_id ? (
              <Tag title={item.proposal.template_id}>
                {runtimeV3AssessmentTemplateLabel(L, item.proposal.template_id)}
              </Tag>
            ) : null}
            {item.proposal.agent_profile_id ? (
              <Tag title={item.proposal.agent_profile_id}>
                {role ? runtimeV3RoleLabel(L, role) : L("runtimeV3.profile.unknown")}
              </Tag>
            ) : null}
            <Text type="secondary">{formatTimestamp(item.proposal.created_at)}</Text>
          </div>
          <Space wrap>
            <Button
              type="primary"
              size="small"
              icon={<CheckOutlined />}
              loading={busyId === item.proposal.proposal_id}
              disabled={item.current_availability !== "ready"}
              onClick={() => void decide(item, true)}
            >
              {L("r4.proposal.confirm")}
            </Button>
            <Button
              size="small"
              icon={<CloseOutlined />}
              disabled={Boolean(busyId)}
              onClick={() => void decide(item, false)}
            >
              {L("r4.proposal.reject")}
            </Button>
          </Space>
        </article>
        );
        }}
      />
    </div>
  );
}
