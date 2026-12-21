import { CheckOutlined, CloseOutlined, ReloadOutlined } from "@ant-design/icons";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { App, Button, Empty, Input, Modal, Segmented, Space, Table, Tag, Tooltip } from "antd";
import { useMemo, useState } from "react";

import { api } from "../../api";
import { useI18n } from "../../i18n";
import { userFacingErrorMessage } from "../../product/error-message";
import { netsecQueryKeys } from "../../product/query-keys";
import type {
  KnowledgeGraphCandidateListResponse,
  KnowledgeGraphCandidateRecord,
  KnowledgeGraphCandidateReviewResponse,
  KnowledgeGraphCandidateStatus,
} from "../../types";
import { knowledgeRelationLabel, knowledgeValidationLabel } from "./knowledge-labels";

type ReviewDecision = "confirmed" | "rejected";

export function KnowledgeGraphCandidateReview({ sourceId }: { sourceId?: string }) {
  const { t } = useI18n();
  const { message } = App.useApp();
  const queryClient = useQueryClient();
  const [status, setStatus] = useState<"" | KnowledgeGraphCandidateStatus>("candidate");
  const [reviewTarget, setReviewTarget] = useState<KnowledgeGraphCandidateRecord | null>(null);
  const [decision, setDecision] = useState<ReviewDecision>("confirmed");
  const [reason, setReason] = useState("");
  const candidatesQuery = useQuery({
    queryKey: netsecQueryKeys.global.knowledgeGraphCandidates(sourceId || "", status),
    queryFn: () =>
      api.knowledgeGraphCandidates(sourceId, status || undefined) as Promise<KnowledgeGraphCandidateListResponse>,
  });
  const reviewMutation = useMutation({
    mutationFn: ({ candidateId, nextStatus, reviewReason }: { candidateId: string; nextStatus: ReviewDecision; reviewReason: string }) =>
      api.reviewKnowledgeGraphCandidate(candidateId, {
        actor_id: "operator",
        status: nextStatus,
        reason: reviewReason,
      }) as Promise<KnowledgeGraphCandidateReviewResponse>,
    onSuccess: async () => {
      setReviewTarget(null);
      setReason("");
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["netsec", "global", "knowledge", "graph-candidates"] }),
        queryClient.invalidateQueries({ queryKey: ["netsec", "global", "knowledge", "graph"] }),
        queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.knowledgeIndexRuns }),
      ]);
      void message.success(t("knowledge.graphCandidates.reviewSaved"));
    },
    onError: (error) => void message.error(userFacingErrorMessage(error, t, t("knowledge.graphCandidates.reviewFailed"))),
  });
  const columns = useMemo(
    () => [
      {
        title: t("knowledge.graphCandidates.proposal"),
        key: "proposal",
        render: (_: unknown, item: KnowledgeGraphCandidateRecord) => (
          <div className="knowledge-graph-candidate-summary">
            <Space size={6} wrap>
              <strong>{candidateTitle(item, t)}</strong>
              <Tag>{t(`knowledge.graphCandidates.kind.${item.candidate_kind}`)}</Tag>
            </Space>
            <span>{candidateSubtitle(item, t)}</span>
          </div>
        ),
      },
      {
        title: t("knowledge.graphCandidates.source"),
        key: "source",
        width: 220,
        render: (_: unknown, item: KnowledgeGraphCandidateRecord) => (
          <div className="knowledge-graph-candidate-source">
            <span>{item.source_id}@{item.version}</span>
            <small>{item.chunk_id}</small>
          </div>
        ),
      },
      {
        title: t("knowledge.graphCandidates.confidence"),
        dataIndex: "confidence",
        width: 110,
        render: (value: number) => `${Math.round(value * 100)}%`,
      },
      {
        title: t("knowledge.graphCandidates.status"),
        dataIndex: "status",
        width: 116,
        render: (value: KnowledgeGraphCandidateStatus) => (
          <Tag color={value === "confirmed" ? "green" : value === "rejected" ? "red" : "gold"}>
            {t(`knowledge.graphCandidates.status.${value}`)}
          </Tag>
        ),
      },
      {
        title: t("knowledge.graphCandidates.actions"),
        key: "actions",
        fixed: "right" as const,
        width: 104,
        render: (_: unknown, item: KnowledgeGraphCandidateRecord) => (
          <Space size={2}>
            <Tooltip title={t("knowledge.graphCandidates.confirm")}>
              <Button
                type="text"
                icon={<CheckOutlined />}
                disabled={item.status === "confirmed" || item.validation_errors.some((error) => !error.includes("_not_confirmed:"))}
                onClick={() => openReview(item, "confirmed")}
              />
            </Tooltip>
            <Tooltip title={t("knowledge.graphCandidates.reject")}>
              <Button
                type="text"
                danger
                icon={<CloseOutlined />}
                disabled={item.status === "rejected"}
                onClick={() => openReview(item, "rejected")}
              />
            </Tooltip>
          </Space>
        ),
      },
    ],
    [t],
  );

  function openReview(item: KnowledgeGraphCandidateRecord, nextDecision: ReviewDecision) {
    setReviewTarget(item);
    setDecision(nextDecision);
    setReason("");
  }

  return (
    <div className="knowledge-graph-candidates">
      <div className="knowledge-graph-candidate-toolbar">
        <Segmented
          value={status || "all"}
          onChange={(value) => setStatus(value === "all" ? "" : value as KnowledgeGraphCandidateStatus)}
          options={[
            { label: t("knowledge.graphCandidates.pending"), value: "candidate" },
            { label: t("knowledge.graphCandidates.confirmed"), value: "confirmed" },
            { label: t("knowledge.graphCandidates.rejected"), value: "rejected" },
            { label: t("knowledge.graphCandidates.all"), value: "all" },
          ]}
        />
        <Button icon={<ReloadOutlined />} loading={candidatesQuery.isFetching} onClick={() => void candidatesQuery.refetch()}>
          {t("common.refresh")}
        </Button>
      </div>
      <Table<KnowledgeGraphCandidateRecord>
        rowKey="candidate_id"
        loading={candidatesQuery.isLoading}
        dataSource={candidatesQuery.data?.candidates || []}
        columns={columns}
        pagination={{ pageSize: 10, hideOnSinglePage: true }}
        scroll={{ x: 920 }}
        locale={{ emptyText: <Empty description={t("knowledge.graphCandidates.empty")} /> }}
      />
      <Modal
        open={Boolean(reviewTarget)}
        title={decision === "confirmed" ? t("knowledge.graphCandidates.confirmTitle") : t("knowledge.graphCandidates.rejectTitle")}
        okText={decision === "confirmed" ? t("knowledge.graphCandidates.confirm") : t("knowledge.graphCandidates.reject")}
        okButtonProps={{ danger: decision === "rejected", disabled: !reason.trim() }}
        confirmLoading={reviewMutation.isPending}
        onCancel={() => setReviewTarget(null)}
        onOk={() => {
          if (!reviewTarget || !reason.trim()) return;
          reviewMutation.mutate({ candidateId: reviewTarget.candidate_id, nextStatus: decision, reviewReason: reason.trim() });
        }}
      >
        <p>{reviewTarget ? candidateTitle(reviewTarget, t) : ""}</p>
        <Input.TextArea
          value={reason}
          rows={4}
          maxLength={500}
          showCount
          placeholder={t("knowledge.graphCandidates.reviewReason")}
          onChange={(event) => setReason(event.target.value)}
        />
      </Modal>
    </div>
  );
}

function candidateTitle(item: KnowledgeGraphCandidateRecord, t: (key: string, params?: Record<string, string | number | boolean>) => string): string {
  if (item.candidate_kind === "entity") return String(item.payload.name || item.payload.entity_id || item.candidate_id);
  const subject = String(item.payload.subject_key || item.payload.subject_entity_id || "-");
  const object = String(item.payload.object_key || item.payload.object_entity_id || "-");
  return `${subject} ${knowledgeRelationLabel(String(item.payload.predicate || "related_to"), t)} ${object}`;
}

function candidateSubtitle(item: KnowledgeGraphCandidateRecord, t: (key: string, params?: Record<string, string | number | boolean>) => string): string {
  const span = String(item.payload.span_text || "");
  if (span) return span;
  if (item.validation_errors.length) return item.validation_errors.map((error) => knowledgeValidationLabel(error, t)).join("；");
  return item.model;
}
