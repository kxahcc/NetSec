import {
  BranchesOutlined,
  DeleteFilled,
  DeleteOutlined,
  EditOutlined,
  MessageOutlined,
  MoreOutlined,
  PlusOutlined,
} from "@ant-design/icons";
import { App as AntdApp, Button, Dropdown, Input, Space, Tooltip, Typography } from "antd";
import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";

import { useI18n } from "../../i18n";
import type { AgentConversationSummary, EngagementSummary } from "../../types";
import { api } from "../../api";
import {
  CONVERSATION_STORAGE_KEY,
  RUNTIME_SESSION_STORAGE_KEY,
  STORAGE_KEY,
} from "../../app-support";
import { compact } from "../../ui-format";
import { conversationProductTitle } from "../../product/mission-presentation";
import { projectDisplayTitle } from "../../product/project-presentation";
import { netsecQueryKeys } from "../../product/query-keys";
import { STAGE_SEPARATOR, splitStageTitle } from "../../product/stage-labels";

function sidebarRank(conversation: AgentConversationSummary): number {
  if (conversation.is_branch) return 2;
  return conversation.mission_type === "host_pentest" ? 1 : 0;
}

export function ConversationSidebar({
  locale,
  executionReady,
  conversations,
  activeConversationId,
  onCreate,
  onSelect,
  onArchive,
  onDelete,
  onRenamed,
}: {
  locale: "zh-CN" | "en-US";
  executionReady: boolean;
  conversations: AgentConversationSummary[];
  activeConversationId: string;
  onCreate: () => void;
  onSelect: (conversation: AgentConversationSummary) => void;
  onArchive: (conversation: AgentConversationSummary) => void;
  onDelete: (conversation: AgentConversationSummary) => void;
  onRenamed: () => void;
}) {
  const { modal } = AntdApp.useApp();
  const { L } = useI18n();
  const [searchText, setSearchText] = useState("");
  const [showAll, setShowAll] = useState(false);
  const storedConversationId =
    typeof window === "undefined"
      ? ""
      : window.localStorage.getItem(RUNTIME_SESSION_STORAGE_KEY) ||
        window.localStorage.getItem(CONVERSATION_STORAGE_KEY) ||
        "";
  const storedEngagementId =
    typeof window === "undefined" ? "" : window.localStorage.getItem(STORAGE_KEY) || "";
  const activeConversation =
    conversations.find(
      (conversation) =>
        conversation.conversation_id === (activeConversationId || storedConversationId),
    ) ||
    conversations.find(
      (conversation) =>
        Boolean(storedEngagementId) && conversation.engagement_id === storedEngagementId,
    );
  const effectiveActiveConversationId =
    activeConversation?.conversation_id || activeConversationId || storedConversationId;
  const { data: activeProjectConversations } = useQuery({
    queryKey: netsecQueryKeys.engagement.conversations(activeConversation?.engagement_id || "none"),
    queryFn: () =>
      api.engagementAgentConversations(activeConversation?.engagement_id || "") as Promise<{
        conversations: AgentConversationSummary[];
      }>,
    enabled: Boolean(activeConversation?.engagement_id),
    staleTime: 5_000,
  });
  const catalogConversations = useMemo(() => {
    const byConversation = new Map(
      conversations.map((conversation) => [conversation.conversation_id, conversation]),
    );
    for (const conversation of activeProjectConversations?.conversations || []) {
      byConversation.set(conversation.conversation_id, conversation);
    }
    return [...byConversation.values()];
  }, [activeProjectConversations, conversations]);
  const branchOrdinalById = useMemo(() => buildBranchOrdinals(catalogConversations), [catalogConversations]);
  const { data: engagementsData } = useQuery({
    queryKey: netsecQueryKeys.global.engagements,
    queryFn: () => api.listEngagements() as Promise<{ engagements?: EngagementSummary[] }>,
    staleTime: 30_000,
  });
  const projectTitleById = useMemo(() => {
    const map = new Map<string, string>();
    for (const engagement of engagementsData?.engagements || []) {
      map.set(engagement.engagement_id, projectDisplayTitle(engagement));
    }
    return map;
  }, [engagementsData]);
  const filteredConversations = useMemo(() => {
    const query = searchText.trim().toLowerCase();
    const sorted = [...catalogConversations].sort(
      (left, right) =>
        sidebarRank(left) - sidebarRank(right) ||
        new Date(right.updated_at).getTime() - new Date(left.updated_at).getTime() ||
        left.conversation_id.localeCompare(right.conversation_id),
    );
    if (!query) return sorted;
    return sorted.filter((conversation) => {
      const title = conversationProductTitle(
        conversation,
        L,
        branchOrdinalById.get(conversation.conversation_id) || 1,
      );
      return (
        title.toLowerCase().includes(query) ||
        (projectTitleById.get(conversation.engagement_id) || "").toLowerCase().includes(query) ||
        conversation.summary.toLowerCase().includes(query) ||
        conversation.conversation_id.toLowerCase().includes(query)
      );
    });
  }, [L, branchOrdinalById, catalogConversations, projectTitleById, searchText]);
  const visibleConversations = useMemo(() => {
    if (showAll || searchText.trim()) return filteredConversations;
    const recent = filteredConversations.slice(0, 24);
    const active = filteredConversations.find(
      (conversation) => conversation.conversation_id === effectiveActiveConversationId,
    );
    // A two-stage engagement owns at least a Recon conversation and a Host
    // conversation.  Recency alone can push the sibling conversation out of
    // the default window while its project is open, making the second stage
    // look absent even though it exists.  Keep the active project's small
    // conversation set in front of the global recent window.
    const activeEngagementId = active?.engagement_id || storedEngagementId;
    const activeProject = filteredConversations
      .filter(
        (conversation) =>
          Boolean(activeEngagementId) && conversation.engagement_id === activeEngagementId,
      )
      .slice(0, 8);
    if (!activeProject.length) return recent;
    const byConversation = new Map<string, AgentConversationSummary>();
    for (const conversation of [...activeProject, ...recent, ...(active ? [active] : [])]) {
      byConversation.set(conversation.conversation_id, conversation);
    }
    return [...byConversation.values()];
  }, [
    effectiveActiveConversationId,
    filteredConversations,
    searchText,
    showAll,
    storedEngagementId,
  ]);
  const groupedConversations = useMemo(() => {
    const groups = new Map<string, AgentConversationSummary[]>();
    for (const conversation of visibleConversations) {
      const key = conversation.engagement_id || "unassigned";
      const group = groups.get(key) || [];
      group.push(conversation);
      groups.set(key, group);
    }
    return [...groups.entries()];
  }, [visibleConversations]);

  const runConversationAction = (conversation: AgentConversationSummary, key: string) => {
    if (key === "rename") {
      modal.confirm({
        title: L("generated.renameConversation"),
        content: (() => {
          const full = conversationProductTitle(
            conversation,
            L,
            branchOrdinalById.get(conversation.conversation_id) || 1,
          );
          const { prefix, rest } = splitStageTitle(full);
          return (
            <>
              <Typography.Paragraph type="secondary" style={{ marginBottom: 8 }}>
                {L("generated.renamePrefixLocked")}
              </Typography.Paragraph>
              <Space.Compact style={{ width: "100%" }}>
                <Input disabled value={prefix ? `${prefix} ·` : ""} style={{ width: prefix ? 92 : 0 }} />
                <Input defaultValue={rest} maxLength={200} id="conversation-rename-input" />
              </Space.Compact>
            </>
          );
        })(),
        okText: L("generated.confirmAction"),
        cancelText: L("common.cancel"),
        onOk: async () => {
          const input = document.getElementById("conversation-rename-input") as HTMLInputElement | null;
          const rest = input?.value?.trim();
          if (!rest) return;
          const full = conversationProductTitle(
            conversation,
            L,
            branchOrdinalById.get(conversation.conversation_id) || 1,
          );
          const { prefix } = splitStageTitle(full);
          const nextTitle = prefix ? `${prefix}${STAGE_SEPARATOR}${rest}` : rest;
          await api.renameConversation(conversation.conversation_id, nextTitle);
          onRenamed();
        },
      });
      return;
    }
    if (key === "archive") {
      modal.confirm({
        title: L("generated.archiveThisConversation"),
        content: L("generated.theConversationWillBeHiddenFromTheSidebarItsTestEvidenceAnd"),
        okText: L("generated.archive"),
        cancelText: L("generated.cancel.68f563da"),
        okButtonProps: { danger: true },
        onOk: () => onArchive(conversation),
      });
      return;
    }
    if (key === "delete") {
      modal.confirm({
        title: L("generated.deleteThisConversation"),
        content: L("generated.deleteConversationWarning"),
        okText: L("generated.delete"),
        cancelText: L("generated.cancel.68f563da"),
        okButtonProps: { danger: true },
        onOk: () => onDelete(conversation),
      });
    }
  };

  return (
    <section className="sidebar-conversations" aria-label={L("generated.agentConversations")}>
      <div className="sidebar-section-heading">
        <span>{L("generated.conversations")}</span>
        <small>{searchText.trim() ? `${filteredConversations.length}/${catalogConversations.length}` : catalogConversations.length}</small>
      </div>
      <Input.Search
        allowClear
        value={searchText}
        onChange={(event) => setSearchText(event.target.value)}
        placeholder={L("ui.searchConversations")}
        aria-label={L("ui.searchConversations")}
        className="sidebar-conversation-search"
      />
      {catalogConversations.length ? (
        <>
          <div className="product-conversations">
            <Button className="conversation-create" type="text" icon={<PlusOutlined />} onClick={onCreate} block>
              {L("generated.newConversation")}
            </Button>
            {groupedConversations.map(([groupId, conversations]) => (
              <div className="conversation-group" key={groupId}>
                <div className="conversation-group-title">
                  {projectTitleById.get(groupId) ||
                    (groupId === "unassigned" ? L("generated.conversations") : L("generated.stage1"))}
                </div>
                {conversations.map((conversation) => {
                  const title = conversationProductTitle(
                    conversation,
                    L,
                    branchOrdinalById.get(conversation.conversation_id) || 1,
                  );
                  const active = conversation.conversation_id === effectiveActiveConversationId;
                  return (
                    <div className={`conversation-row ${active ? "active" : ""}`} key={conversation.conversation_id}>
                      <button
                        type="button"
                        className="conversation-main"
                        onClick={() => onSelect(conversation)}
                        aria-current={active ? "page" : undefined}
                      >
                        <span className="conversation-kind">
                          {conversation.is_branch ? <BranchesOutlined /> : <MessageOutlined />}
                        </span>
                        <Tooltip title={title} placement="right">
                          <span className="conversation-sidebar-label">
                            <span className="conversation-sidebar-title">
                              <span>{compact(title, 42)}</span>
                              {conversation.pending_action_count > 0 ? (
                                <i className="conversation-attention-dot" aria-label={L("generated.needsReview")} />
                              ) : null}
                            </span>
                            <small>
                              {conversationPhaseLabel(conversation, L, executionReady)}
                              {conversation.pending_action_count ? ` - ${L("generated.needsReview")}` : ""}
                            </small>
                          </span>
                        </Tooltip>
                      </button>
                      <Dropdown
                        trigger={["click"]}
                        menu={{
                          items: [
                            { key: "rename", icon: <EditOutlined />, label: L("generated.renameConversation") },
                            { key: "archive", icon: <DeleteOutlined />, danger: true, label: L("generated.archiveConversation") },
                            { key: "delete", icon: <DeleteFilled />, danger: true, label: L("generated.deleteConversation") },
                          ],
                          onClick: ({ key }) => runConversationAction(conversation, key),
                        }}
                      >
                        <Button type="text" size="small" icon={<MoreOutlined />} aria-label={L("ui.actions")} />
                      </Dropdown>
                    </div>
                  );
                })}
              </div>
            ))}
          </div>
          {!searchText.trim() && !showAll && filteredConversations.length > visibleConversations.length ? (
            <Button type="link" block onClick={() => setShowAll(true)}>
              {L("common.loadMore")}
            </Button>
          ) : null}
        </>
      ) : (
        <div className="sidebar-conversation-empty">
          <p>{L("generated.createAConversationAndEnterAnAuthorizedTargetToBegin")}</p>
          <Button type="text" icon={<PlusOutlined />} onClick={onCreate} block>
            {L("generated.newConversation")}
          </Button>
        </div>
      )}
    </section>
  );
}

function buildBranchOrdinals(conversations: AgentConversationSummary[]): Map<string, number> {
  const groups = new Map<string, AgentConversationSummary[]>();
  conversations
    .filter((conversation) => conversation.is_branch)
    .forEach((conversation) => {
      const groupKey = `${conversation.engagement_id}:${conversation.source_session_id || "root"}`;
      const group = groups.get(groupKey) || [];
      group.push(conversation);
      groups.set(groupKey, group);
    });
  const ordinals = new Map<string, number>();
  groups.forEach((group) => {
    group
      .sort((left, right) => new Date(left.created_at).getTime() - new Date(right.created_at).getTime())
      .forEach((conversation, index) => ordinals.set(conversation.conversation_id, index + 1));
  });
  return ordinals;
}

function conversationPhaseLabel(
  conversation: AgentConversationSummary,
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
  executionReady: boolean,
): string {
  if (conversation.status === "completed") return L("generated.completed");
  if (conversation.status === "budget_exhausted") return L("generated.budgetExhausted");
  if (conversation.status === "failed") return L("generated.failed");
  if (conversation.status === "cancelled" || conversation.status === "canceled") {
    return L("generated.cancelled");
  }
  if (conversation.status === "waiting_user") return L("generated.needsReview");
  if (conversation.status === "paused") return L("generated.paused");
  if (!executionReady && !["completed", "budget_exhausted", "failed", "cancelled"].includes(conversation.status)) {
    return L("cockpit.waitingForModel");
  }
  if (
    (conversation.mission_type === "host_pentest" || Boolean(conversation.host_run_id)) &&
    conversation.status === "running"
  ) {
    return L("generated.hostPentestRunning");
  }
  const normalized = String(conversation.current_phase || "").toLowerCase();
  if (normalized.includes("host")) return L("generated.host");
  if (normalized.includes("handoff")) return L("generated.handoff");
  if (normalized.includes("web") || normalized.includes("asset") || normalized.includes("scope")) {
    return L("generated.assetsWeb");
  }
  if (normalized.includes("report")) {
    if (conversation.report_ready) return L("generated.report");
    if (conversation.status === "waiting_user") return L("generated.needsReview");
    if (conversation.status === "paused") return L("generated.paused.55c26b97");
    if (conversation.status === "failed") return L("generated.failed");
    if (conversation.status === "budget_exhausted") return L("generated.budgetExhausted");
    return L("generated.running");
  }
  return L("generated.planning.69c112f8");
}
