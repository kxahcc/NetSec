import {
  BranchesOutlined,
  DeleteOutlined,
  MessageOutlined,
  PlusOutlined,
} from "@ant-design/icons";
import { Conversations } from "@ant-design/x";
import { App as AntdApp } from "antd";

import type { AgentConversationSummary } from "../../types";
import { compact } from "../../ui-format";
import { conversationProductTitle } from "../../product/mission-presentation";

export function ConversationSidebar({
  locale,
  conversations,
  activeConversationId,
  onCreate,
  onSelect,
  onArchive,
}: {
  locale: "zh-CN" | "en-US";
  conversations: AgentConversationSummary[];
  activeConversationId: string;
  onCreate: () => void;
  onSelect: (conversation: AgentConversationSummary) => void;
  onArchive: (conversation: AgentConversationSummary) => void;
}) {
  const { modal } = AntdApp.useApp();
  const L = (zh: string, en: string) => (locale === "zh-CN" ? zh : en);
  const byId = new Map(conversations.map((conversation) => [conversation.conversation_id, conversation]));
  const branchOrdinalById = buildBranchOrdinals(conversations);
  const items = conversations.map((conversation) => ({
    key: conversation.conversation_id,
    group: conversation.mission_type === "host_pentest" ? "host" : conversation.is_branch ? "branches" : "recent",
    icon: conversation.is_branch ? <BranchesOutlined /> : <MessageOutlined />,
    label: (
      <span className="conversation-sidebar-label">
        <span className="conversation-sidebar-title">
          <span>{compact(conversationProductTitle(conversation, L, branchOrdinalById.get(conversation.conversation_id) || 1), 42)}</span>
          {conversation.pending_action_count > 0 ? (
            <i className="conversation-attention-dot" aria-label={L("等待确认", "Needs review")} />
          ) : null}
        </span>
        <small>
          {conversationPhaseLabel(conversation.current_phase, L)}
          {conversation.pending_action_count ? ` · ${L("等待确认", "Needs review")}` : ""}
        </small>
      </span>
    ),
  }));

  return (
    <section className="sidebar-conversations" aria-label={L("Agent 会话", "Agent conversations")}>
      <div className="sidebar-section-heading">
        <span>{L("会话", "Conversations")}</span>
        <small>{conversations.length}</small>
      </div>
      <Conversations
        className="product-conversations"
        items={items}
        activeKey={activeConversationId || undefined}
        creation={{
          icon: <PlusOutlined />,
          label: L("新建会话", "New conversation"),
          onClick: onCreate,
        }}
        groupable={{
          collapsible: true,
          defaultExpandedKeys: ["recent", "host", "branches"],
          label: (group) =>
            group === "host"
              ? L("Host 任务", "Host missions")
              : group === "branches"
                ? L("分支会话", "Branches")
                : L("Stage 1", "Stage 1"),
        }}
        onActiveChange={(key) => {
          const conversation = byId.get(String(key));
          if (conversation) onSelect(conversation);
        }}
        menu={(item) => ({
          items: [
            {
              key: "archive",
              icon: <DeleteOutlined />,
              danger: true,
              label: L("归档会话", "Archive conversation"),
            },
          ],
          onClick: ({ key, domEvent }) => {
            domEvent.stopPropagation();
            if (key !== "archive") return;
            const conversation = byId.get(String(item.key));
            if (!conversation) return;
            modal.confirm({
              title: L("归档这个会话？", "Archive this conversation?"),
              content: L(
                "会话将从左侧列表隐藏，但授权项目、任务、证据和审计记录不会删除。",
                "The conversation will be hidden from the sidebar; its test, evidence and audit history will remain.",
              ),
              okText: L("归档", "Archive"),
              cancelText: L("取消", "Cancel"),
              okButtonProps: { danger: true },
              onOk: () => onArchive(conversation),
            });
          },
        })}
      />
      {!conversations.length ? (
        <p className="sidebar-conversation-empty">{L("新建会话后输入授权目标即可开始。", "Create a conversation and enter an authorized target to begin.")}</p>
      ) : null}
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

function conversationPhaseLabel(phase: string, L: (zh: string, en: string) => string): string {
  const normalized = String(phase || "").toLowerCase();
  if (normalized.includes("host")) return L("Host 深测", "Host");
  if (normalized.includes("handoff")) return L("目标交接", "Handoff");
  if (normalized.includes("web") || normalized.includes("asset") || normalized.includes("scope")) {
    return L("资产与 Web", "Assets & Web");
  }
  if (normalized.includes("report")) return L("报告", "Report");
  return L("规划执行", "Planning");
}
