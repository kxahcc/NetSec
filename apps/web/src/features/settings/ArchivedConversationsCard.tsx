import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { UndoOutlined } from "@ant-design/icons";
import { App as AntdApp, Button, Card, List, Space, Typography } from "antd";

import { api } from "../../api";
import { useI18n } from "../../i18n";
import { projectDisplayTitle } from "../../product/project-presentation";
import { netsecQueryKeys } from "../../product/query-keys";
import type { AgentConversationListResponse, AgentConversationSummary, EngagementSummary } from "../../types";
import { compact } from "../../ui-format";

export function ArchivedConversationsCard() {
  const { L } = useI18n();
  const { message } = AntdApp.useApp();
  const queryClient = useQueryClient();
  const [restoring, setRestoring] = useState<string | null>(null);
  const archivedQuery = useQuery({
    queryKey: ["netsec", "settings", "archived-conversations"],
    queryFn: () => api.agentConversations(true) as Promise<AgentConversationListResponse>,
  });
  // A conversation is archived under the project it belongs to, so the row names that
  // project: the raw engagement id says nothing an operator can recognise.
  const engagementsQuery = useQuery({
    queryKey: netsecQueryKeys.global.engagements,
    queryFn: () => api.listEngagements() as Promise<{ engagements: EngagementSummary[] }>,
  });
  const projectTitles = new Map(
    (engagementsQuery.data?.engagements || []).map((engagement) => [
      engagement.engagement_id,
      projectDisplayTitle(engagement),
    ]),
  );
  const archived = (archivedQuery.data?.conversations || []).filter((conversation) => conversation.archived);

  const refresh = () => {
    void archivedQuery.refetch();
    void queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.conversations, exact: true });
    void queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.missions, exact: true });
  };

  const restore = async (conversation: AgentConversationSummary) => {
    setRestoring(conversation.conversation_id);
    try {
      await api.restoreConversation(conversation.conversation_id, "operator", "restore conversation from settings");
      message.success(L("generated.conversationRestored"));
    } catch {
      message.error(L("generated.restoreConversationFailed"));
    } finally {
      setRestoring(null);
      refresh();
    }
  };

  return (
    <Card size="small" title={L("generated.archivedConversations")}>
      <List
        size="small"
        locale={{ emptyText: L("generated.archivedConversationsEmpty") }}
        dataSource={archived}
        renderItem={(conversation) => (
          <List.Item
            actions={[
              <Button
                key="restore"
                size="small"
                icon={<UndoOutlined />}
                loading={restoring === conversation.conversation_id}
                onClick={() => void restore(conversation)}
              >
                {L("generated.restoreConversation")}
              </Button>,
            ]}
          >
            <Space orientation="vertical" size={0}>
              <Typography.Text strong>{compact(conversation.title || conversation.conversation_id, 56)}</Typography.Text>
              <Typography.Text type="secondary">
                {projectTitles.get(conversation.engagement_id) || conversation.engagement_id}
              </Typography.Text>
            </Space>
          </List.Item>
        )}
      />
    </Card>
  );
}
