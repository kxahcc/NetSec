import { Tag, Typography } from "antd";

import { DeleteWorkSessionButton } from "../../components/delete-work-session-button";
import { useI18n } from "../../i18n";
import { formatTimestamp } from "../../product/time-format";
import type { WorkSessionRecord } from "../../types/product-v3";
import { sessionTitle } from "./agent-chat-support";

const { Text } = Typography;

export function AgentChatSessionCard({
  session,
  projectTitle,
  statusText,
  statusColor,
  selected,
  onSelect,
  onDeleted,
}: {
  session: WorkSessionRecord;
  projectTitle: string;
  statusText?: string;
  statusColor?: string;
  selected: boolean;
  onSelect: (session: WorkSessionRecord) => void;
  onDeleted?: (workSessionId: string) => void;
}) {
  const { L } = useI18n();
  const title = sessionTitle(session, L);
  return (
    <div className="r3-session-card-shell">
      <button
        type="button"
        className={`r3-session-card${selected ? " selected" : ""}`}
        aria-pressed={selected}
        onClick={() => onSelect(session)}
      >
        <span className="r3-session-project">
          {projectTitle || L("r3.agent.unboundGroup")}
        </span>
        <strong>{title}</strong>
        <div className="r3-agent-session-meta">
          {statusText ? (
            <Tag color={statusColor}>{statusText}</Tag>
          ) : <Tag>{L("r3.agent.notStarted")}</Tag>}
          <Text type="secondary">{formatTimestamp(session.last_run_at || session.updated_at)}</Text>
        </div>
      </button>
      <DeleteWorkSessionButton session={session} title={title} onDeleted={onDeleted} />
    </div>
  );
}
