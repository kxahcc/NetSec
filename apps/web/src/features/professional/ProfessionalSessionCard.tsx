import { Tag, Typography } from "antd";

import { DeleteWorkSessionButton } from "../../components/delete-work-session-button";
import {
  runtimeV3EnvironmentProfileLabel,
  runtimeV3RoleLabel,
  runtimeV3StatusLabel,
  runtimeV3StatusTone,
  runtimeV3ToneColor,
} from "../../components/runtime-v3-format";
import { useI18n } from "../../i18n";
import { formatTimestamp } from "../../product/time-format";
import type { WorkSessionRecord } from "../../types/product-v3";
import { deliveryLabel, presetLabel, sessionTitle } from "./professional-support";

const { Text } = Typography;

export function ProfessionalSessionCard({
  session,
  active,
  onSelect,
  onDeleted,
}: {
  session: WorkSessionRecord;
  active: boolean;
  onSelect: (session: WorkSessionRecord) => void;
  onDeleted?: (workSessionId: string) => void;
}) {
  const { L } = useI18n();
  const title = sessionTitle(session, L);
  const contract = session.delivery_contract;
  return (
    <div className="r3-session-card-shell">
      <button
        type="button"
        className={`r3-professional-session-card${active ? " selected" : ""}`}
        aria-pressed={active}
        onClick={() => onSelect(session)}
      >
        <strong>{title}</strong>
        <span className="r3-professional-session-tags">
          <Tag>{deliveryLabel(L, contract?.verification_mode || "")}</Tag>
          {contract?.preset_id ? <Tag>{presetLabel(L, contract.preset_id)}</Tag> : null}
          {String(session.metadata.agent_role || "") ? (
            <Tag>{runtimeV3RoleLabel(L, String(session.metadata.agent_role))}</Tag>
          ) : null}
          {contract?.environment_profile ? (
            <Tag title={contract.environment_profile}>
              {runtimeV3EnvironmentProfileLabel(L, contract.environment_profile)}
            </Tag>
          ) : null}
        </span>
        <span className="r3-professional-session-meta">
          {session.last_run_status ? (
            <Tag color={runtimeV3ToneColor(runtimeV3StatusTone(session.last_run_status))}>
              {runtimeV3StatusLabel(L, session.last_run_status)}
            </Tag>
          ) : <Tag>{L("r3.professional.notStarted")}</Tag>}
          <Text type="secondary">{formatTimestamp(session.last_run_at || session.updated_at)}</Text>
        </span>
      </button>
      <DeleteWorkSessionButton session={session} title={title} onDeleted={onDeleted} />
    </div>
  );
}
