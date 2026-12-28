import { Alert, Button, Empty, Tag, Typography } from "antd";

import { PagedItems } from "../../components/paged-items";
import { ProductLoadingPanel } from "../../components/product-state-panel";
import {
  runtimeV3EnvironmentProfileLabel,
  runtimeV3RoleLabel,
  runtimeV3StatusLabel,
  runtimeV3StatusTone,
  runtimeV3ToneColor,
} from "../../components/runtime-v3-format";
import { useI18n } from "../../i18n";
import { userFacingErrorMessage } from "../../product/error-message";
import { formatTimestamp } from "../../product/time-format";
import type { WorkSessionRecord } from "../../types/product-v3";
import { deliveryLabel, presetLabel, sessionTitle } from "./professional-support";

const { Text } = Typography;

export function ProfessionalSessionList({
  sessions,
  activeSessionId,
  loading,
  error,
  onRetry,
  onSelect,
}: {
  sessions: WorkSessionRecord[];
  activeSessionId: string;
  loading: boolean;
  error: Error | null;
  onRetry: () => void;
  onSelect: (session: WorkSessionRecord) => void;
}) {
  const { L } = useI18n();
  return (
    <section className="panel r3-professional-sessions" aria-label={L("r3.professional.sessionsTitle")}>
      <div className="panel-head">
        <div>
          <p className="eyebrow">{L("r3.professional.sessionsTitle")}</p>
          <h2>{L("r3.professional.sessionsTitle")}</h2>
        </div>
      </div>
      {loading ? <ProductLoadingPanel label={L("r3.state.loadingTitle")} /> : null}
      {error ? (
        <Alert
          type="error"
          showIcon
          title={L("r3.state.failedTitle")}
          description={userFacingErrorMessage(error, L)}
          action={<Button size="small" onClick={onRetry}>{L("r3.common.retry")}</Button>}
        />
      ) : null}
      {sessions.length ? (
        <PagedItems
          items={sessions}
          pageSize={5}
          className="r3-professional-session-list"
          pagerClassName="product-list-pager"
          resetKey={sessions[0]?.project_id || ""}
          getKey={(session) => session.work_session_id}
          renderItem={(session) => {
            const contract = session.delivery_contract;
            return (
              <button
                type="button"
                key={session.work_session_id}
                className={`r3-professional-session-card${session.work_session_id === activeSessionId ? " selected" : ""}`}
                aria-pressed={session.work_session_id === activeSessionId}
                onClick={() => onSelect(session)}
              >
                <strong>{sessionTitle(session, L)}</strong>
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
            );
          }}
        />
      ) : !loading && !error ? (
        <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={L("r3.professional.noSessions")} />
      ) : null}
    </section>
  );
}
