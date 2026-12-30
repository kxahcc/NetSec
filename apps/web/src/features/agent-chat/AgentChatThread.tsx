import { ArrowRightOutlined, RobotOutlined, UserOutlined } from "@ant-design/icons";
import { Alert, Button, Space, Tag, Typography } from "antd";
import type { ReactNode } from "react";

import { PagedItems } from "../../components/paged-items";
import { ProductLoadingPanel } from "../../components/product-state-panel";
import { ProductRunCard } from "../../components/product-run-card";
import { ResizeHandle, useResizablePanel } from "../../components/resizable-panel";
import {
  runtimeV3StatusLabel,
  runtimeV3StatusTone,
  runtimeV3ToneColor,
} from "../../components/runtime-v3-format";
import { useI18n } from "../../i18n";
import { userFacingErrorMessage } from "../../product/error-message";
import { formatTimestamp } from "../../product/time-format";
import type { ProductRunBrief, WorkSessionView } from "../../types/product-v3";
import type { RuntimeV3RunViewModel } from "../../types/runtime-v3";
import { sessionTitle } from "./agent-chat-support";
import { AgentChatWelcome } from "./AgentChatWelcome";

const { Paragraph, Text } = Typography;

export function AgentChatThread({
  sessionView,
  loading,
  error,
  onRetry,
  runs,
  activeRunId,
  runView,
  latestAgentMessage,
  projectTitle,
  onSelectRun,
  onOpenTasks,
  showWelcome = true,
  children,
}: {
  sessionView?: WorkSessionView;
  loading: boolean;
  error: Error | null;
  onRetry: () => void;
  runs: ProductRunBrief[];
  activeRunId: string;
  runView: RuntimeV3RunViewModel | null;
  latestAgentMessage: string;
  projectTitle?: string;
  onSelectRun: (runId: string) => void;
  onOpenTasks: () => void;
  showWelcome?: boolean;
  children: ReactNode;
}) {
  const { L } = useI18n();
  const resize = useResizablePanel({ minHeight: 480, maxHeight: 1680 });
  return (
    <section
      className="panel r3-agent-thread r3-resizable-panel"
      style={resize.panelStyle}
      aria-label={L("r3.agent.threadTitle")}
    >
      <div className="panel-head">
        <div>
          <p className="eyebrow">{L("r3.agent.threadTitle")}</p>
          <h2>{sessionView ? sessionTitle(sessionView.session, L) : L("r3.agent.emptyThreadTitle")}</h2>
        </div>
        {sessionView?.session.project_id ? (
          <Button size="small" icon={<ArrowRightOutlined />} onClick={onOpenTasks}>
            {L("r3.agent.openTasks")}
          </Button>
        ) : null}
      </div>
      <div className="r3-resizable-panel-body">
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
        {runs.length || showWelcome ? (
          <div className="r3-chat-thread">
            {!runs.length ? (
              projectTitle
                ? <AgentChatWelcome projectTitle={projectTitle} />
                : <AgentChatWelcome />
            ) : (
              <PagedItems
                items={runs}
                pageSize={6}
                className="r3-chat-thread-paged"
                pagerClassName="product-list-pager"
                resetKey={sessionView?.session.work_session_id || ""}
                getKey={(run) => run.run_id}
                renderItem={(run) => (
                  <div className="r3-chat-turn">
                    <div className="r3-chat-user-message">
                      <span className="r3-chat-avatar" aria-hidden><UserOutlined /></span>
                      <div>
                        <Text type="secondary">{formatTimestamp(run.created_at || "")}</Text>
                        <Paragraph>{run.objective || run.title}</Paragraph>
                      </div>
                    </div>
                    <ProductRunCard
                      run={run}
                      selected={run.run_id === activeRunId}
                      onSelect={onSelectRun}
                      compact
                    />
                    {run.run_id === activeRunId && runView ? (
                      <div className="r3-chat-agent-message">
                        <span className="r3-chat-avatar agent" aria-hidden><RobotOutlined /></span>
                        <div>
                          <Space wrap>
                            <Tag color={runtimeV3ToneColor(runtimeV3StatusTone(runView.summary.status))}>
                              {runtimeV3StatusLabel(L, runView.summary.status)}
                            </Tag>
                            <Text type="secondary">
                              {formatTimestamp(runView.observations.slice(-1)[0]?.occurred_at || "")}
                            </Text>
                          </Space>
                          <Paragraph>{latestAgentMessage}</Paragraph>
                        </div>
                      </div>
                    ) : null}
                  </div>
                )}
              />
            )}
          </div>
        ) : null}
      </div>
      {children}
      <ResizeHandle label={L("r3.agent.resizeThread")} {...resize.handleProps} />
    </section>
  );
}
