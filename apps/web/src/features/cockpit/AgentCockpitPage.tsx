import type { ComponentProps } from "react";
import XProvider from "@ant-design/x/es/x-provider";
import xEnUS from "@ant-design/x/es/locale/en_US";
import xZhCN from "@ant-design/x/es/locale/zh_CN";

import { AgentConversationConsole } from "../../components/agent-conversation-console";
import { RuntimeV3RunsPanel } from "../../components/runtime-v3-runs-panel";
import { useI18n } from "../../i18n";

type AgentConversationConsoleProps = ComponentProps<typeof AgentConversationConsole>;

export function AgentCockpitPage(props: AgentConversationConsoleProps) {
  const { locale } = useI18n();
  return (
    <XProvider locale={locale === "zh-CN" ? xZhCN : xEnUS}>
      <AgentConversationConsole {...props} />
      <RuntimeV3RunsPanel engagementId={props.currentEngagementId} />
    </XProvider>
  );
}
