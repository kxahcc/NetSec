import type { ComponentProps } from "react";
import XProvider from "@ant-design/x/es/x-provider";
import xEnUS from "@ant-design/x/es/locale/en_US";
import xZhCN from "@ant-design/x/es/locale/zh_CN";

import { AgentConversationConsole } from "../../components/agent-conversation-console";
import {
  RuntimeV3RunPanel,
  runtimeV3RunIdForTask,
} from "../../components/runtime-v3-run-panel";
import { useI18n } from "../../i18n";

type AgentConversationConsoleProps = ComponentProps<typeof AgentConversationConsole>;

export function AgentCockpitPage(props: AgentConversationConsoleProps) {
  const { locale } = useI18n();
  const runtimeV3RunId = runtimeV3RunIdForTask(props.selectedRuntimeTask);
  return (
    <XProvider locale={locale === "zh-CN" ? xZhCN : xEnUS}>
      <AgentConversationConsole {...props} />
      <RuntimeV3RunPanel runId={runtimeV3RunId} />
    </XProvider>
  );
}
