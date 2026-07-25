import type { ComponentProps } from "react";

import { AgentConversationConsole } from "../../components/agent-conversation-console";

type AgentConversationConsoleProps = ComponentProps<typeof AgentConversationConsole>;

export function AgentCockpitPage(props: AgentConversationConsoleProps) {
  return <AgentConversationConsole {...props} />;
}
