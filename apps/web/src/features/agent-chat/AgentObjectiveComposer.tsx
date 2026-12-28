import { SendOutlined } from "@ant-design/icons";
import { Button, Input } from "antd";

import { useI18n } from "../../i18n";
import { MAX_TASK_OBJECTIVE_CHARS } from "../../product/input-limits";

const { TextArea } = Input;

export function AgentObjectiveComposer({
  objective,
  onObjectiveChange,
  sending,
  onSubmit,
  variant = "standard",
  submitDisabled = false,
}: {
  objective: string;
  onObjectiveChange: (value: string) => void;
  sending: boolean;
  onSubmit: () => void;
  variant?: "standard" | "hero";
  submitDisabled?: boolean;
}) {
  const { L } = useI18n();
  return (
    <div className={`r3-chat-composer g54p-objective-composer${variant === "hero" ? " is-hero" : ""}`}>
      <TextArea
        aria-label={L("r3.agent.inputLabel")}
        value={objective}
        onChange={(event) => onObjectiveChange(event.target.value)}
        placeholder={L("r3.agent.inputPlaceholder")}
        autoSize={{ minRows: variant === "hero" ? 3 : 2, maxRows: 6 }}
        maxLength={MAX_TASK_OBJECTIVE_CHARS}
        onKeyDown={(event) => {
          if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) {
            event.preventDefault();
            onSubmit();
          }
        }}
      />
      <Button
        type="primary"
        size={variant === "hero" ? "large" : "middle"}
        icon={<SendOutlined />}
        loading={sending}
        disabled={!objective.trim() || submitDisabled}
        onClick={onSubmit}
      >
        {L("r3.agent.send")}
      </Button>
    </div>
  );
}
