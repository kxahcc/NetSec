import { App } from "antd";

import { useI18n } from "../i18n";

export type ActionFeedback = {
  loading: (message?: string) => () => void;
  success: (message?: string) => void;
  error: (message: string) => void;
  info: (message: string) => void;
};

export function useActionFeedback(): ActionFeedback {
  const { L } = useI18n();
  const { message, notification } = App.useApp();

  return {
    loading(text) {
      const key = `action-${Date.now()}-${Math.random().toString(16).slice(2)}`;
      message.open({
        key,
        type: "loading",
        content: text || L("generated.running.23d89daa"),
        duration: 0,
      });
      return () => message.destroy(key);
    },
    success(text) {
      message.success(text || L("generated.actionCompleted"));
    },
    error(text) {
      notification.error({
        title: L("generated.actionFailed"),
        description: text,
        placement: "topRight",
      });
    },
    info(text) {
      message.info(text);
    },
  };
}
