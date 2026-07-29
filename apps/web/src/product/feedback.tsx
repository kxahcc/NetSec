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
      const close = message.loading(text || L("generated.running.23d89daa"), 0);
      return () => close();
    },
    success(text) {
      message.success(text || L("generated.actionCompleted"));
    },
    error(text) {
      notification.error({
        key: "netsec-action-error",
        title: L("generated.actionFailed"),
        description: text,
        placement: "topRight",
        duration: 0,
      });
    },
    info(text) {
      message.info(text);
    },
  };
}
