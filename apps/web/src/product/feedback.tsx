import { App } from "antd";
import { useRef } from "react";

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
  const loadingCountRef = useRef(0);

  return {
    loading(text) {
      const key = "netsec-action-progress";
      loadingCountRef.current += 1;
      void message.open({
        key,
        type: "loading",
        content: text || L("generated.running.23d89daa"),
        duration: 0,
      });
      let released = false;
      return () => {
        if (released) return;
        released = true;
        loadingCountRef.current = Math.max(0, loadingCountRef.current - 1);
        if (loadingCountRef.current === 0) {
          message.destroy(key);
        }
      };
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
