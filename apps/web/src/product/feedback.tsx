import { App } from "antd";
import { useCallback } from "react";

import { useI18n } from "../i18n";

export type ActionFeedback = {
  loading: (message?: string) => () => void;
  success: (message?: string) => void;
  error: (message: string) => void;
  info: (message: string) => void;
};

export function useActionFeedback(): ActionFeedback {
  const { locale } = useI18n();
  const { message, notification } = App.useApp();
  const L = useCallback((zh: string, en: string) => (locale === "zh-CN" ? zh : en), [locale]);

  return {
    loading(text) {
      const key = `action-${Date.now()}-${Math.random().toString(16).slice(2)}`;
      message.open({
        key,
        type: "loading",
        content: text || L("正在执行…", "Running…"),
        duration: 0,
      });
      return () => message.destroy(key);
    },
    success(text) {
      message.success(text || L("操作已完成", "Action completed"));
    },
    error(text) {
      notification.error({
        message: L("操作失败", "Action failed"),
        description: text,
        placement: "topRight",
      });
    },
    info(text) {
      message.info(text);
    },
  };
}
