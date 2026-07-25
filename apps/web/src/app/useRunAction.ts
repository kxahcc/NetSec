import { useCallback } from "react";

import type { ActionFeedback } from "../product/feedback";

export type RunActionMessages = {
  loading: string;
  failure: string;
  success?: string;
};

export type RunAction = (
  action: () => Promise<unknown> | unknown,
  messages?: string | RunActionMessages,
  successMessage?: string,
) => Promise<void>;

export function useRunAction({
  feedback,
  locale,
  setBusy,
  setNotice,
}: {
  feedback: ActionFeedback;
  locale: "zh-CN" | "en-US";
  setBusy: (busy: boolean) => void;
  setNotice: (notice: string) => void;
}): RunAction {
  return useCallback(
    async (action, messages = "Action failed", successMessage) => {
      const normalized: RunActionMessages =
        typeof messages === "string"
          ? {
              loading: locale === "zh-CN" ? "正在处理请求…" : "Processing request…",
              failure: messages,
              success: successMessage,
            }
          : messages;

      setBusy(true);
      const closeLoading = feedback.loading(normalized.loading);
      try {
        await action();
        // Async operations often transition to running and may fail later.
        // Only callers that know the final outcome should provide a success
        // message; runtime state remains the source of truth otherwise.
        if (normalized.success) {
          feedback.success(normalized.success);
        } else {
          feedback.info(
            locale === "zh-CN"
              ? "请求已处理，请查看页面中的最新状态。"
              : "Request processed. Review the latest page state.",
          );
        }
      } catch (error) {
        const message = `${normalized.failure}: ${(error as Error).message}`;
        setNotice(message);
        feedback.error(message);
      } finally {
        closeLoading();
        setBusy(false);
      }
    },
    [feedback, locale, setBusy, setNotice],
  );
}
