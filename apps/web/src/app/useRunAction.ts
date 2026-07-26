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
  t,
  setBusy,
  setNotice,
}: {
  feedback: ActionFeedback;
  t: (key: string, params?: Record<string, string | number | boolean>) => string;
  setBusy: (busy: boolean) => void;
  setNotice: (notice: string) => void;
}): RunAction {
  return useCallback(
    async (action, messages = "Action failed", successMessage) => {
      const normalized: RunActionMessages =
        typeof messages === "string"
          ? {
              loading: t("notice.requestProcessing"),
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
          feedback.info(t("notice.requestProcessed"));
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
    [feedback, setBusy, setNotice, t],
  );
}
