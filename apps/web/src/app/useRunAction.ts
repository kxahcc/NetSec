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
        // Mutations update their authoritative query cache and normally expose
        // domain-specific feedback themselves. A generic "submitted" toast is
        // actively misleading for immediate operations (for example revoking
        // an MCP server), so the coordinator only emits success copy when the
        // caller explicitly supplies it.
        if (normalized.success) {
          feedback.success(normalized.success);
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
