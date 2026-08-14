import { useEffect } from "react";
import { useQueryClient } from "@tanstack/react-query";

/** Global browser notifications (G57).
 *
 * The control plane pushes notification rows over `/notifications/stream`;
 * this hook subscribes once at the app root so browser notifications and the
 * Outbox stay live regardless of which page is open.  The settings page keeps
 * rule/Outbox management; this hook owns delivery.
 */
export function useGlobalNotifications() {
  const queryClient = useQueryClient();

  useEffect(() => {
    if (typeof window === "undefined" || !("Notification" in window)) {
      return;
    }
    if (Notification.permission === "default") {
      void Notification.requestPermission();
    }
    const source = new EventSource("/notifications/stream");
    source.onmessage = (event) => {
      try {
        const row = JSON.parse(event.data) as { event_type?: string; message?: string };
        if (Notification.permission === "granted" && row.event_type) {
          new Notification(`NetSec: ${row.event_type}`, { body: row.message || "" });
        }
      } catch {
        // Ignore malformed stream rows.
      }
      void queryClient.refetchQueries({ queryKey: ["governance", "outbox"] });
    };
    source.onerror = () => {
      // EventSource reconnects automatically; nothing else to do here.
    };
    return () => source.close();
  }, [queryClient]);
}
