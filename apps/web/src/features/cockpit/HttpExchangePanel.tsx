import { useEffect, useState } from "react";
import { Space, Tag, Tooltip, Typography } from "antd";

import { api } from "../../api";
import { useI18n } from "../../i18n";
import { AdvancedSection } from "../../components/product-workspace";
import { statusLabel, toolLabel } from "../../components/agent-conversation-labels";
import type { HttpExchange } from "../../types";

function exchangeTone(status: string, returncode?: number | null): "success" | "warning" | "danger" | "secondary" {
  const normalized = String(status || "").toLowerCase();
  if (["success", "ok", "completed"].includes(normalized)) return "success";
  if (["failed", "error", "blocked"].includes(normalized) || (returncode ?? 0) > 0) return "danger";
  if (["dry_run", "waiting", "running", "pending"].includes(normalized)) return "warning";
  return "secondary";
}

export function HttpExchangePanel({
  engagementId,
}: {
  engagementId: string;
}) {
  const { L } = useI18n();
  const [exchanges, setExchanges] = useState<HttpExchange[]>([]);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!engagementId) return;
    let cancelled = false;
    const load = async () => {
      try {
        const payload = await api.httpExchanges(engagementId, 30);
        if (!cancelled) {
          setExchanges((payload as { exchanges: HttpExchange[] }).exchanges || []);
          setError("");
        }
      } catch (exc) {
        if (!cancelled) setError(String(exc));
      }
    };
    load();
    const timer = window.setInterval(load, 10000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [engagementId]);

  if (!exchanges.length && !error) return null;

  return (
    <AdvancedSection title={L("ui.httpHistoryTitle")} className="compact-advanced">
      {error ? (
        <Typography.Text type="danger" style={{ fontSize: 12 }}>
          {L("ui.httpHistoryLoadFailed", { error })}
        </Typography.Text>
      ) : (
        <div style={{ maxHeight: 260, overflowY: "auto" }}>
          {exchanges.map((exchange) => (
            <div key={exchange.exchange_id} style={{ marginBottom: 6, paddingBottom: 6, borderBottom: "1px solid #222" }}>
              <Space size={6} wrap>
                <Tooltip title={exchange.tool_id}>
                  <Tag style={{ fontSize: 11 }}>{toolLabel(exchange.tool_id, L)}</Tag>
                </Tooltip>
                {exchange.method ? <Tag style={{ fontSize: 11 }}>{exchange.method}</Tag> : null}
                <Typography.Text style={{ fontSize: 12 }} ellipsis>
                  {exchange.url || exchange.target || exchange.task_id}
                </Typography.Text>
                <Tooltip title={exchange.status || (exchange.returncode !== null && exchange.returncode !== undefined ? `code ${exchange.returncode}` : "")}>
                  <Typography.Text type={exchangeTone(exchange.status, exchange.returncode)} style={{ fontSize: 11 }}>
                    {exchange.status ? statusLabel(exchange.status, L) : exchange.returncode ?? ""}
                  </Typography.Text>
                </Tooltip>
              </Space>
              <div style={{ fontSize: 11, color: "#999", marginTop: 2 }}>
                {new Date(exchange.observed_at).toLocaleTimeString()} · {exchange.summary || exchange.result_preview}
              </div>
            </div>
          ))}
          {exchanges.length === 0 ? (
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              {L("ui.noHttpExchanges")}
            </Typography.Text>
          ) : null}
        </div>
      )}
    </AdvancedSection>
  );
}
