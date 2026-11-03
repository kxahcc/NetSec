import { useEffect, useRef, useState } from "react";
import { Space, Tag, Tooltip, Typography } from "antd";

import { api } from "../../api";
import { useI18n } from "../../i18n";
import { AdvancedSection } from "../../components/product-workspace";
import { statusLabel, toolLabel } from "../../components/agent-conversation-labels";
import type { HttpExchange } from "../../types";
import { formatTimestamp } from "../../product/time-format";

function exchangeTone(status: string, returncode?: number | null): "success" | "warning" | "danger" | "secondary" {
  const normalized = String(status || "").toLowerCase();
  if (["success", "ok", "completed"].includes(normalized)) return "success";
  if (["failed", "error", "blocked"].includes(normalized) || (returncode ?? 0) > 0) return "danger";
  if (["dry_run", "waiting", "running", "pending"].includes(normalized)) return "warning";
  return "secondary";
}

export function HttpExchangePanel({
  engagementId,
  live = false,
}: {
  engagementId: string;
  live?: boolean;
}) {
  const { L } = useI18n();
  const [exchanges, setExchanges] = useState<HttpExchange[]>([]);
  const [error, setError] = useState("");
  const [activeKey, setActiveKey] = useState<string[]>([]);
  const sectionRef = useRef<HTMLDivElement | null>(null);
  const loadInFlight = useRef(false);

  useEffect(() => {
    if (!engagementId) return;
    let cancelled = false;
    const load = async () => {
      if (loadInFlight.current) return;
      loadInFlight.current = true;
      try {
        const payload = await api.httpExchanges(engagementId, 30);
        if (!cancelled) {
          setExchanges((payload as { exchanges: HttpExchange[] }).exchanges || []);
          setError("");
        }
      } catch (exc) {
        if (!cancelled) setError(String(exc));
      } finally {
        loadInFlight.current = false;
      }
    };
    load();
    const timer = live ? window.setInterval(load, 10000) : null;
    return () => {
      cancelled = true;
      if (timer !== null) window.clearInterval(timer);
    };
  }, [engagementId, live]);

  return (
    <div className="http-exchange-section" ref={sectionRef}>
      {/* Always render the section: hiding it when the trail was empty (or when
          the first fetch had not landed yet) made "click to expand" open onto
          nothing.  The header now carries the count, the body always explains
          itself, and expanding scrolls the revealed body into view so a section
          that sits at the bottom of the rail is actually readable. */}
      <AdvancedSection
        title={L("ui.httpHistoryTitle")}
        meta={L("ui.httpExchangeCount", { count: exchanges.length })}
        className="compact-advanced"
        activeKey={activeKey}
        onActiveKeyChange={(keys) => {
          setActiveKey(keys);
          if (keys.length) {
            // Expand animation (~300ms) grows the body *after* this handler, so
            // scrolling immediately would compute against the collapsed box and
            // leave the revealed rows below the fold.  Scroll once on the next
            // frame and again after the motion settles.
            const reveal = () => {
              const body = sectionRef.current?.querySelector<HTMLElement>(".advanced-product-body");
              (body ?? sectionRef.current)?.scrollIntoView({ block: "nearest", behavior: "smooth" });
            };
            window.requestAnimationFrame(reveal);
            window.setTimeout(reveal, 340);
          }
        }}
      >
        {error ? (
          <Typography.Text type="danger" style={{ fontSize: 12 }}>
            {L("ui.httpHistoryLoadFailed", { error })}
          </Typography.Text>
        ) : exchanges.length === 0 ? (
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            {L("ui.noHttpExchanges")}
          </Typography.Text>
        ) : (
          <div className="http-exchange-list">
            {exchanges.map((exchange) => (
              <div className="http-exchange-row" key={exchange.exchange_id}>
                <Space size={6} wrap>
                  <Tooltip title={exchange.tool_id}>
                    <Tag style={{ fontSize: 11 }}>{toolLabel(exchange.tool_id, L)}</Tag>
                  </Tooltip>
                  {exchange.method ? <Tag style={{ fontSize: 11 }}>{exchange.method}</Tag> : null}
                  <Typography.Text style={{ fontSize: 12 }} ellipsis>
                    {exchange.url || exchange.target || exchange.task_id}
                  </Typography.Text>
                  <Tooltip
                    title={
                      exchange.status ||
                      (exchange.returncode !== null && exchange.returncode !== undefined
                        ? `code ${exchange.returncode}`
                        : "")
                    }
                  >
                    <Typography.Text
                      type={exchangeTone(exchange.status, exchange.returncode)}
                      style={{ fontSize: 11 }}
                    >
                      {exchange.status ? statusLabel(exchange.status, L) : exchange.returncode ?? ""}
                    </Typography.Text>
                  </Tooltip>
                </Space>
                <div className="http-exchange-summary">
                  {formatTimestamp(exchange.observed_at)} ·{" "}
                  {exchange.summary || exchange.result_preview}
                </div>
              </div>
            ))}
          </div>
        )}
      </AdvancedSection>
    </div>
  );
}
