import { Alert, Button, Empty, Pagination, Space, Tag } from "antd";
import { useEffect } from "react";

import { formatTimestamp } from "../../product/time-format";
import { usePaging } from "../../product/table-paging";
import type {
  RuntimeNotificationInbox,
  RuntimePolicyView,
} from "../../types";
import type { L10n } from "./settings-types";


const KNOWN_REASONS = new Set([
  "objective_verified",
  "evaluator_accepted",
  "model_finished",
  "budget_exhausted",
  "policy_blocked",
  "provider_failed",
  "platform_failed",
  "deadline_exceeded",
  "model_protocol_failed",
  "tool_failed",
  "cancelled",
  "awaiting_user",
  "awaiting_approval",
  "evaluator_pending",
  "evaluator_rejected",
  "verification_pending",
  "cleanup_unverified",
  "unknown",
]);

function statusLabel(L: L10n, status: string): string {
  if (!status) return L("r4.policy.notifications.reason.unknown");
  const key = `r4.policy.notifications.status.${status}`;
  const translated = L(key);
  return translated === key ? status : translated;
}

function reasonLabel(L: L10n, reason: string): string {
  if (!reason) return L("r4.policy.notifications.reason.unknown");
  if (!KNOWN_REASONS.has(reason)) return reason;
  return L(`r4.policy.notifications.reason.${reason}`);
}

function severityColor(severity: string): string {
  if (severity === "error") return "red";
  if (severity === "warning") return "gold";
  return "blue";
}

function actorLabel(L: L10n, actor: string): string {
  const key = `settings.contract.actor.${actor}`;
  const translated = L(key);
  return translated === key ? actor : translated;
}

export function RuntimePolicyNotifications({
  L,
  inbox,
  loading,
  busyNotificationId,
  markingAll,
  onRefresh,
  onMarkRead,
  onMarkAllRead,
}: {
  L: L10n;
  inbox: RuntimeNotificationInbox | null;
  loading: boolean;
  busyNotificationId: string;
  markingAll: boolean;
  onRefresh: () => void;
  onMarkRead: (notificationId: string) => void;
  onMarkAllRead: () => void;
}) {
  const items = inbox?.items || [];
  const unread = inbox?.unread_count || 0;
  const paging = usePaging(
    8,
    (total) => L("r4.policy.notifications.total", { count: total }),
    { showSizeChanger: false },
  );
  useEffect(() => {
    paging.clampTo(items.length);
  }, [items.length, paging.clampTo]);
  const visibleItems = items.slice(
    (paging.page - 1) * paging.pageSize,
    paging.page * paging.pageSize,
  );
  return (
    <section className="runtime-policy-card" id="settings-runtime-notifications">
      <div className="settings-section-head runtime-policy-card-head">
        <div>
          <p className="eyebrow">
            {L("r4.policy.notifications.outboxEyebrow")}
          </p>
          <h3>{L("r4.policy.notifications.inboxTitle")}</h3>
          <p className="muted">{L("r4.policy.notifications.inboxDescription")}</p>
        </div>
        <Space wrap>
          <Tag color={inbox?.enabled === false ? "default" : "blue"}>
            {L("r4.policy.notifications.unread", { count: unread })}
          </Tag>
          <Button size="small" loading={loading} onClick={onRefresh}>
            {L("r4.policy.notifications.refresh")}
          </Button>
          <Button
            size="small"
            disabled={unread === 0}
            loading={markingAll}
            onClick={onMarkAllRead}
          >
            {L("r4.policy.notifications.markAllRead")}
          </Button>
        </Space>
      </div>
      {inbox?.enabled === false ? (
        <Alert
          type="info"
          showIcon
          title={L("r4.policy.notifications.enabledHint")}
        />
      ) : null}
      {items.length === 0 ? (
        <Empty
          image={Empty.PRESENTED_IMAGE_SIMPLE}
          description={L("r4.policy.notifications.empty")}
        />
      ) : (
        <>
          <div className="runtime-policy-notification-list">
            {visibleItems.map((item) => {
              const status = String(item.metadata.status || "");
              const reason = String(item.metadata.reason || item.message || "");
              const unreadItem = item.read_at === null;
              return (
                <article
                  className={`runtime-policy-notification ${unreadItem ? "is-unread" : ""}`}
                  key={item.notification_id}
                >
                  <div className="runtime-policy-notification-main">
                    <div className="runtime-policy-notification-title">
                      <Tag color={severityColor(item.severity)}>
                        {L(`r4.policy.notifications.severity.${item.severity}`)}
                      </Tag>
                      <strong>{statusLabel(L, status)}</strong>
                      {unreadItem ? (
                        <Tag color="blue">{L("r4.policy.notifications.unreadState")}</Tag>
                      ) : (
                        <Tag>{L("r4.policy.notifications.read")}</Tag>
                      )}
                    </div>
                    <p>{reasonLabel(L, reason)}</p>
                    <small>
                      {formatTimestamp(item.created_at)}
                    </small>
                  </div>
                  {unreadItem ? (
                    <Button
                      size="small"
                      loading={busyNotificationId === item.notification_id}
                      onClick={() => onMarkRead(item.notification_id)}
                    >
                      {L("r4.policy.notifications.markRead")}
                    </Button>
                  ) : null}
                </article>
              );
            })}
          </div>
          {items.length > paging.pageSize ? (
            <div className="product-list-pager">
              <Pagination
                {...paging.pagination}
                size="small"
                showSizeChanger={false}
                total={items.length}
              />
            </div>
          ) : null}
        </>
      )}
    </section>
  );
}

export function RuntimePolicyAudit({
  L,
  view,
}: {
  L: L10n;
  view: RuntimePolicyView | null;
}) {
  const audit = (view?.audit || []).slice(0, 8);
  return (
    <section className="runtime-policy-card" id="settings-runtime-policy-audit">
      <div className="settings-section-head">
        <div>
          <p className="eyebrow">{L("r4.policy.audit.eyebrow")}</p>
          <h3>{L("r4.policy.audit.title")}</h3>
        </div>
      </div>
      {audit.length === 0 ? (
        <Empty
          image={Empty.PRESENTED_IMAGE_SIMPLE}
          description={L("r4.policy.audit.empty")}
        />
      ) : (
        <div className="runtime-policy-audit-list">
          {audit.map((entry) => (
            <div className="runtime-policy-audit-row" key={entry.audit_id}>
              <Tag>{L("r4.policy.audit.revision", { revision: entry.revision })}</Tag>
              <div>
                <strong>{actorLabel(L, entry.actor_id)}</strong>
                <small>{formatTimestamp(entry.created_at)}</small>
                <p>{L("r4.policy.audit.reason", { reason: entry.reason })}</p>
              </div>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
