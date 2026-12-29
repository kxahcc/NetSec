import { Alert, Button, Empty } from "antd";
import { useMemo, useState } from "react";

import { PagedItems } from "../../components/paged-items";
import { ProductLoadingPanel } from "../../components/product-state-panel";
import {
  SessionListToolbar,
  sortWorkSessions,
  type SessionSort,
} from "../../components/session-list-toolbar";
import { useI18n } from "../../i18n";
import { userFacingErrorMessage } from "../../product/error-message";
import type { WorkSessionRecord } from "../../types/product-v3";
import { ProfessionalSessionCard } from "./ProfessionalSessionCard";
import { sessionTitle } from "./professional-support";

export function ProfessionalSessionList({
  sessions,
  activeSessionId,
  loading,
  error,
  onRetry,
  onSelect,
  onDeleted,
}: {
  sessions: WorkSessionRecord[];
  activeSessionId: string;
  loading: boolean;
  error: Error | null;
  onRetry: () => void;
  onSelect: (session: WorkSessionRecord) => void;
  onDeleted?: (workSessionId: string) => void;
}) {
  const { L } = useI18n();
  const [query, setQuery] = useState("");
  const [sort, setSort] = useState<SessionSort>("recent");
  const filtered = useMemo(() => {
    const needle = query.trim().toLocaleLowerCase();
    const matching = sessions.filter((session) => {
      if (!needle) return true;
      const contract = session.delivery_contract;
      return `${sessionTitle(session, L)} ${session.objective} ${contract?.preset_id || ""} ${contract?.adapter_id || ""}`
        .toLocaleLowerCase()
        .includes(needle);
    });
    return sortWorkSessions(matching, sort, (session) => sessionTitle(session, L));
  }, [L, query, sessions, sort]);
  return (
    <section className="panel r3-professional-sessions" aria-label={L("r3.professional.sessionsTitle")}>
      <div className="panel-head">
        <div>
          <p className="eyebrow">{L("r3.professional.sessionsTitle")}</p>
          <h2>{L("r3.professional.sessionsTitle")}</h2>
        </div>
      </div>
      <SessionListToolbar
        query={query}
        onQueryChange={setQuery}
        sort={sort}
        onSortChange={setSort}
        searchPlaceholder={L("r3.professional.searchSessions")}
      />
      {loading ? <ProductLoadingPanel label={L("r3.state.loadingTitle")} /> : null}
      {error ? (
        <Alert
          type="error"
          showIcon
          title={L("r3.state.failedTitle")}
          description={userFacingErrorMessage(error, L)}
          action={<Button size="small" onClick={onRetry}>{L("r3.common.retry")}</Button>}
        />
      ) : null}
      {filtered.length ? (
        <PagedItems
          items={filtered}
          pageSize={5}
          className="r3-professional-session-list"
          pagerClassName="product-list-pager"
          resetKey={`${query}:${sort}`}
          getKey={(session) => session.work_session_id}
          renderItem={(session) => (
            <ProfessionalSessionCard
              session={session}
              active={session.work_session_id === activeSessionId}
              onSelect={onSelect}
              onDeleted={onDeleted}
            />
          )}
        />
      ) : !loading && !error ? (
        <Empty
          image={Empty.PRESENTED_IMAGE_SIMPLE}
          description={L(query.trim() ? "r3.professional.noMatchingSessions" : "r3.professional.noSessions")}
        />
      ) : null}
    </section>
  );
}
