import { useQuery } from "@tanstack/react-query";

import { api } from "../../api";
import { Badge } from "../../components/ui";
import { netsecQueryKeys } from "../../product/query-keys";
import { readinessTone } from "../../app-support";
import { settingsActionLabel } from "./settings-support";
import type { ReadinessCheck, ReadinessResponse } from "../../types";

type Localizer = (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;

/**
 * The engagement's deployment readiness, as the platform published it.
 *
 * The checks send codes (`readiness_install_web_tools`, `readiness_runner_online_counts:2/3`) and
 * this card says them in the reader's language -- the words live in `settings-action-codes.ts`.
 * Until this card existed the payload was fetched and thrown away: the console had the endpoint,
 * the query key and the vocabulary, and no surface (ledger C.180).
 */
export function ReadinessCard({
  engagementId,
  L,
}: {
  engagementId: string;
  L: Localizer;
}) {
  const readiness = useQuery<ReadinessResponse>({
    queryKey: netsecQueryKeys.engagement.readiness(engagementId),
    queryFn: () => api.readiness(engagementId) as Promise<ReadinessResponse>,
    enabled: Boolean(engagementId),
  });
  if (!engagementId) return null;
  const data = readiness.data;
  const categories = (data?.categories || []).slice(0, 6);
  const phrase = (value: string | undefined | null) =>
    value ? settingsActionLabel(String(value), L) : "";
  return (
    <section className="panel span-12">
      <p className="eyebrow">{L("panel.readiness.eyebrow")}</p>
      <h3>{L("panel.readiness.title")}</h3>
      <Badge tone={readinessTone(data?.overall_status)}>
        {data ? shortVerdict(data, L) : L("generated.waitingForControlPlaneStatus")}
      </Badge>
      <p data-readiness-debug style={{ display: "none" }}>
        {`status=${readiness.status} enabled=${String(Boolean(engagementId))} error=${
          readiness.error ? String((readiness.error as Error).message || readiness.error) : ""
        }`}
      </p>
      {!data || !categories.length ? (
        <p className="muted">{L("generated.noItems")}</p>
      ) : (
        <div className="setup-check-list">
          {categories.map((category) => (
            <div className="soft-result-card" key={category.category_id}>
              <strong>{phrase(category.title)}</strong>
              <small>{phrase(category.summary)}</small>
              {(category.checks || []).slice(0, 4).map((check: ReadinessCheck) => (
                <div className="setup-check" key={check.check_id}>
                  <span className={check.status === "ok" ? "ok" : "warn"}>
                    {check.status === "ok" ? "✓" : "!"}
                  </span>
                  <div>
                    <strong>{phrase(check.title)}</strong>
                    <small>{phrase(check.summary)}</small>
                    {check.status !== "ok" && check.remediation ? (
                      <small className="muted">{phrase(check.remediation)}</small>
                    ) : null}
                  </div>
                </div>
              ))}
            </div>
          ))}
        </div>
      )}
    </section>
  );
}

function shortVerdict(data: ReadinessResponse, L: Localizer): string {
  if (data.ready_for_stage2) return L("generated.ready.e2c1df9a");
  if (data.ready_for_kali_execution) return L("generated.ready.e2c1df9a");
  return L("generated.needsSetup");
}
