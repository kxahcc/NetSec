import { Button, Space } from "antd";

import { Badge } from "../../components/ui";
import { settingsActionLabel } from "./settings-support";

type Localizer = (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;

type PreflightCheck = { check_id: string; status: string; summary: string; remediation: string };
type PreflightSummary = {
  overall_status?: string;
  ready_for_service_start?: boolean;
  ready_for_background_execution?: boolean;
  checks?: PreflightCheck[];
};

/**
 * The Kali service preflight: "are the systemd units and runners actually installed?"
 *
 * Its companion card (deployment readiness) answers "can this project run"; this one answers
 * "is the service side of Kali set up".  The preflight publishes codes and this card says them
 * in the reader's language (ledger C.181).
 */
export function PreflightCard({
  result,
  onRun,
  L,
}: {
  result: PreflightSummary | null;
  onRun: () => void;
  L: Localizer;
}) {
  const phrase = (value: string | undefined | null) =>
    value ? settingsActionLabel(String(value), L) : "";
  const checks = (result?.checks || []).slice(0, 12);
  return (
    <section className="panel span-12">
      <p className="eyebrow">{L("settings.preflight.eyebrow")}</p>
      <h3>{L("settings.preflight.title")}</h3>
      <Space className="button-row" wrap>
        <Button onClick={onRun}>{L("settings.preflight.run")}</Button>
        {result ? (
          <Badge tone={result.overall_status === "ok" ? "ok" : result.overall_status === "blocked" ? "danger" : "warn"}>
            {result.overall_status === "ok"
              ? L("generated.ready.e2c1df9a")
              : L("generated.needsSetup")}
          </Badge>
        ) : null}
      </Space>
      {!result || !checks.length ? (
        <p className="muted">{L("settings.preflight.hint")}</p>
      ) : (
        <div className="setup-check-list">
          {checks.map((check) => (
            <div className="setup-check" key={check.check_id}>
              <span className={check.status === "ok" ? "ok" : "warn"}>
                {check.status === "ok" ? "✓" : "!"}
              </span>
              <div>
                <small>{phrase(check.summary)}</small>
                {check.status !== "ok" && check.remediation ? (
                  <small className="muted">{phrase(check.remediation)}</small>
                ) : null}
              </div>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
