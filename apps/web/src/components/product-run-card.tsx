import { ClockCircleOutlined, FileTextOutlined } from "@ant-design/icons";
import { Tag, Typography } from "antd";

import { useI18n } from "../i18n";
import { formatTimestamp } from "../product/time-format";
import type { ProductRunBrief } from "../types/product-v3";
import { MarkdownExcerpt } from "./markdown-view";
import {
  runtimeV3ReportStatusLabel,
  runtimeV3ReportStatusTone,
  runtimeV3OptionalPresetLabel,
  runtimeV3RoleLabel,
  runtimeV3StatusLabel,
  runtimeV3StatusTone,
  runtimeV3TaskTypeLabel,
  runtimeV3ToneColor,
} from "./runtime-v3-format";

const { Text } = Typography;

export function ProductRunCard({
  run,
  selected = false,
  onSelect,
  compact = false,
}: {
  run: ProductRunBrief;
  selected?: boolean;
  onSelect?: (runId: string) => void;
  compact?: boolean;
}) {
  const { L } = useI18n();
  const sourceKind = run.source_kind === "agent_chat"
    ? L("r3.tasks.sourceAgentChat")
    : run.source_kind === "professional_task"
      ? L("r3.tasks.sourceProfessional")
      : run.source_kind === "headless"
        ? L("r3.tasks.sourceHeadless")
      : run.source_kind
        ? L("r3.tasks.unknownSource")
        : "";
  const preset = run.preset_id
    ? runtimeV3OptionalPresetLabel(L, run.preset_id)
    : "";
  const role = run.agent_role ? runtimeV3RoleLabel(L, run.agent_role) : "";
  const source = [sourceKind, preset, role].filter(Boolean).join(" · ");
  const title = run.title || L("runtimeV3.run.fallbackTitle");
  return (
    <article
      className={`r3-run-card${selected ? " selected" : ""}${compact ? " compact" : ""}`}
    >
      {onSelect ? (
        <button
          type="button"
          className="r3-run-card-select"
          aria-label={title}
          aria-pressed={selected}
          onClick={() => onSelect(run.run_id)}
        />
      ) : null}
      <span className="r3-run-card-top">
        <Tag color={runtimeV3ToneColor(runtimeV3StatusTone(run.status))}>{runtimeV3StatusLabel(L, run.status)}</Tag>
        <Tag>{runtimeV3TaskTypeLabel(L, run.task_type)}</Tag>
        {run.plan_id ? <Tag>{L("r4.plan.label")}</Tag> : null}
        {run.work_item_id ? <Tag color="cyan">{L("r4.workItem.label")}</Tag> : null}
        {run.continuity_mode === "sustained" ? <Tag color="purple">{L("r3.professional.continuity.sustained")}</Tag> : null}
        {selected ? <Text strong className="r3-run-card-selected">{L("r3.projects.selected")}</Text> : null}
      </span>
      <strong className="r3-run-card-title">{title}</strong>
      {!compact && run.objective ? (
        <div className="r3-run-card-objective">
          <MarkdownExcerpt markdown={run.objective} className="r3-run-card-objective-markdown" />
        </div>
      ) : null}
      {source ? <span className="r3-run-card-source">{source}</span> : null}
      <span className="r3-run-card-meta">
        <span><ClockCircleOutlined /> {formatTimestamp(run.updated_at || run.created_at || "")}</span>
        <span><FileTextOutlined /> {runtimeV3ReportStatusLabel(L, run.report_status)}</span>
        <Tag color={runtimeV3ToneColor(runtimeV3ReportStatusTone(run.report_status))}>{run.evidence_count} {L("r3.tasks.evidence")}</Tag>
      </span>
    </article>
  );
}
