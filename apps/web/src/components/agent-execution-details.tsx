import { Alert, Button, Collapse, Descriptions, List, Space, Tag, Typography } from "antd";
import CodeHighlighter from "@ant-design/x/es/code-highlighter";
import { ArgumentTable, ArtifactCardList, MarkdownBlock, humanizeRepairAction } from "./agent-conversation-parts";
import type { ReactNode } from "react";

import type { AgentToolLoopTurnRecord } from "../types";
import { compact, runtimeTaskTone } from "../ui-format";
import {
  blockerLabel,
  cleanText,
  failureCategoryLabel,
  maskInternalId,
  statusLabel,
  toolCommand,
  toolInputSummary,
  toolName,
  toolOutputSummary,
  toolLabel,
  toolStatus,
  workerLabel,
} from "./agent-conversation-labels";
import { sanitizeConversationText } from "./agent-conversation-utils";

type Localizer = (key: string, params?: Record<string, string | number | boolean>) => string;

function toolResultText(value: unknown): string {
  const text = cleanText(String(value ?? ""));
  if (!text) return "";
  if (!text.startsWith("{")) return text;
  try {
    const parsed = JSON.parse(text) as Record<string, unknown>;
    for (const key of ["result_preview", "summary", "stdout", "stderr", "error", "message"]) {
      const field = parsed[key];
      if (typeof field === "string" && field.trim()) return cleanText(field);
    }
    return "";
  } catch {
    // A blob that starts like JSON and does not parse is a *truncated* payload, and printing
    // it verbatim put `{"type": "skill_search_result", …` on the screen (measured 2026-09-19).
    // The same rule the conversation bodies use keeps the readable prefix and drops the blob.
    return sanitizeConversationText(text);
  }
}

/**
 * Whether the platform cut this value when it recorded it.
 *
 * `_result_preview` appends `...[preview truncated]` and `_compact_text` appends `…`; either
 * way the reader is looking at a preview, and the full text is an artifact of the same
 * envelope (listed below).  Saying so is what makes "看全" true without inlining megabytes.
 */
function looksTruncated(value: string): boolean {
  return /(…|\.\.\.\[preview truncated\])\s*$/.test(String(value || "").trim());
}

type Stage1ResultDetailsProps = {
  status?: string;
  coverage?: Record<string, unknown>;
  webSurface?: Record<string, unknown>;
  candidateFindings?: Record<string, unknown>[];
  toolFailures?: Record<string, unknown>[];
  workerFailures?: Record<string, unknown>[];
  blockers?: string[];
  L: Localizer;
  /** Names an asset id for the reader; without it the ids are shown masked. */
  assetLabel?: (assetId: string) => string;
  onOpenReports?: () => void;
  onDeepTestFinding?: (findingId: string) => void;
};

export function ToolTurnDetails({ turn, L }: { turn: AgentToolLoopTurnRecord; L: Localizer }) {
  const envelopes = turn.tool_result_envelopes || [];
  const calls = turn.tool_calls || [];
  const rows = calls.length ? calls : envelopes;
  const items = rows.slice(0, 8).map((call, index) => {
    const envelope = envelopeForCall(envelopes, call, index);
    const actualCommand = commandText(envelope.command) || toolCommand(call);
    const requestArguments = recordField(envelope.request_arguments) || recordField(call.arguments) || recordField(call.input);
    const modelIntent = cleanText(String((recordField(requestArguments) || {}).reason || ""));
    const output = toolResultText(envelope.summary || toolOutputSummary(call) || "");
    const resultPreview = toolResultText(envelope.result_preview || "");
    const findings = [...objectArray(envelope.parsed_findings_preview), ...objectArray(envelope.key_facts)].slice(0, 8);
    const artifactUris = artifactRefs(envelope.artifact_refs);
    const evidenceIds = evidenceRefs(envelope.evidence_refs);
    const failureCategory = cleanText(String(envelope.failure_category || envelope.failure_class || ""));
    const status = cleanText(String(envelope.status || toolStatus(call)));
    const returncode = envelope.returncode;
    const summaryLine = compact(output || resultPreview.split("\n")[0]?.trim() || actualCommand || toolInputSummary(call) || "", 96);
    const details: Array<{ key: string; label: string; children: ReactNode }> = [
      {
        key: "status",
        label: L("conversation.execution.status"),
        children: <Tag color={statusColor(status)}>{statusLabel(status, L)}</Tag>,
      },
      ...(modelIntent
        ? [{
            key: "intent",
            label: L("conversation.execution.modelIntent"),
            children: <Typography.Paragraph style={{ marginBlock: 0 }}>{modelIntent}</Typography.Paragraph>,
          }]
        : []),
      {
        key: "arguments",
        label: L("conversation.execution.requestArguments"),
        children: requestArguments
          ? <Typography.Text code copyable={{ text: JSON.stringify(requestArguments, null, 2) }}>{compact(JSON.stringify(requestArguments), 240)}</Typography.Text>
          : toolInputSummary(call) || "-",
      },
      {
        key: "command",
        label: L("conversation.execution.actualCommand"),
        children: actualCommand
          ? <Typography.Text code copyable={{ text: actualCommand }}>{actualCommand}</Typography.Text>
          : L("conversation.execution.noCommand"),
      },
      {
        key: "exit",
        label: L("conversation.execution.exitCode"),
        children: returncode === null || returncode === undefined ? "-" : String(returncode),
      },
    ];
    if (failureCategory) {
      details.push({
        key: "failure",
        label: L("conversation.execution.failureCategory"),
        children: failureCategoryLabel(failureCategory, L),
      });
    }
    return {
      key: `${turn.turn_id}-tool-${index}`,
      label: (
        <Space wrap>
          <Typography.Text strong>{compact(toolName(envelope.tool_id ? envelope : call), 56)}</Typography.Text>
          <Tag color={statusColor(status)}>{statusLabel(status, L)}</Tag>
          {/* A collapsed tool item shows one line by design; the title carries what the line
              cut off, so reading further does not require expanding it first. */}
          {summaryLine ? (
            <Typography.Text type="secondary" ellipsis style={{ maxWidth: 340 }} title={summaryLine}>
              {summaryLine}
            </Typography.Text>
          ) : null}
        </Space>
      ),
      children: (
        <Space orientation="vertical" size={12} style={{ width: "100%" }}>
          <Descriptions size="small" bordered column={1} items={details} />
          {resultPreview ? (
            <div>
              <Typography.Text strong>{L("conversation.execution.resultPreview")}</Typography.Text>
              {looksTruncated(resultPreview) ? (
                <Typography.Text type="secondary" className="conv-hint">
                  {L("conversation.execution.truncated")}
                </Typography.Text>
              ) : null}
              {/* The stored preview is cut upstream; the title carries the whole stored value
                  and the artifact list below is where the rest of the output lives. */}
              <pre className="tool-result-preview" title={resultPreview}>{resultPreview}</pre>
            </div>
          ) : null}
          {findings.length ? (
            <div>
              <Typography.Text strong>{L("conversation.execution.parsedFindings")}</Typography.Text>
              <Space wrap>
                {findings.map((finding, findingIndex) => (
                  <Typography.Text code key={`${turn.turn_id}-finding-${index}-${findingIndex}`}>
                    {compact(JSON.stringify(finding), 160)}
                  </Typography.Text>
                ))}
              </Space>
            </div>
          ) : null}
          {output ? (
            <div>
              <Typography.Text strong>{L("conversation.execution.outputSummary")}</Typography.Text>
              {looksTruncated(output) ? (
                <Typography.Text type="secondary" className="conv-hint">
                  {L("conversation.execution.truncated")}
                </Typography.Text>
              ) : null}
              <Typography.Paragraph
                type={status === "failed" ? "danger" : "secondary"}
                style={{ marginBlock: 4 }}
                title={output}
              >
                {output}
              </Typography.Paragraph>
            </div>
          ) : null}
          {artifactUris.length ? (
            <List
              size="small"
              header={<Typography.Text strong>{L("conversation.execution.artifacts")}</Typography.Text>}
              dataSource={artifactUris}
              renderItem={(uri) => <List.Item><Typography.Text code copyable={{ text: uri }}>{uri}</Typography.Text></List.Item>}
            />
          ) : null}
          {evidenceIds.length ? (
            <Space wrap>
              <Typography.Text strong>{L("conversation.execution.evidence")}</Typography.Text>
              {evidenceIds.map((id) => <Tag key={id}>{compact(id, 48)}</Tag>)}
            </Space>
          ) : null}
        </Space>
      ),
    };
  });

  if (!items.length) return null;
  return <Collapse size="small" items={items} />;
}

export function ToolLifecycleDetails({ metadata, L }: { metadata: Record<string, unknown>; L: Localizer }) {
  const requestedCommand = commandText(metadata.requested_command);
  const actualCommand = commandText(metadata.command);
  const args = recordField(metadata.arguments_preview);
  const artifacts = stringArray(metadata.artifact_refs);
  const failure = cleanText(String(metadata.failure_category || ""));
  const modelIntent = cleanText(String(args?.reason || metadata.reason || ""));
  // Raw payloads are only ever rendered inside a collapsed "raw output" block.
  const rawPreview = String(
    metadata.raw_preview || metadata.result_preview || metadata.output_preview || "",
  ).slice(0, 4000);
  if (!requestedCommand && !actualCommand && !args && metadata.returncode === undefined && !artifacts.length && !failure) {
    return null;
  }
  const items: Array<{ key: string; label: string; children: ReactNode }> = [];
  if (modelIntent) {
    items.push({
      key: "intent",
      label: L("conversation.execution.modelIntent"),
      children: <Typography.Paragraph style={{ marginBlock: 0 }}>{modelIntent}</Typography.Paragraph>,
    });
  }
  if (args) {
    items.push({
      key: "arguments",
      label: L("conversation.execution.requestArguments"),
      children: <ArgumentTable args={args} L={L} />,
    });
  }
  if (requestedCommand) {
    items.push({
      key: "requested-command",
      label: L("conversation.execution.requestedCommand"),
      children: <CodeHighlighter lang="bash">{requestedCommand}</CodeHighlighter>,
    });
  }
  if (actualCommand) {
    items.push({
      key: "actual-command",
      label: L("conversation.execution.actualCommand"),
      children: <CodeHighlighter lang="bash">{actualCommand}</CodeHighlighter>,
    });
  }
  if (metadata.returncode !== undefined && metadata.returncode !== null) {
    items.push({ key: "exit", label: L("conversation.execution.exitCode"), children: String(metadata.returncode) });
  }
  if (failure) {
    items.push({ key: "failure", label: L("conversation.execution.failureCategory"), children: failureCategoryLabel(failure, L) });
  }
  if (artifacts.length) {
    items.push({
      key: "artifacts",
      label: L("conversation.execution.artifacts"),
      children: <ArtifactCardList refs={artifacts.map((uri) => ({ artifact_uri: uri }))} L={L} />,
    });
  }
  return (
    <Collapse
      size="small"
      className="conv-detail-collapse"
      items={[
        {
          key: "detail",
          label: L("conv.tool.detail"),
          children: (
            <Space orientation="vertical" size={10} style={{ width: "100%" }}>
              <Descriptions size="small" bordered column={1} items={items} />
              {rawPreview ? <pre className="conv-raw-pre">{rawPreview}</pre> : null}
            </Space>
          ),
        },
      ]}
    />
  );
}

export function Stage1ResultDetails({
  status = "completed",
  coverage = {},
  webSurface = {},
  candidateFindings = [],
  toolFailures = [],
  workerFailures = [],
  blockers = [],
  L,
  assetLabel,
  onOpenReports,
  onDeepTestFinding,
}: Stage1ResultDetailsProps) {
  const unassessed = stringArray(coverage.unassessed_asset_ids);
  const coverageStatus = cleanText(String(coverage.coverage_status || (unassessed.length ? "partial" : "complete")));
  const reducedCoverage = coverageStatus !== "complete";
  const retainedIssues = toolFailures.length > 0 || workerFailures.length > 0 || blockers.length > 0;
  const degraded = reducedCoverage || retainedIssues;
  const serviceObservations = objectArray(webSurface.service_observations);
  const coverageItems = objectArray(coverage.coverage_items);
  // Web coverage denominator: approved assets that the Web lane can cover.
  // Direct Host-stage assets (IP/service) are counted separately.
  const webApprovedCount = numberValue(coverage.web_approved_asset_count ?? coverage.approved_asset_count);
  const hostStageCount = numberValue(coverage.host_stage_asset_count);
  const summaryItems = [
    metricItem("assets", L("conversation.stage1.assessedAssets"), `${numberValue(coverage.assessed_asset_count)}/${webApprovedCount}`),
    ...(hostStageCount
      ? [metricItem("host-stage", L("conversation.stage1.hostStageAssets"), hostStageCount)]
      : []),
    metricItem("urls", L("conversation.stage1.urls"), numberValue(coverage.url_count || stringArray(webSurface.urls).length)),
    metricItem("paths", L("conversation.stage1.paths"), numberValue(coverage.observed_path_count || stringArray(webSurface.observed_paths).length)),
    metricItem("apis", L("conversation.stage1.apiEndpoints"), numberValue(coverage.api_endpoint_count || stringArray(webSurface.api_endpoints).length)),
    metricItem("services", L("conversation.stage1.services"), numberValue(coverage.service_observation_count || serviceObservations.length)),
    metricItem("findings", L("conversation.stage1.candidateFindings"), numberValue(coverage.candidate_finding_count || candidateFindings.length)),
  ];
  const surfaceGroups = [
    [L("conversation.stage1.urls"), stringArray(webSurface.urls)],
    [L("conversation.stage1.paths"), stringArray(webSurface.observed_paths)],
    [L("conversation.stage1.apiEndpoints"), stringArray(webSurface.api_endpoints)],
    [L("conversation.stage1.adminInterfaces"), stringArray(webSurface.admin_interfaces)],
    [L("conversation.stage1.loginInterfaces"), stringArray(webSurface.login_interfaces)],
    [L("conversation.stage1.exposureSignals"), stringArray(webSurface.exposure_signals)],
  ] as const;
  const collapseItems = [
    ...surfaceGroups.filter(([, values]) => values.length).map(([label, values]) => ({
      key: `surface-${label}`,
      label: `${label} (${values.length})`,
      children: <List size="small" dataSource={values.slice(0, 80)} renderItem={(value) => <List.Item><Typography.Text copyable={{ text: value }}>{value}</Typography.Text></List.Item>} />,
    })),
    ...(coverageItems.length ? [{
      key: "coverage-checklist",
      label: `${L("conversation.stage1.coverageChecklist")} (${coverageItems.length})`,
      children: <List size="small" dataSource={coverageItems.slice(0, 60)} renderItem={(item) => (
        <List.Item>
          <List.Item.Meta
            title={String(item.item || "-")}
            description={String(item.note || "")}
          />
            <Tag color={item.status === "observed" ? "green" : item.status === "blocked" ? "orange" : "default"}>
            {statusLabel(String(item.status || "planned"), L)}
          </Tag>
        </List.Item>
      )} />,
    }] : []),
    ...(serviceObservations.length ? [{
      key: "services",
      label: `${L("conversation.stage1.serviceObservations")} (${serviceObservations.length})`,
      children: <List size="small" dataSource={serviceObservations.slice(0, 80)} renderItem={(item) => (
        <List.Item>
          <List.Item.Meta
            title={[item.url, item.host, item.port].filter((value) => value !== undefined && value !== null && value !== "").join(" · ") || String(item.service_id || "-")}
            description={[
              item.service,
              item.status_code ? `HTTP ${String(item.status_code)}` : "",
              item.title,
              stringArray(item.technologies).join(" / "),
              item.source_tool ? toolLabel(String(item.source_tool), L) : "",
            ].filter(Boolean).join(" · ")}
          />
          <Tag>{evidenceRefs(item.evidence_refs).length} {L("conversation.execution.evidence")}</Tag>
        </List.Item>
      )} />,
    }] : []),
    ...(candidateFindings.length ? [{
      key: "findings",
      label: `${L("conversation.stage1.candidateFindings")} (${candidateFindings.length})`,
      children: <List size="small" dataSource={candidateFindings.slice(0, 40)} renderItem={(finding) => (
        <List.Item
          onClick={onOpenReports}
          style={onOpenReports ? { cursor: "pointer" } : undefined}
          actions={onDeepTestFinding ? [(
            <Button
              key="focused-deep-test"
              size="small"
              onClick={(event) => {
                event.stopPropagation();
                onDeepTestFinding(String(finding.finding_id || ""));
              }}
            >
              {L("generated.focusedDeepTest")}
            </Button>
          )] : undefined}
        >
          <List.Item.Meta
            title={String(finding.title || finding.finding_id || "-")}
            description={[finding.category, finding.severity_signal, finding.stage_cap].filter(Boolean).join(" · ")}
          />
          <Tag>{evidenceRefs(finding.evidence_refs).length} {L("conversation.execution.evidence")}</Tag>
        </List.Item>
      )} />,
    }] : []),
    ...((toolFailures.length || workerFailures.length || blockers.length) ? [{
      key: "failures",
      label: `${L("conversation.stage1.coverageGaps")} (${toolFailures.length + workerFailures.length + blockers.length})`,
      children: (
        <List
          size="small"
          dataSource={[
            ...toolFailures.map((item) => ({
              title: toolLabel(String(item.tool_id || "tool"), L),
              detail: String(item.summary || item.error_type || ""),
            })),
            ...workerFailures.map((item) => ({
              title: workerLabel(String(item.worker_kind || "worker"), L),
              detail: String(item.summary || item.next_action || item.status || ""),
            })),
            ...blockers.map((item) => ({
              title: L("conversation.stage1.blocker"),
              detail: blockerLabel(item, L),
            })),
          ]}
          renderItem={(item) => <List.Item><List.Item.Meta title={item.title} description={item.detail} /></List.Item>}
        />
      ),
    }] : []),
  ];

  return (
    <Space orientation="vertical" size={12} style={{ width: "100%" }}>
      <Alert
        showIcon
        type={degraded ? "warning" : "success"}
        title={
          reducedCoverage
            ? L("conversation.stage1.reducedCoverage")
            : retainedIssues
              ? L("conversation.stage1.completeWithIssues")
              : L("conversation.stage1.completeCoverage")
        }
        description={
          unassessed.length
            ? `${L("conversation.stage1.unassessedAssets")}: ${unassessed
                .slice(0, 20)
                .map((assetId) => (assetLabel ? assetLabel(assetId) : maskInternalId(assetId)))
                .join(", ")}${ 
                unassessed.length > 20 ? L("ui.moreItems", { count: unassessed.length }) : ""
              }`
            : retainedIssues
              ? statusLabel(status, L)
              : L("conversation.stage1.coverageCompletedState")
        }
      />
      <Descriptions size="small" bordered column={{ xs: 1, sm: 2, lg: 3 }} items={summaryItems} />
      {collapseItems.length ? <Collapse size="small" items={collapseItems} /> : null}
    </Space>
  );
}

export function ReflectionDetails({ payload, L }: { payload: Record<string, unknown>; L: Localizer }) {
  const previous = stringArray(payload.previous_failed_tool_ids);
  const next = stringArray(payload.next_tool_ids);
  const repeated = stringArray(payload.repeated_tool_ids);
  return (
    <Descriptions
      size="small"
      bordered
      column={1}
      items={[
        metricItem("previous", L("conversation.reflection.failedTools"), previous.join(", ") || "-"),
        metricItem("next", L("conversation.reflection.nextTools"), next.join(", ") || L("conversation.reflection.noFurtherTool")),
        metricItem("repeated", L("conversation.reflection.repeatedTools"), repeated.join(", ") || L("common.no")),
      ]}
    />
  );
}

function envelopeForCall(envelopes: Record<string, unknown>[], call: Record<string, unknown>, index: number): Record<string, unknown> {
  const id = toolName(call);
  return envelopes.find((item) => toolName(item) === id) || envelopes[index] || {};
}

function commandText(value: unknown): string {
  if (Array.isArray(value)) return value.map(String).join(" ");
  return typeof value === "string" ? value : "";
}

function recordField(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : null;
}

function stringArray(value: unknown): string[] {
  return Array.isArray(value) ? value.map((item) => String(item || "")).filter(Boolean) : [];
}

function objectArray(value: unknown): Record<string, unknown>[] {
  return Array.isArray(value)
    ? value.filter((item): item is Record<string, unknown> => Boolean(item) && typeof item === "object" && !Array.isArray(item))
    : [];
}

function artifactRefs(value: unknown): string[] {
  return objectArray(value).map((item) => String(item.artifact_uri || "")).filter(Boolean);
}

function evidenceRefs(value: unknown): string[] {
  return objectArray(value).map((item) => String(item.evidence_id || item.artifact_uri || "")).filter(Boolean);
}

function numberValue(value: unknown): number {
  const numeric = Number(value || 0);
  return Number.isFinite(numeric) ? numeric : 0;
}

function metricItem(key: string, label: string, children: ReactNode) {
  return { key, label, children };
}

function statusColor(status: string): string {
  const tone = runtimeTaskTone(status);
  if (tone === "ok") return "success";
  if (tone === "danger") return "error";
  if (tone === "warn") return "warning";
  if (tone === "ready") return "processing";
  return "default";
}
