import { useMemo, type CSSProperties, type ReactNode } from "react";
import { Collapse, Descriptions, Empty, Space, Tag, Typography } from "antd";
import CodeHighlighter from "@ant-design/x/es/code-highlighter";
import FileCard from "@ant-design/x/es/file-card";
import Sources from "@ant-design/x/es/sources";
import Think from "@ant-design/x/es/think";
import ThoughtChain from "@ant-design/x/es/thought-chain";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";

import { statusLabel, toolInputSummary } from "./agent-conversation-labels";
import type { AgentTurnPresentation } from "./agent-conversation-presentation";
import { toolLabel } from "../product/tool-labels";

export type PartLocalizer = (key: string, params?: Record<string, string | number | boolean>) => string;

/** Tool ids that are internal plumbing rather than work the operator can name. */
const HIDDEN_TOOL_IDS = new Set(["interaction_start", "resource_read", "generic_tool"]);

function clean(value: unknown): string {
  return String(value ?? "").replace(/\s+/g, " ").trim();
}

function rawText(value: unknown): string {
  return String(value ?? "").replace(/\r\n/g, "\n").replace(/\\_/g, "_").replace(/\\"/g, '"').replace(/\\\\/g, "\\").replace(/\n+$/, "");
}

function looksLikeStructuredBlob(text: unknown): boolean {
  const value = String(text ?? "").trim();
  return value.startsWith("{") || value.startsWith("[") || value.startsWith("```") || value.startsWith("{'");
}

function trimTail(text: unknown, limit: number): string {
  const value = clean(text);
  return value.length > limit ? `${value.slice(0, limit)}…` : value;
}

export function formatDuration(ms: unknown): string {
  const value = Number(ms || 0);
  if (!value || Number.isNaN(value)) return "";
  if (value < 1000) return `${Math.round(value)} ms`;
  if (value < 60_000) return `${(value / 1000).toFixed(value < 10_000 ? 1 : 0)} s`;
  return `${Math.floor(value / 60_000)} 分 ${Math.round((value % 60_000) / 1000)} 秒`;
}

export function formatTokenCount(value: unknown): string {
  const n = Number(value || 0);
  if (!n || Number.isNaN(n)) return "";
  if (n < 1000) return String(n);
  if (n < 1_000_000) return `${(n / 1000).toFixed(n < 10_000 ? 1 : 0)}k`;
  return `${(n / 1_000_000).toFixed(2)}M`;
}

export function formatBytes(value: unknown): string {
  const n = Number(value || 0);
  if (!n || Number.isNaN(n)) return "";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

/** Machine verbs such as `downgrade_to_evidence_only:candidate:x:reason=y` → readable sentence. */
const REPAIR_VERBS: Record<string, [string, string]> = {
  downgrade_to_evidence_only: ["降级为仅证据", "Downgraded to evidence only"],
  correct_index_path_to: ["修正目标路径为", "Corrected target path to"],
  refute: ["否定", "Refuted"],
  repair: ["修复", "Repair"],
  retry: ["重试", "Retry"],
  escalate: ["升级处理", "Escalated"],
  // The run writes `action:<what to do next>` too; without this it fell through to the raw
  // machine verb, so the list read `action：In validation nodes, run the …` on a Chinese page
  // (measured 2026-09-19: 14 such lines on one session's tool details).
  action: ["动作", "Action"],
};

export function humanizeRepairAction(value: string, L: PartLocalizer): string {
  const text = rawText(value).replace(/\\_/g, "_").trim();
  if (!text) return "";
  const dictMatch = /^\{['"]?(?<key>[a-z_]+)['"]?\s*:\s*['"]?(?<body>[\s\S]*?)['"]?\}$/i.exec(text);
  if (dictMatch?.groups) {
    const key = dictMatch.groups.key;
    const body = dictMatch.groups.body.replace(/['"]?\s*,\s*['"]?[a-z_]+['"]?\s*:\s*/gi, " · ").replace(/['"]+$/g, "");
    // An unmapped verb is machine vocabulary: print the body, never the token.  (A mapped verb
    // whose copy is missing is a build failure -- see scripts/check-conversation-copy.mjs.)
    const label = REPAIR_VERBS[key] ? L(`conv.repairVerb.${key}`) : "";
    return `${label}：${trimTail(body, 120)}`;
  }
  const verbMatch = /^(?<verb>[a-z_]+):(?<body>.+)$/i.exec(text);
  if (verbMatch?.groups) {
    const verb = verbMatch.groups.verb;
    const label = REPAIR_VERBS[verb] ? L(`conv.repairVerb.${verb}`) : "";
    return `${label}：${trimTail(verbMatch.groups.body.replace(/_/g, " "), 120)}`;
  }
  return trimTail(text, 140);
}

/** Model "intent" strings are machine verbs; render them as operator copy. */
export function humanizeAgentIntent(value: unknown, L: PartLocalizer): string {
  const text = clean(value);
  if (!text) return "";
  const toolLoop = /^execute_tool_calls:(.*)$/i.exec(text);
  if (toolLoop) {
    const names = toolLoop[1]
      .split(",")
      .map((item) => toolDisplayName(item.trim(), L))
      .filter(Boolean);
    return names.length ? `${L("conv.intent.tools")}：${names.join("、")}` : "";
  }
  const finalize = /^finalize_node:([a-z_]+)$/i.exec(text);
  if (finalize) return `${L("conv.intent.finalize")}：${statusLabel(finalize[1], L)}`;
  const nodeVerb = /^([a-z_]+):([a-z0-9_]+)$/i.exec(text);
  if (nodeVerb) return `${L("conv.intent.step")}：${nodeDisplayName(nodeVerb[2], L)}`;
  return text;
}

/**
 * What the model decided to do, with the argument that tells one call from another.
 *
 * ``humanizeAgentIntent`` renders the intent string's tool *ids* only, so the same tool
 * called three times read as three identical names -- "Read resource slice / Read resource
 * slice / Read resource slice" -- while the calls themselves carry three different ``uri``s
 * (measured on r7's Host session).  The card and the turn's body line each rendered the
 * intent on their own, which is how fixing one of them left the other showing the triple;
 * this is the one reader both use.
 */
export function agentIntentText(
  presentation: Pick<AgentTurnPresentation, "intent" | "toolCalls">,
  L: PartLocalizer,
): string {
  const intent = String(presentation.intent || "");
  if (/^execute_tool_calls:/i.test(intent) && presentation.toolCalls.length) {
    const names = presentation.toolCalls.map((call: Record<string, unknown>) => {
      const name = toolDisplayName(String(call.tool_id || call.name || ""), L);
      const argument = shortArguments(toolInputSummary(call));
      return argument ? `${name}（${trimTail(argument, 60)}）` : name;
    });
    return names.length ? `${L("conv.intent.tools")}：${names.join("；")}` : "";
  }
  return humanizeAgentIntent(intent, L);
}

/**
 * Keep the part of an argument that tells one call from another.

 * Three reads of three *different* artifacts share a long directory prefix, so truncating
 * from the end made them read identically again ("uri: artifacts/runs/aw-…" three times).
 * For a path-shaped value the last two segments are the identity; for anything else the
 * head is.  Display only -- the value itself is untouched.
 */
function shortArguments(summary: string): string {
  return summary
    .split(" · ")
    .map((pair) => {
      const separator = pair.indexOf(": ");
      if (separator < 0) return pair;
      const key = pair.slice(0, separator);
      const value = pair.slice(separator + 2).trim();
      if (!value.includes("/")) return `${key}: ${trimTail(value, 40)}`;
      const segments = value.split("/").filter(Boolean);
      return `${key}: …/${segments.slice(-2).join("/")}`;
    })
    .join(" · ");
}

export function evidenceStatusLabel(value: string, L: PartLocalizer): string {
  const status = clean(value).toLowerCase();
  if (status === "confirmed" || status === "accepted" || status === "verified") return L("conv.evidence.confirmed");
  if (status === "refuted" || status === "rejected") return L("conv.evidence.refuted");
  if (status === "unresolved" || status === "needs_more_evidence" || status === "pending") return L("conv.evidence.unresolved");
  return status ? L("conv.evidence.unresolved") : "";
}

export function evidenceStatusTone(value: string): "ok" | "warn" | "neutral" | "danger" {
  const status = clean(value).toLowerCase();
  if (status === "confirmed" || status === "accepted" || status === "verified") return "ok";
  if (status === "refuted" || status === "rejected") return "neutral";
  return "warn";
}

export function MarkdownBlock({ text, className }: { text: string; className?: string }) {
  const value = sanitizeMainCopy(rawText(text));
  if (!value) return null;
  return (
    <div className={`md-block${className ? ` ${className}` : ""}`}>
      <ReactMarkdown
        remarkPlugins={[remarkGfm]}
        components={{
          code({ className: codeClass, children }) {
            const lang = /language-([\w+-]+)/.exec(codeClass || "")?.[1] || "";
            const content = String(children ?? "").replace(/\n$/, "");
            if (!lang && !content.includes("\n")) return <code className="md-inline-code">{children}</code>;
            return (
              <CodeHighlighter lang={lang || "text"} className="md-code">
                {content}
              </CodeHighlighter>
            );
          },
          a({ href, children }) {
            const target = String(href || "");
            const external = /^https?:/i.test(target);
            return (
              <a href={target} target={external ? "_blank" : undefined} rel={external ? "noreferrer" : undefined}>
                {children}
              </a>
            );
          },
        }}
      >
        {value}
      </ReactMarkdown>
    </div>
  );
}

/**
 * Single choke point for user-facing prose: no JSON/dict blobs, no tool-loop
 * verbs, no internal identifiers.  Raw payloads stay in the collapsed
 * "raw output" blocks that bypass this helper.
 */
export function sanitizeMainCopy(value: unknown): string {
  let text = String(value ?? "");
  if (!text.trim()) return "";
  text = text.replace(/```(?:json)?[\s\S]*?```/gi, " ");
  const structured = /\{\s*[\x22']/.exec(text);
  if (structured && structured.index >= 0) text = text.slice(0, structured.index);
  text = text.replace(/\bexecute_tool_calls:[^\n]*/gi, " ");
  text = text.replace(/\bfinalize_node:[a-z_]+/gi, " ");
  text = text.replace(/\b(evt?|task|session|eng|scope|asset|mission|rpt|reportdoc|graph_run|toolenv|handoff)_[A-Za-z0-9_.:-]{4,}/g, " ");
  text = text.replace(/\b(?:sha256:)?[0-9a-f]{32,}\b/gi, " ");
  text = text.replace(/[ \t]{2,}/g, " ").replace(/[ \t]+\n/g, "\n").replace(/\n{3,}/g, "\n\n");
  return text.trim();
}

/** `finding_httpx_login-interface_70fc1e13…` → `httpx login interface`. */
export function humanizeChannelLabel(value: unknown): string {
  const text = clean(value);
  if (!text) return "";
  return text
    .replace(/^candidate:/i, "")
    .replace(/^(finding|channel|evidence|work_order):/i, "")
    .replace(/_[0-9a-f]{6,}$/i, "")
    .replace(/[_:]+/g, " ")
    .replace(/\s{2,}/g, " ")
    .trim();
}

function ToolHeader({
  toolId,
  status,
  duration,
  L,
}: {
  toolId: string;
  status: string;
  duration: unknown;
  L: PartLocalizer;
}) {
  const label = toolDisplayName(toolId, L);
  const tone = /fail|error|timeout/i.test(status) ? "danger" : /running|started|queued|pending/i.test(status) ? "warn" : "ok";
  return (
    <div className="conv-tool-head">
      <Tag color={tone === "danger" ? "error" : tone === "warn" ? "warning" : "success"}>{statusLabel(status, L)}</Tag>
      <strong>{label}</strong>
      {formatDuration(duration) ? <span className="conv-muted">{formatDuration(duration)}</span> : null}
    </div>
  );
}

/** Human names for the tools operators actually see.  Unknown ids degrade to a
 *  spaced-out id rather than printing snake_case or a missing i18n key. */
export function toolDisplayName(toolId: string, L: PartLocalizer): string {
  // One map for every screen (see product/tool-labels.ts): the conversation stream, the asset
  // page's validation column and the mapping depth panel all read the same names.
  return toolLabel(clean(toolId), L);
}

/** Host stage node ids → operator-facing step names. */
export function nodeDisplayName(nodeId: string, L: PartLocalizer): string {
  const names: Record<string, string> = {
    host_context_bootstrap: L("conv.node.hostContextBootstrap"),
    web_existence_validation: L("conv.node.webExistence"),
    web_attack_channel_review: L("conv.node.webChannelReview"),
    web_access_validation: L("conv.node.webAccess"),
    poc_strategy_selection: L("conv.node.pocStrategy"),
    command_primitive_verification: L("conv.node.commandPrimitive"),
    l4_control_validation: L("conv.node.l4Control"),
    l5_impact_validation: L("conv.node.l5Impact"),
    host_evidence_judge: L("conv.node.evidenceJudge"),
    host_high_risk_gate: L("conv.node.highRiskGate"),
    host_report_recovery: L("conv.node.reportRecovery"),
  };
  const key = clean(nodeId);
  return names[key] || key.replace(/[_-]+/g, " ");
}

export function ArgumentTable({ args, L }: { args: Record<string, unknown>; L: PartLocalizer }) {
  const rows = Object.entries(args).filter(([, value]) => value !== null && value !== undefined && clean(value) !== "");
  if (!rows.length) return null;
  return (
    <div className="conv-arg-list">
      {rows.slice(0, 12).map(([key, value]) => (
        <div className="conv-arg-row" key={key}>
          <span className="conv-arg-key">{key.replace(/_/g, " ")}</span>
          <span className="conv-arg-value">{renderArgValue(value, L)}</span>
        </div>
      ))}
    </div>
  );
}

/** Arguments sometimes arrive as JSON/dict strings; unwrap them so the value
 *  reads as data rather than a serialized blob. */
function renderArgValue(value: unknown, L: PartLocalizer): ReactNode {
  if (Array.isArray(value)) {
    if (value.every((item) => item === null || typeof item !== "object")) {
      return value.map((item) => clean(item)).filter(Boolean).join(", ");
    }
    return value.map((item, index) => <ArgumentTable key={`item-${index}`} args={item as Record<string, unknown>} L={L} />);
  }
  const text = clean(value);
  const parsed = parseStructuredText(text);
  if (parsed) {
    return <ArgumentTable args={parsed} L={L} />;
  }
  // Truncated / unparseable serialized arguments: drop the wrapper syntax so the
  // operator reads the payload, never a `{"key": …` fragment.
  if (/^\{\s*['"]?[\w-]+['"]?\s*:/.test(text)) {
    const inner = text
      .replace(/^\{\s*['"]?[\w-]+['"]?\s*:\s*['"]?/, "")
      .replace(/['"]?\s*,?\s*\}?\s*$/, "");
    return trimTail(inner, 180);
  }
  return trimTail(text, 180);
}

function parseStructuredText(text: string): Record<string, unknown> | null {
  const trimmed = text.trim();
  if (!(trimmed.startsWith("{") && trimmed.endsWith("}"))) return null;
  try {
    const parsed = JSON.parse(trimmed) as unknown;
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) return parsed as Record<string, unknown>;
    return null;
  } catch {
    return null;
  }
}

export function ArtifactCardList({
  refs,
  L,
}: {
  refs: Array<Record<string, unknown>>;
  L: PartLocalizer;
}) {
  const items = refs.filter((ref) => clean(ref?.artifact_uri));
  if (!items.length) return null;
  return (
    <div className="conv-artifact-list">
      {items.slice(0, 6).map((ref, index) => {
        const uri = clean(ref.artifact_uri);
        const name = uri.split("/").pop() || uri;
        const mime = clean(ref.mime_type);
        const imageSuffix = /\.(png|jpe?g|webp|gif)$/i.test(name);
        const isImage = mime.startsWith("image/") || imageSuffix;
        const previewSrc = isImage ? `/artifacts:raw?uri=${encodeURIComponent(uri)}` : undefined;
        const preset = /\.json$/.test(name) ? "default" : /\.md$/.test(name) ? "markdown" : /\.(zip|tar|gz)$/.test(name) ? "zip" : /\.pdf$/.test(name) ? "pdf" : isImage ? "image" : "default";
        return (
          <FileCard
            key={`${name}-${index}`}
            name={name}
            byte={Number(ref.byte_count || 0) || undefined}
            size="small"
            icon={preset}
            type={isImage ? "image" : "file"}
            src={previewSrc}
            description={
              <Space size={6} wrap>
                {isImage ? <Tag color="processing">{L("generated.screenshot")}</Tag> : null}
                {clean(ref.artifact_kind) ? <span className="conv-muted">{clean(ref.artifact_kind)}</span> : null}
                {mime ? <span className="conv-muted">{mime}</span> : null}
                {formatBytes(ref.byte_count) ? <span className="conv-muted">{formatBytes(ref.byte_count)}</span> : null}
              </Space>
            }
          />
        );
      })}
      <Typography.Text type="secondary" className="conv-hint">
        {L("conv.artifact.hint")}
      </Typography.Text>
    </div>
  );
}

type ToolRunCardProps = {
  toolId: string;
  status: string;
  durationMs: unknown;
  intent: string;
  summary: string;
  argumentsPreview: Record<string, unknown> | null;
  command: string;
  returncode: unknown;
  keyFacts: Array<Record<string, unknown>>;
  findings: Array<Record<string, unknown>>;
  artifacts: Array<Record<string, unknown>>;
  evidenceIds: string[];
  failureReason: string;
  rawPreview: string;
  targetLabel: string;
  L: PartLocalizer;
};

export function ToolRunCard({
  toolId,
  status,
  durationMs,
  intent,
  summary,
  argumentsPreview,
  command,
  returncode,
  keyFacts,
  findings,
  artifacts,
  evidenceIds,
  failureReason,
  rawPreview,
  targetLabel,
  L,
}: ToolRunCardProps) {
  const failed = /fail|error|timeout/i.test(status) || /fail|error/i.test(failureReason);
  const headline = clean(summary) || clean(intent) || "";
  const facts = keyFacts.slice(0, 4);
  const parsed = findings.slice(0, 3);
  const detail = (
    <Space orientation="vertical" size={12} style={{ width: "100%" }}>
      {intent ? (
        <div className="conv-field">
          <span className="conv-field-label">{L("conversation.execution.modelIntent")}</span>
          <span className="conv-field-value">{intent}</span>
        </div>
      ) : null}
      {targetLabel ? (
        <div className="conv-field">
          <span className="conv-field-label">{L("conv.tool.target")}</span>
          <span className="conv-field-value">{targetLabel}</span>
        </div>
      ) : null}
      {argumentsPreview ? (
        <div className="conv-field">
          <span className="conv-field-label">{L("conversation.execution.requestArguments")}</span>
          <ArgumentTable args={argumentsPreview} L={L} />
        </div>
      ) : null}
      {command ? (
        <div className="conv-field">
          <span className="conv-field-label">{L("conversation.execution.actualCommand")}</span>
          <CodeHighlighter lang="bash">{command}</CodeHighlighter>
        </div>
      ) : null}
      {returncode !== null && returncode !== undefined && returncode !== "" ? (
        <div className="conv-field">
          <span className="conv-field-label">{L("conversation.execution.exitCode")}</span>
          <span className="conv-field-value">{String(returncode)}</span>
        </div>
      ) : null}
      {failed && failureReason ? (
        <div className="conv-field">
          <span className="conv-field-label">{L("conv.failure.reason")}</span>
          <span className="conv-field-value conv-danger">{failureReason}</span>
        </div>
      ) : null}
      {facts.length ? (
        <div className="conv-field">
          <span className="conv-field-label">{L("conv.tool.keyFacts")}</span>
          <Space wrap size={6}>
            {facts.map((fact, index) => (
              <Tag key={`fact-${index}`}>{trimTail(fact.label || fact.type || fact.tool_id || JSON.stringify(fact), 56)}</Tag>
            ))}
          </Space>
        </div>
      ) : null}
      {parsed.length ? (
        <div className="conv-field">
          <span className="conv-field-label">{L("conversation.execution.parsedFindings")}</span>
          <Space wrap size={6}>
            {parsed.map((finding, index) => (
              <Tag key={`finding-${index}`} color="processing">
                {trimTail(finding.title || finding.finding_type || finding.type || JSON.stringify(finding), 64)}
              </Tag>
            ))}
          </Space>
        </div>
      ) : null}
      <ArtifactCardList refs={artifacts} L={L} />
      {evidenceIds.length ? (
        <div className="conv-field">
          <span className="conv-field-label">{L("conversation.execution.evidence")}</span>
          <Space wrap size={6}>
            {evidenceIds.slice(0, 6).map((id) => (
              <Tag key={id}>{L("conv.evidence.reference")}</Tag>
            ))}
          </Space>
        </div>
      ) : null}
      {rawPreview ? (
        <Collapse
          size="small"
          className="conv-raw-collapse"
          items={[
            {
              key: "raw",
              label: L("conv.tool.rawOutput"),
              children: <pre className="conv-raw-pre">{rawPreview}</pre>,
            },
          ]}
        />
      ) : null}
    </Space>
  );
  const body = headline && !looksLikeStructuredBlob(headline) ? <MarkdownBlock text={headline} /> : null;
  return (
    <div className={`conv-tool-card${failed ? " is-failed" : ""}`}>
      <ToolHeader toolId={toolId} status={status} duration={durationMs} L={L} />
      {body ?? <span className="conv-muted">{L("conv.tool.summaryFallback")}</span>}
      <Collapse
        size="small"
        className="conv-detail-collapse"
        items={[{ key: "detail", label: L("conv.tool.detail"), children: detail }]}
      />
    </div>
  );
}

export function EvidenceJudgeList({
  items,
  L,
}: {
  items: Array<Record<string, unknown>>;
  L: PartLocalizer;
}) {
  if (!items.length) return null;
  const sources = items.slice(0, 10).map((item, index) => {
    const status = clean(item.status);
    const channel = humanizeChannelLabel(item.channel_finding_id || item.channel || item.evidence_level || item.level);
    const reason = clean(item.reason || item.summary);
    return {
      key: `${channel || "evidence"}-${index}`,
      title: `${evidenceStatusLabel(status, L)}${channel ? ` · ${trimTail(channel, 48)}` : ""}`,
      description: reason ? trimTail(reason, 160) : undefined,
    };
  });
  const counts = items.reduce<Record<string, number>>((acc, item) => {
    const key = evidenceStatusLabel(clean(item.status), L) || L("generated.evidence");
    acc[key] = (acc[key] || 0) + 1;
    return acc;
  }, {});
  return (
    <div className="conv-evidence-block">
      <Space wrap size={6}>
        {Object.entries(counts).map(([label, count]) => (
          <Tag key={label} color={label === L("conv.evidence.confirmed") ? "success" : label === L("conv.evidence.refuted") ? "default" : "warning"}>
            {label} · {count}
          </Tag>
        ))}
      </Space>
      <Sources
        items={sources}
        title={L("conv.evidence.details")}
        defaultExpanded={false}
        popoverOverlayWidth={420}
      />
    </div>
  );
}

export function RepairActionList({ items, L }: { items: string[]; L: PartLocalizer }) {
  // `humanizeRepairAction` trims the tail for the list; the title keeps the whole action so a
  // reader does not have to guess what the line cut off.
  const rows = items
    .map((item) => ({ text: humanizeRepairAction(item, L), full: rawText(item).trim() }))
    .filter((row) => Boolean(row.text));
  if (!rows.length) return null;
  return (
    <ul className="conv-repair-list">
      {rows.slice(0, 8).map((row, index) => (
        <li key={`${row.text}-${index}`} title={row.full}>
          {row.text}
        </li>
      ))}
    </ul>
  );
}

export function SubagentCard({
  title,
  objective,
  role,
  phase,
  parentLabel,
  evidenceCount,
  toolBudget,
  L,
}: {
  title: string;
  objective: string;
  role: string;
  phase: string;
  parentLabel: string;
  evidenceCount: number;
  toolBudget: number;
  L: PartLocalizer;
}) {
  const meta: ReactNode[] = [];
  if (role) meta.push(<Tag key="role">{role}</Tag>);
  if (phase) meta.push(<Tag key="phase" color="processing">{phase}</Tag>);
  if (toolBudget > 0) meta.push(<Tag key="budget">{L("conv.subagent.budgetValue", { count: toolBudget })}</Tag>);
  if (evidenceCount > 0) meta.push(<Tag key="evidence">{L("conv.subagent.evidenceRefs")} {evidenceCount}</Tag>);
  if (parentLabel) meta.push(<Tag key="parent">{L("conv.subagent.parent")}: {parentLabel}</Tag>);
  return (
    <div className="conv-subagent-card">
      <div className="conv-subagent-head">
        <Tag color="blue">{L("conv.subagent.title")}</Tag>
        <strong>{title}</strong>
      </div>
      {meta.length ? <Space wrap size={6}>{meta}</Space> : null}
      {objective ? (
        <div className="conv-field">
          <span className="conv-field-label">{L("conv.subagent.objective")}</span>
          <span className="conv-field-value">{objective}</span>
        </div>
      ) : null}
    </div>
  );
}

export type StepChainEntry = {
  key: string;
  title: string;
  description?: string;
  status: "success" | "loading" | "error" | "abort";
  detail?: string;
};

export function StepChainCard({ entries, L }: { entries: StepChainEntry[]; L: PartLocalizer }) {
  if (!entries.length) return null;
  return (
    <div className="conv-step-chain">
      <div className="conv-step-title">{L("conv.step.title")}</div>
      <ThoughtChain
        line="dashed"
        items={entries.slice(-12).map((entry) => ({
          key: entry.key,
          title: entry.title,
          description: entry.description ? sanitizeMainCopy(entry.description) : undefined,
          content: entry.detail ? <MarkdownBlock text={entry.detail} /> : undefined,
          status: entry.status,
          collapsible: Boolean(entry.detail),
        }))}
      />
    </div>
  );
}

export function ReasoningBlock({ text, streaming, L }: { text: string; streaming?: boolean; L: PartLocalizer }) {
  const value = rawText(text).trim();
  if (!value) return null;
  return (
    <Think
      className="conv-think"
      title={L("generated.modelThinking")}
      loading={streaming ? L("conv.think.running") : undefined}
      blink={streaming}
      defaultExpanded={Boolean(streaming)}
    >
      <MarkdownBlock text={value} />
    </Think>
  );
}

export function NoticeCard({
  tone,
  title,
  detail,
  meta,
  L,
}: {
  tone: "info" | "warn" | "danger" | "ok";
  title: string;
  detail?: string;
  meta?: string;
  L: PartLocalizer;
}) {
  return (
    <div className={`conv-notice is-${tone}`}>
      <div className="conv-notice-head">
        <strong>{title}</strong>
        {meta ? <span className="conv-muted">{meta}</span> : null}
      </div>
      {detail ? <MarkdownBlock text={detail} /> : null}
    </div>
  );
}

export function FailureCard({
  title,
  reason,
  category,
  retryable,
  attempts,
  retryLabel,
  L,
}: {
  title: string;
  reason: string;
  category: string;
  retryable: boolean;
  attempts: number;
  retryLabel: string;
  L: PartLocalizer;
}) {
  const rows: Array<[string, ReactNode]> = [];
  if (category) rows.push([L("conversation.execution.failureCategory"), category]);
  rows.push([L("conv.failure.retry"), attempts > 0 ? L("conv.failure.attempts", { count: attempts }) : L("conv.failure.noRetry")]);
  rows.push([L("conv.failure.retryable"), retryable ? L("conv.failure.yes") : L("conv.failure.no")]);
  if (retryLabel) rows.push([L("generated.next"), retryLabel]);
  return (
    <div className="conv-failure-card">
      <div className="conv-failure-head">
        <Tag color="error">{L("generated.failed")}</Tag>
        <strong>{title}</strong>
      </div>
      {reason ? <MarkdownBlock text={reason} /> : null}
      <Descriptions size="small" column={1} items={rows.map(([label, children], index) => ({ key: String(index), label, children }))} />
    </div>
  );
}

export function EmptyHint({ text }: { text: string }) {
  return <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={text} />;
}

export function useStableList<T>(items: T[]): T[] {
  return useMemo(() => items, [items]);
}

export function PartFrame({ children, style }: { children: ReactNode; style?: CSSProperties }) {
  return <div className="conv-part-frame" style={style}>{children}</div>;
}

export { HIDDEN_TOOL_IDS };
