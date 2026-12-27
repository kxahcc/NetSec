import { Alert, InputNumber, Modal, Space, Tag, Typography } from "antd";
import { useEffect, useMemo, useState } from "react";

import { useI18n } from "../i18n";
import { formatCount } from "../product/number-format";
import { userFacingErrorMessage } from "../product/error-message";
import type { RuntimeV3RunSummary } from "../types/runtime-v3";
import { formatRuntimeV3Cost } from "./runtime-v3-format";

const { Text } = Typography;

type BudgetKey =
  | "max_cost_usd"
  | "max_uncached_tokens"
  | "max_tool_calls"
  | "max_total_tokens"
  | "max_steps";

type AdditionDraft = Record<BudgetKey, number | null>;

export interface RuntimeV3BudgetExtensionRequest {
  reason: string;
  max_steps?: number;
  max_cost_usd?: number;
  max_uncached_tokens?: number;
  max_tool_calls?: number;
  max_total_tokens?: number;
}

const EMPTY_DRAFT: AdditionDraft = {
  max_cost_usd: null,
  max_uncached_tokens: null,
  max_tool_calls: null,
  max_total_tokens: null,
  max_steps: null,
};

const BUDGET_KEYS: BudgetKey[] = [
  "max_cost_usd",
  "max_uncached_tokens",
  "max_tool_calls",
  "max_total_tokens",
  "max_steps",
];

function positive(value: unknown): number | null {
  const number = Number(value);
  return Number.isFinite(number) && number > 0 ? number : null;
}

function summaryCaps(summary: RuntimeV3RunSummary): Record<BudgetKey, number | null> {
  return {
    max_cost_usd: positive(summary.max_cost_usd),
    max_uncached_tokens: positive(summary.max_uncached_tokens),
    max_tool_calls: positive(summary.max_tool_calls),
    max_total_tokens: positive(summary.max_total_tokens),
    max_steps: positive(summary.max_steps),
  };
}

function summaryUsage(summary: RuntimeV3RunSummary): Record<BudgetKey, number> {
  const prompt = Number(summary.prompt_tokens || 0);
  const completion = Number(summary.completion_tokens || 0);
  return {
    max_cost_usd: Number(summary.estimated_cost_usd || 0),
    max_uncached_tokens: Number(summary.uncached_prompt_tokens || 0) + completion,
    max_tool_calls: Number(summary.tool_call_count || 0),
    max_total_tokens: prompt + completion,
    max_steps: Number(summary.turn_count || 0),
  };
}

function suggestedAddition(key: BudgetKey, cap: number): number {
  if (key === "max_cost_usd") return Math.max(0.01, Number((cap * 0.5).toFixed(4)));
  if (key === "max_steps") return Math.max(4, Math.ceil(cap * 0.25));
  return Math.max(1, Math.ceil(cap * 0.5));
}

function initialDraft(summary: RuntimeV3RunSummary): AdditionDraft {
  const caps = summaryCaps(summary);
  const usage = summaryUsage(summary);
  const next = { ...EMPTY_DRAFT };
  for (const key of BUDGET_KEYS) {
    const cap = caps[key];
    if (cap && usage[key] >= cap * 0.75) next[key] = suggestedAddition(key, cap);
  }
  return next;
}

function formatted(key: BudgetKey, value: number): string {
  return key === "max_cost_usd" ? formatRuntimeV3Cost(value) : formatCount(value);
}

export function RuntimeV3BudgetExtensionModal({
  open,
  summary,
  submitting,
  error,
  onCancel,
  onSubmit,
}: {
  open: boolean;
  summary: RuntimeV3RunSummary;
  submitting: boolean;
  error: Error | null;
  onCancel: () => void;
  onSubmit: (payload: RuntimeV3BudgetExtensionRequest) => void;
}) {
  const { L } = useI18n();
  const [draft, setDraft] = useState<AdditionDraft>(EMPTY_DRAFT);
  const [localError, setLocalError] = useState("");
  const caps = useMemo(() => summaryCaps(summary), [summary]);
  const usage = useMemo(() => summaryUsage(summary), [summary]);

  useEffect(() => {
    if (!open) return;
    setDraft(initialDraft(summary));
    setLocalError("");
  }, [open, summary.run_id, summary.revision]);

  const labels: Record<BudgetKey, string> = {
    max_cost_usd: L("runtimeV3.run.budgetCostLimit"),
    max_uncached_tokens: L("runtimeV3.run.budgetUncachedLimit"),
    max_tool_calls: L("runtimeV3.run.budgetToolsLimit"),
    max_total_tokens: L("runtimeV3.run.budgetTotalTokens"),
    max_steps: L("runtimeV3.run.budgetSteps"),
  };
  const units: Record<BudgetKey, string> = {
    max_cost_usd: "USD",
    max_uncached_tokens: L("runtimeV3.run.unitTokens"),
    max_tool_calls: L("runtimeV3.run.unitCalls"),
    max_total_tokens: L("runtimeV3.run.unitTokens"),
    max_steps: L("runtimeV3.run.unitSteps"),
  };
  const finiteCount = BUDGET_KEYS.filter((key) => caps[key]).length;

  const submit = () => {
    const payload: RuntimeV3BudgetExtensionRequest = {
      reason: "operator_budget_extension",
    };
    let changed = false;
    for (const key of BUDGET_KEYS) {
      const addition = Number(draft[key] || 0);
      const cap = caps[key];
      if (!cap || !Number.isFinite(addition) || addition <= 0) continue;
      changed = true;
      if (key === "max_cost_usd") {
        payload.max_cost_usd = Number((cap + addition).toFixed(6));
      } else {
        payload[key] = Math.ceil(cap + addition);
      }
    }
    if (!changed) {
      setLocalError(L("runtimeV3.run.budgetAddRequired"));
      return;
    }
    setLocalError("");
    onSubmit(payload);
  };

  return (
    <Modal
      open={open}
      title={L("runtimeV3.run.topUpTitle")}
      okText={L("runtimeV3.run.topUpSubmit")}
      cancelText={L("runtimeV3.run.topUpCancel")}
      confirmLoading={submitting}
      destroyOnHidden
      width={680}
      onCancel={onCancel}
      onOk={submit}
    >
      <Text type="secondary">{L("runtimeV3.run.topUpHint")}</Text>
      {localError || error ? (
        <Alert
          type="error"
          showIcon
          style={{ marginTop: 12 }}
          title={localError || userFacingErrorMessage(error, L)}
        />
      ) : null}
      {finiteCount === 0 ? (
        <Alert
          type="warning"
          showIcon
          style={{ marginTop: 12 }}
          title={L("runtimeV3.run.budgetUnlimitedHint")}
        />
      ) : (
        <div className="runtime-v3-budget-extension-grid">
          {BUDGET_KEYS.map((key) => {
            const cap = caps[key];
            return (
              <div className="runtime-v3-budget-extension-row" key={key}>
                <div className="runtime-v3-budget-extension-copy">
                  <Text strong>{labels[key]}</Text>
                  <Space size={6} wrap>
                    <Text type="secondary">{L("runtimeV3.run.budgetUsed")}</Text>
                    <Text>{formatted(key, usage[key])}</Text>
                    {cap ? (
                      <Text type="secondary">/ {formatted(key, cap)}</Text>
                    ) : (
                      <Tag>{L("runtimeV3.run.budgetUnlimited")}</Tag>
                    )}
                  </Space>
                </div>
                {cap ? (
                  <label className="runtime-v3-budget-add-field">
                    <span>{L("runtimeV3.run.budgetAdd")}</span>
                    <InputNumber
                      aria-label={`${L("runtimeV3.run.budgetAdd")} ${labels[key]}`}
                      min={0}
                      precision={key === "max_cost_usd" ? 4 : 0}
                      step={key === "max_cost_usd" ? 0.01 : 10}
                      addonAfter={units[key]}
                      value={draft[key] ?? undefined}
                      placeholder="0"
                      style={{ width: "100%" }}
                      onChange={(value) => setDraft((current) => ({
                        ...current,
                        [key]: value == null ? null : Number(value),
                      }))}
                    />
                  </label>
                ) : (
                  <Tag>{L("runtimeV3.run.budgetUnlimited")}</Tag>
                )}
              </div>
            );
          })}
        </div>
      )}
    </Modal>
  );
}
