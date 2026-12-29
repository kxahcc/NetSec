import { Alert, Button, Drawer, Pagination, Select, Space, Tag } from "antd";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useMemo, useState } from "react";

import { useI18n } from "../i18n";
import { userFacingErrorMessage } from "../product/error-message";
import { productApi } from "../product/product-api";
import { productQueryKeys } from "../product/product-query-keys";
import { usePaging } from "../product/table-paging";
import type {
  NormalizedCapabilityResult,
  ProjectCapabilityResultsResponse,
} from "../types/product-v3";
import {
  DOMAIN_RESULT_FILTER_GROUPS,
  domainResultGroup,
  domainResultGroupLabel,
  type DomainResultGroup,
} from "./domain-result-registry";
import {
  CapabilityResultEmpty,
} from "./domain-result-panel";
import { ProductResultPanel } from "./product-result-panel";
import { ProductLoadingPanel } from "./product-state-panel";
import {
  runtimeV3CapabilityLabel,
  runtimeV3ObservationKindLabel,
} from "./runtime-v3-format";

export const CAPABILITY_RESULTS_LIMIT = 500;

export interface ProjectCapabilityResultQueryOptions {
  resultKind?: string;
  capabilityId?: string;
  assetType?: string;
  assetValue?: string;
  limit?: number;
  enabled?: boolean;
}

export function useProjectCapabilityResults(
  projectId: string,
  runId = "",
  live = true,
  filters: ProjectCapabilityResultQueryOptions = {},
) {
  const limit = filters.limit ?? CAPABILITY_RESULTS_LIMIT;
  return useQuery<ProjectCapabilityResultsResponse>({
    queryKey: productQueryKeys.capabilityResults(projectId, runId, {
      result_kind: filters.resultKind || "",
      capability_id: filters.capabilityId || "",
      asset_type: filters.assetType || "",
      asset_value: filters.assetValue || "",
      limit,
    }),
    queryFn: () =>
      productApi.getProjectCapabilityResults(projectId, {
        runId: runId || undefined,
        resultKind: filters.resultKind || undefined,
        capabilityId: filters.capabilityId || undefined,
        assetType: filters.assetType || undefined,
        assetValue: filters.assetValue || undefined,
        limit,
      }),
    enabled: Boolean(projectId) && filters.enabled !== false,
    retry: false,
    refetchInterval: live && !runId ? 8000 : false,
  });
}

export function useProjectAssetCapabilityResults(
  projectId: string,
  assetType: string,
  assetValue: string,
) {
  return useProjectCapabilityResults(projectId, "", true, {
    assetType,
    assetValue,
    limit: 100,
    enabled: Boolean(assetType && assetValue),
  });
}

export function CapabilityResultsWorkspace({
  projectId,
  runId = "",
  runLabels,
  onOpenRun,
  live = true,
  emptyTitle,
  emptyHint,
}: {
  projectId: string;
  runId?: string;
  runLabels?: Map<string, string>;
  onOpenRun?: (runId: string) => void;
  live?: boolean;
  emptyTitle?: string;
  emptyHint?: string;
}) {
  const { L } = useI18n();
  const [group, setGroup] = useState<DomainResultGroup | "">("");
  const [kind, setKind] = useState("");
  const [capability, setCapability] = useState("");
  const [runFilter, setRunFilter] = useState("");
  const [selected, setSelected] = useState<NormalizedCapabilityResult | null>(null);
  const facetQuery = useProjectCapabilityResults(projectId, runId, live);
  const hasServerFilter = Boolean(kind || capability || runFilter);
  const filteredQuery = useProjectCapabilityResults(
    projectId,
    runFilter || runId,
    live && hasServerFilter,
    {
      resultKind: kind || undefined,
      capabilityId: capability || undefined,
      limit: CAPABILITY_RESULTS_LIMIT,
      enabled: hasServerFilter,
    },
  );
  const query = hasServerFilter ? filteredQuery : facetQuery;
  const paging = usePaging(
    12,
    (total) => L("g54c.result.count", { count: total }),
    { showSizeChanger: false },
  );
  const results = query.data?.results || [];
  const facetResults = facetQuery.data?.results || [];
  const groupCounts = useMemo(() => {
    const counts = new Map<DomainResultGroup, number>();
    for (const item of facetResults) {
      const current = domainResultGroup(item.result_kind, item.capability_id);
      counts.set(current, (counts.get(current) || 0) + 1);
    }
    return counts;
  }, [facetResults]);
  const kindOptions = useMemo(() => {
    const values = new Set<string>();
    for (const item of facetResults) {
      if (group && domainResultGroup(item.result_kind, item.capability_id) !== group) continue;
      values.add(item.result_kind);
    }
    return Array.from(values).sort();
  }, [facetResults, group]);
  const capabilityOptions = useMemo(() => {
    const values = new Map<string, number>();
    for (const item of facetResults) {
      if (group && domainResultGroup(item.result_kind, item.capability_id) !== group) continue;
      if (kind && item.result_kind !== kind) continue;
      values.set(item.capability_id, (values.get(item.capability_id) || 0) + 1);
    }
    return Array.from(values.entries()).sort(([left], [right]) => left.localeCompare(right));
  }, [facetResults, group, kind]);
  const runOptions = useMemo(() => {
    const values = new Set<string>();
    for (const item of facetResults) {
      if (group && domainResultGroup(item.result_kind, item.capability_id) !== group) continue;
      if (kind && item.result_kind !== kind) continue;
      if (capability && item.capability_id !== capability) continue;
      values.add(item.run_id);
    }
    return Array.from(values).sort();
  }, [capability, facetResults, group, kind]);
  const filtered = useMemo(() => {
    return results
      .filter((item) => !group || domainResultGroup(item.result_kind, item.capability_id) === group)
      .filter((item) => !kind || item.result_kind === kind)
      .filter((item) => !capability || item.capability_id === capability)
      .filter((item) => !runFilter || item.run_id === runFilter)
      .sort((left, right) => right.observed_at.localeCompare(left.observed_at));
  }, [capability, group, kind, results, runFilter]);
  useEffect(() => {
    setGroup("");
    setKind("");
    setCapability("");
    setRunFilter("");
    setSelected(null);
    paging.reset();
  }, [paging.reset, projectId, runId]);

  useEffect(() => {
    paging.clampTo(filtered.length);
  }, [filtered.length, paging.clampTo]);
  const start = (paging.page - 1) * paging.pageSize;
  const pageResults = filtered.slice(start, start + paging.pageSize);
  const truncation = query.data
    ? Math.max(0, Number(query.data.total || 0) - results.length)
    : 0;

  if (query.isLoading && !results.length) {
    return <ProductLoadingPanel label={L("r3.state.loadingTitle")} />;
  }
  if (query.isError) {
    return (
      <Alert
        type="warning"
        showIcon
        title={L("r3.state.failedTitle")}
        description={userFacingErrorMessage(query.error, L)}
        action={<Button size="small" onClick={() => void query.refetch()}>{L("r3.common.retry")}</Button>}
      />
    );
  }
  if (!results.length) {
    return (
      <CapabilityResultEmpty
        title={emptyTitle || L("g54c.result.noResultsTitle")}
        hint={emptyHint || L("g54c.result.noResultsHint")}
      />
    );
  }

  return (
    <div className="g54c-results-workspace">
      <p className="eyebrow">{L("g54c.result.eyebrow")}</p>
      <p className="g54c-results-description">{L("g54c.result.description")}</p>
      <div className="g54c-results-toolbar">
        <Select
          aria-label={L("g54c.result.filterGroup")}
          allowClear
          value={group || undefined}
          placeholder={L("g54c.result.filterGroup")}
          options={DOMAIN_RESULT_FILTER_GROUPS.filter((item) => groupCounts.has(item)).map((item) => ({
            value: item,
            label: `${domainResultGroupLabel(L, item)} · ${groupCounts.get(item) || 0}`,
          }))}
          onChange={(value) => {
            setGroup((value as DomainResultGroup | undefined) || "");
            setKind("");
            setCapability("");
            setRunFilter("");
            paging.reset();
          }}
        />
        <Select
          aria-label={L("g54c.result.filterKind")}
          allowClear
          value={kind || undefined}
          placeholder={L("g54c.result.filterKind")}
          options={kindOptions.map((value) => ({ value, label: runtimeV3ObservationKindLabel(L, value) }))}
          onChange={(value) => {
            setKind(value || "");
            setCapability("");
            setRunFilter("");
            paging.reset();
          }}
        />
        <Select
          aria-label={L("g54c.result.filterCapability")}
          allowClear
          showSearch
          optionFilterProp="label"
          value={capability || undefined}
          placeholder={L("g54c.result.filterCapability")}
          options={capabilityOptions.map(([value, count]) => ({
            value,
            label: `${runtimeV3CapabilityLabel(L, value)} · ${count}`,
          }))}
          onChange={(value) => {
            setCapability(value || "");
            setRunFilter("");
            paging.reset();
          }}
        />
        {!runId ? (
          <Select
            aria-label={L("g54c.result.filterRun")}
            allowClear
            showSearch
            optionFilterProp="label"
            value={runFilter || undefined}
            placeholder={L("g54c.result.filterRun")}
            options={runOptions.map((value) => ({
              value,
              label: runLabels?.get(value) || L("runtimeV3.run.fallbackTitle"),
            }))}
            onChange={(value) => {
              setRunFilter(value || "");
              paging.reset();
            }}
          />
        ) : null}
      </div>
      {truncation > 0 ? (
        <Alert
          type="warning"
          showIcon
          title={L("g54c.result.truncatedHint", {
            count: results.length,
            total: query.data?.total || results.length,
          })}
        />
      ) : null}
      {!filtered.length ? (
        <CapabilityResultEmpty
          title={L("g54c.result.noMatchingTitle")}
          hint={L("g54c.result.noMatchingHint")}
        />
      ) : (
        <>
          <div className="g54c-result-grid">
            {pageResults.map((result) => (
              <ProductResultPanel
                density="compact"
                key={result.result_id}
                result={result}
                onOpenDetail={() => setSelected(result)}
              />
            ))}
          </div>
          {filtered.length > paging.pageSize ? (
            <div className="g54c-results-paging">
              <Pagination {...paging.pagination} total={filtered.length} />
            </div>
          ) : null}
        </>
      )}
      <Drawer
        open={Boolean(selected)}
        size="min(720px, 96vw)"
        title={L("g54c.result.detailTitle")}
        onClose={() => setSelected(null)}
        destroyOnHidden
      >
        {selected ? (
          <Space direction="vertical" size="middle" className="g54c-result-drawer">
            {onOpenRun ? (
              <Button size="small" onClick={() => onOpenRun(selected.run_id)}>
                {L("v43.reports.findings.openRun")}
              </Button>
            ) : null}
            <ProductResultPanel density="full" result={selected} />
          </Space>
        ) : null}
      </Drawer>
    </div>
  );
}

export function RunCapabilityResultsPanel({
  projectId,
  runId,
}: {
  projectId: string;
  runId: string;
}) {
  const { L } = useI18n();
  if (!projectId || !runId) {
    return <CapabilityResultEmpty title={L("g54c.result.noResultsTitle")} hint={L("g54c.result.noResultsHint")} />;
  }
  return (
    <CapabilityResultsWorkspace
      projectId={projectId}
      runId={runId}
      live={false}
      emptyTitle={L("g54c.result.noResultsTitle")}
      emptyHint={L("g54c.result.noResultsHint")}
    />
  );
}
