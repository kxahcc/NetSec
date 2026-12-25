import { useQuery } from "@tanstack/react-query";
import { useEffect, useMemo, useState } from "react";

import { api } from "../../api";
import type { ProductView } from "../../types/product-v3";
import type { RuntimeV3CatalogResponse } from "../../types/runtime-v3";
import type {
  AgentContinuityMode,
  AgentTargetContext,
} from "./AgentRunContextControls";

export function useAgentRunContext({
  currentProject,
  onContextChanged,
}: {
  currentProject: ProductView | null;
  onContextChanged: () => void;
}) {
  const projectId = currentProject?.project_id || "";
  const [targetContext, setTargetContext] = useState<AgentTargetContext>("lab");
  const [continuityMode, setContinuityMode] = useState<AgentContinuityMode>("single_run");
  const [adapterId, setAdapterId] = useState("");

  const catalogQuery = useQuery({
    queryKey: ["runtime-v3-catalog", projectId],
    queryFn: () => api.runtimeV3Catalog(projectId) as Promise<RuntimeV3CatalogResponse>,
    enabled: Boolean(projectId) && targetContext === "competition",
    staleTime: 60_000,
  });
  const adapters = useMemo(
    () => (catalogQuery.data?.adapters || []).filter((item) => item.available !== false),
    [catalogQuery.data?.adapters],
  );
  const selectedAdapter = useMemo(
    () => adapters.find((item) => item.adapter_id === adapterId) || null,
    [adapterId, adapters],
  );
  const blocked = targetContext === "competition" && !selectedAdapter;

  useEffect(() => {
    const defaults = currentProject?.config_snapshot.scope_snapshot;
    setTargetContext(defaults?.default_target_context || "lab");
    setContinuityMode(defaults?.default_continuity_mode || "single_run");
    setAdapterId("");
  }, [
    currentProject?.config_snapshot.config_snapshot_id,
    currentProject?.config_snapshot.scope_snapshot.default_target_context,
    currentProject?.config_snapshot.scope_snapshot.default_continuity_mode,
    projectId,
  ]);

  useEffect(() => {
    if (targetContext !== "competition") {
      setAdapterId("");
      return;
    }
    if (
      adapterId
      && catalogQuery.isSuccess
      && !adapters.some((item) => item.adapter_id === adapterId)
    ) {
      setAdapterId("");
    }
  }, [adapterId, adapters, catalogQuery.isSuccess, targetContext]);

  const changeTargetContext = (value: AgentTargetContext) => {
    setTargetContext(value);
    onContextChanged();
  };
  const changeContinuityMode = (value: AgentContinuityMode) => {
    setContinuityMode(value);
    onContextChanged();
  };
  const changeAdapter = (value: string) => {
    setAdapterId(value);
    onContextChanged();
  };

  return {
    blocked,
    targetContext,
    continuityMode,
    requestContext: {
      target_context: targetContext,
      continuity_mode: continuityMode,
      ...(targetContext === "competition" && selectedAdapter
        ? {
            adapter_id: selectedAdapter.adapter_id,
            task_type: selectedAdapter.task_type,
          }
        : {}),
    },
    viewProps: {
      targetContext,
      continuityMode,
      adapterId,
      adapters,
      loadingAdapters: catalogQuery.isLoading,
      onTargetContextChange: changeTargetContext,
      onContinuityModeChange: changeContinuityMode,
      onAdapterChange: changeAdapter,
    },
  };
}
