import { useQuery } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";

import { api } from "../../api";
import {
  runtimeV3EnvironmentKindLabel,
  runtimeV3EnvironmentProfileLabel,
  runtimeV3PackLabel,
} from "../../components/runtime-v3-format";
import { useI18n } from "../../i18n";
import { productApi } from "../../product/product-api";
import { productQueryKeys } from "../../product/product-query-keys";
import type {
  ProductMemoryMode,
  ProductResourceOptions,
  ProductView,
  WorkSessionExecutionDefaults,
  WorkSessionRecord,
} from "../../types/product-v3";
import type { RuntimeV3CatalogResponse } from "../../types/runtime-v3";
import type { ModelProviderRoute } from "../../types/system";
import {
  allowedTaskPackIds,
  defaultTaskCapabilityPacks,
  taskEnvironmentOptions,
} from "../task-config/task-run-policy";
import type { TaskRunConfigurationFieldsProps } from "../task-config/TaskRunConfigurationFields";
import type { TaskRunBudgetValue } from "../task-config/TaskRunBudgetFields";
import {
  chooseTaskModel,
  filterTaskModelCatalog,
  taskModelChoiceIdForRoute,
  taskModelReasoningOptions,
  taskModelRoute,
  useTaskModelCatalog,
} from "../task-config/use-task-model-catalog";
import type {
  AgentContinuityMode,
  AgentTargetContext,
} from "./AgentRunContextControls";

export function useAgentRunContext({
  currentProject,
  currentSession,
  onContextChanged,
}: {
  currentProject: ProductView | null;
  currentSession: WorkSessionRecord | null;
  onContextChanged: () => void;
}) {
  const { L } = useI18n();
  const projectId = currentProject?.project_id || "";
  const [targetContext, setTargetContext] = useState<AgentTargetContext>("lab");
  const [continuityMode, setContinuityMode] = useState<AgentContinuityMode>("single_run");
  const [adapterId, setAdapterId] = useState("");
  const [environmentProfile, setEnvironmentProfile] = useState("");
  const [capabilityPacks, setCapabilityPacks] = useState<string[]>([]);
  const [modelChoiceId, setModelChoiceId] = useState("");
  const [reasoningEffort, setReasoningEffort] = useState("");
  const [maxSteps, setMaxSteps] = useState(96);
  const [budget, setBudget] = useState<TaskRunBudgetValue>({
    maxCostUsd: null,
    maxUncachedTokens: null,
    maxToolCalls: null,
  });
  const [memoryMode, setMemoryMode] = useState<"" | ProductMemoryMode>("");
  const [overrideOnly, setOverrideOnly] = useState(false);
  const initializedKeyRef = useRef("");

  const catalogQuery = useQuery({
    queryKey: ["runtime-v3-catalog", projectId],
    queryFn: () => api.runtimeV3Catalog(projectId) as Promise<RuntimeV3CatalogResponse>,
    enabled: Boolean(projectId),
    staleTime: 60_000,
  });
  const resourceOptionsQuery = useQuery({
    queryKey: productQueryKeys.resourceOptions(projectId),
    queryFn: () => productApi.resourceOptions(projectId) as Promise<ProductResourceOptions>,
    enabled: Boolean(projectId),
    staleTime: 30_000,
  });
  const modelCatalog = useTaskModelCatalog();
  const sessionDefaults = currentSession?.execution_defaults;
  const projectModelPolicy = currentProject?.config_snapshot.model_policy;
  const projectMemoryPolicy = currentProject?.config_snapshot.memory_policy;
  const memoryModeCeiling = projectMemoryPolicy?.mode || "read_write";

  const allowedModelRoutes = useMemo(() => {
    const sessionAllowed = sessionDefaults?.allowed_model_routes || [];
    return sessionAllowed.length
      ? sessionAllowed
      : projectModelPolicy?.allowed_model_routes || [];
  }, [projectModelPolicy?.allowed_model_routes, sessionDefaults?.allowed_model_routes]);
  const modelCatalogData = useMemo(
    () => filterTaskModelCatalog(modelCatalog.data, allowedModelRoutes),
    [allowedModelRoutes, modelCatalog.data],
  );
  const adapters = useMemo(
    () => (catalogQuery.data?.adapters || []).filter((item) => item.available !== false),
    [catalogQuery.data?.adapters],
  );
  const environments = useMemo(() => {
    const available = taskEnvironmentOptions(catalogQuery.data, resourceOptionsQuery.data);
    const sessionAllowed = sessionDefaults?.allowed_environment_profiles || [];
    return sessionAllowed.length
      ? available.filter((item) => sessionAllowed.includes(item.profile_id))
      : available;
  }, [
    catalogQuery.data,
    resourceOptionsQuery.data,
    sessionDefaults?.allowed_environment_profiles,
  ]);
  const allowedPacks = useMemo(() => {
    const available = allowedTaskPackIds(
      catalogQuery.data,
      resourceOptionsQuery.data,
      environmentProfile,
    );
    const sessionAllowed = sessionDefaults?.allowed_capability_packs || [];
    return sessionAllowed.length
      ? new Set([...available].filter((item) => sessionAllowed.includes(item)))
      : available;
  }, [
    catalogQuery.data,
    environmentProfile,
    resourceOptionsQuery.data,
    sessionDefaults?.allowed_capability_packs,
  ]);
  const environmentOptions = useMemo(
    () => environments.map((item) => ({
      value: item.profile_id,
      label: `${runtimeV3EnvironmentProfileLabel(L, item.profile_id)} · ${runtimeV3EnvironmentKindLabel(L, item.kind)}`,
    })),
    [L, environments],
  );
  const packOptions = useMemo(
    () => (catalogQuery.data?.capability_packs || [])
      .filter((pack) => allowedPacks.has(pack.pack_id))
      .map((pack) => ({
        value: pack.pack_id,
        label: `${runtimeV3PackLabel(L, pack.pack_id)} · ${pack.pack_id}`,
      })),
    [L, allowedPacks, catalogQuery.data?.capability_packs],
  );
  const selectedAdapter = useMemo(
    () => adapters.find((item) => item.adapter_id === adapterId) || null,
    [adapterId, adapters],
  );

  useEffect(() => {
    if (!currentProject || !catalogQuery.data || !resourceOptionsQuery.data) return;
    const sessionKey = currentSession
      ? `${currentSession.work_session_id}:${currentSession.current_version}`
      : "new";
    const key = [
      currentProject.project_id,
      currentProject.config_snapshot.config_snapshot_id,
      sessionKey,
      modelCatalogData?.choices.length || 0,
    ].join(":");
    if (initializedKeyRef.current === key) return;
    initializedKeyRef.current = key;
    const scopeDefaults = currentProject.config_snapshot.scope_snapshot;
    const preferredEnvironment = sessionDefaults?.environment_profile
      || currentProject.config_snapshot.default_environment_profile
      || resourceOptionsQuery.data.default_environment_profile
      || catalogQuery.data.default_environment_profile;
    const nextEnvironment = environments.some((item) => item.profile_id === preferredEnvironment)
      ? preferredEnvironment
      : environments[0]?.profile_id || "";
    const desiredModelRoute = sessionDefaults?.model_route
      || projectModelPolicy?.default_model_route
      || null;
    setTargetContext(scopeDefaults.default_target_context || "lab");
    setContinuityMode(scopeDefaults.default_continuity_mode || "single_run");
    setAdapterId("");
    setEnvironmentProfile(nextEnvironment);
    const preferredPacks = sessionDefaults?.capability_packs?.length
      ? sessionDefaults.capability_packs
      : defaultTaskCapabilityPacks(
          catalogQuery.data,
          resourceOptionsQuery.data,
          nextEnvironment,
        );
    const allowedForEnvironment = allowedTaskPackIds(
      catalogQuery.data,
      resourceOptionsQuery.data,
      nextEnvironment,
    );
    const sessionPackLimit = sessionDefaults?.allowed_capability_packs || [];
    setCapabilityPacks(preferredPacks.filter((pack) => (
      allowedForEnvironment.has(pack)
      && (!sessionPackLimit.length || sessionPackLimit.includes(pack))
    )));
    setModelChoiceId(taskModelChoiceIdForRoute(modelCatalogData, desiredModelRoute));
    setReasoningEffort(
      sessionDefaults?.reasoning_effort
      || projectModelPolicy?.default_reasoning_effort
      || "",
    );
    setMaxSteps(Number(
      sessionDefaults?.max_steps || catalogQuery.data.default_max_steps || 96,
    ));
    setBudget({
      maxCostUsd: sessionDefaults?.max_cost_usd ?? null,
      maxUncachedTokens: sessionDefaults?.max_uncached_tokens ?? null,
      maxToolCalls: sessionDefaults?.max_tool_calls ?? null,
    });
    setMemoryMode(sessionDefaults?.memory_policy?.mode || "");
  }, [
    catalogQuery.data,
    currentProject,
    currentSession,
    environments,
    modelCatalogData,
    projectModelPolicy?.default_model_route,
    projectModelPolicy?.default_reasoning_effort,
    resourceOptionsQuery.data,
    sessionDefaults,
  ]);

  useEffect(() => {
    if (
      targetContext === "competition"
      && adapterId
      && catalogQuery.isSuccess
      && !adapters.some((item) => item.adapter_id === adapterId)
    ) {
      setAdapterId("");
    }
    if (targetContext !== "competition") setAdapterId("");
  }, [adapterId, adapters, catalogQuery.isSuccess, targetContext]);

  useEffect(() => {
    if (
      catalogQuery.isSuccess
      && resourceOptionsQuery.isSuccess
      && environmentProfile
      && !environments.some((item) => item.profile_id === environmentProfile)
    ) {
      const nextEnvironment = environments[0]?.profile_id || "";
      setEnvironmentProfile(nextEnvironment);
      setCapabilityPacks(defaultTaskCapabilityPacks(
        catalogQuery.data,
        resourceOptionsQuery.data,
        nextEnvironment,
      ));
    }
  }, [
    catalogQuery.data,
    catalogQuery.isSuccess,
    environmentProfile,
    environments,
    resourceOptionsQuery.data,
    resourceOptionsQuery.isSuccess,
  ]);

  useEffect(() => {
    const next = capabilityPacks.filter((pack) => allowedPacks.has(pack));
    if (next.length !== capabilityPacks.length) setCapabilityPacks(next);
  }, [allowedPacks, capabilityPacks]);

  useEffect(() => {
    if (!modelCatalogData || !modelChoiceId) return;
    if (!modelCatalogData.choices.some((item) => item.choice_id === modelChoiceId)) {
      setModelChoiceId("");
    }
  }, [modelCatalogData, modelChoiceId]);

  const effectiveModel = chooseTaskModel(modelCatalogData, modelChoiceId);
  const allowedReasoning = taskModelReasoningOptions(effectiveModel);
  useEffect(() => {
    if (reasoningEffort && !allowedReasoning.includes(reasoningEffort)) {
      setReasoningEffort("");
    }
  }, [allowedReasoning, reasoningEffort]);

  useEffect(() => {
    const rank: Record<ProductMemoryMode, number> = {
      disabled: 0,
      read: 1,
      read_write: 2,
    };
    if (memoryMode && rank[memoryMode] > rank[memoryModeCeiling]) {
      setMemoryMode("");
    }
  }, [memoryMode, memoryModeCeiling]);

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
  const changeEnvironment = (value: string) => {
    setEnvironmentProfile(value);
    const allowedForEnvironment = allowedTaskPackIds(
      catalogQuery.data,
      resourceOptionsQuery.data,
      value,
    );
    const sessionAllowed = sessionDefaults?.allowed_capability_packs || [];
    setCapabilityPacks((current) => current.filter((pack) => (
      allowedForEnvironment.has(pack)
      && (!sessionAllowed.length || sessionAllowed.includes(pack))
    )));
    onContextChanged();
  };
  const changeModel = (patch: { modelChoiceId?: string; reasoningEffort?: string }) => {
    if (patch.modelChoiceId !== undefined) setModelChoiceId(patch.modelChoiceId);
    if (patch.reasoningEffort !== undefined) setReasoningEffort(patch.reasoningEffort);
    onContextChanged();
  };

  const loadingConfig = Boolean(projectId) && (
    catalogQuery.isLoading || resourceOptionsQuery.isLoading
  );
  const noEnvironment = Boolean(projectId)
    && catalogQuery.isSuccess
    && resourceOptionsQuery.isSuccess
    && environments.length === 0;
  const blockReason = loadingConfig
    ? "loading"
    : noEnvironment
      ? "no_environment"
      : targetContext === "competition" && !selectedAdapter
        ? "adapter_required"
        : "";
  const blocked = Boolean(blockReason);
  const selectedRoute: ModelProviderRoute | null = taskModelRoute(
    modelCatalogData,
    modelChoiceId,
  );
  const executionDefaults: WorkSessionExecutionDefaults = {
    model_route: selectedRoute,
    reasoning_effort: reasoningEffort,
    environment_profile: environmentProfile,
    capability_packs: capabilityPacks,
    max_steps: maxSteps,
    max_cost_usd: budget.maxCostUsd,
    max_uncached_tokens: budget.maxUncachedTokens,
    max_tool_calls: budget.maxToolCalls,
    allowed_model_routes: sessionDefaults?.allowed_model_routes || [],
    allowed_environment_profiles: sessionDefaults?.allowed_environment_profiles || [],
    allowed_capability_packs: sessionDefaults?.allowed_capability_packs || [],
    memory_policy: memoryMode ? { mode: memoryMode } : {},
  };
  const taskConfig: TaskRunConfigurationFieldsProps = {
    modelCatalog: modelCatalogData,
    modelLoading: modelCatalog.loading || modelCatalog.fetching,
    modelError: modelCatalog.error as Error | null,
    modelChoiceId,
    reasoningEffort,
    onModelChange: changeModel,
    environments,
    environmentProfile,
    environmentOptions,
    capabilityPacks,
    packOptions,
    maxSteps,
    maxStepsLimit: catalogQuery.data?.max_steps_limit || 10000,
    loading: loadingConfig,
    onEnvironmentChange: changeEnvironment,
    onCapabilityPacksChange: (value) => {
      setCapabilityPacks(value);
      onContextChanged();
    },
    onMaxStepsChange: (value) => {
      setMaxSteps(value);
      onContextChanged();
    },
    budget,
    onBudgetChange: (value) => {
      setBudget(value);
      onContextChanged();
    },
    memoryMode,
    memoryModeCeiling,
    onMemoryModeChange: (value) => {
      setMemoryMode(value);
      onContextChanged();
    },
  };
  const configRequest = {
    ...(environmentProfile ? { environment_profile: environmentProfile } : {}),
    ...(catalogQuery.isSuccess && resourceOptionsQuery.isSuccess
      ? { capability_packs: capabilityPacks }
      : {}),
    ...(maxSteps ? { max_steps: maxSteps } : {}),
    ...(selectedRoute ? { model_route: selectedRoute } : {}),
    ...(reasoningEffort ? { reasoning_effort: reasoningEffort } : {}),
    ...(budget.maxCostUsd != null ? { max_cost_usd: budget.maxCostUsd } : {}),
    ...(budget.maxUncachedTokens != null ? { max_uncached_tokens: budget.maxUncachedTokens } : {}),
    ...(budget.maxToolCalls != null ? { max_tool_calls: budget.maxToolCalls } : {}),
    ...(memoryMode ? { memory_policy: { mode: memoryMode } } : {}),
  };

  return {
    blocked,
    blockReason,
    overrideOnly,
    executionDefaults,
    targetContext,
    continuityMode,
    requestContext: {
      target_context: targetContext,
      continuity_mode: continuityMode,
      ...(overrideOnly ? configRequest : {}),
      ...(targetContext === "competition" && selectedAdapter
        ? {
            adapter_id: selectedAdapter.adapter_id,
            task_type: selectedAdapter.task_type,
          }
        : {}),
    },
    viewProps: {
      blocked,
      hasProject: Boolean(projectId),
      overrideOnly,
      onOverrideOnlyChange: (value: boolean) => {
        setOverrideOnly(value);
        onContextChanged();
      },
      targetContext,
      continuityMode,
      adapterId,
      adapters,
      loadingAdapters: catalogQuery.isLoading,
      onTargetContextChange: changeTargetContext,
      onContinuityModeChange: changeContinuityMode,
      onAdapterChange: changeAdapter,
      taskConfig,
    },
  };
}
