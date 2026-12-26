import { useQuery } from "@tanstack/react-query";

import { api } from "../../api";
import type {
  ModelProviderChoice,
  ModelProviderChoicesResponse,
  ModelProviderRoute,
} from "../../types/system";

export function useTaskModelCatalog() {
  const query = useQuery({
    queryKey: ["model-provider", "choices"],
    queryFn: () => api.modelProviderChoices() as Promise<ModelProviderChoicesResponse>,
    staleTime: 30_000,
  });
  const data = query.data;
  const choices = data?.choices || [];
  const defaultChoice = choices.find((item) => item.choice_id === data?.default_choice_id)
    || choices.find((item) => item.is_default)
    || null;
  return {
    data,
    choices,
    defaultChoice,
    loading: query.isLoading,
    fetching: query.isFetching,
    error: query.error,
    retry: () => void query.refetch(),
  };
}

export function taskModelRouteIdentity(route: ModelProviderRoute): string {
  return [
    route.provider,
    route.backend || "auto",
    route.model,
    route.base_url || "",
    route.api_path || "",
    route.auth_env || "",
  ].join("|");
}

export function taskModelChoiceIdForRoute(
  data: ModelProviderChoicesResponse | undefined,
  route: ModelProviderRoute | null | undefined,
): string {
  if (!data || !route) return "";
  const identity = taskModelRouteIdentity(route);
  return data.choices.find((item) => (
    taskModelRouteIdentity(item.route) === identity
  ))?.choice_id || "";
}

export function filterTaskModelCatalog(
  data: ModelProviderChoicesResponse | undefined,
  allowedRoutes: ModelProviderRoute[] = [],
): ModelProviderChoicesResponse | undefined {
  if (!data || !allowedRoutes.length) return data;
  const allowed = new Set(allowedRoutes.map(taskModelRouteIdentity));
  const choices = data.choices.filter((item) => (
    allowed.has(taskModelRouteIdentity(item.route))
  ));
  const defaultChoiceId = choices.some((item) => item.choice_id === data.default_choice_id)
    ? data.default_choice_id
    : (choices.find((item) => item.configured)?.choice_id || choices[0]?.choice_id || "");
  return {
    ...data,
    default_choice_id: defaultChoiceId,
    choices,
  };
}

export function chooseTaskModel(
  data: ModelProviderChoicesResponse | undefined,
  choiceId: string,
): ModelProviderChoice | null {
  if (!data) return null;
  return data.choices.find((item) => item.choice_id === choiceId)
    || data.choices.find((item) => item.choice_id === data.default_choice_id)
    || data.choices.find((item) => item.is_default)
    || data.choices[0]
    || null;
}

export function taskModelRoute(
  data: ModelProviderChoicesResponse | undefined,
  choiceId: string,
): ModelProviderRoute | null {
  if (!data || !choiceId) return null;
  return data.choices.find((item) => item.choice_id === choiceId)?.route || null;
}

export function taskModelReasoningOptions(choice: ModelProviderChoice | null): string[] {
  if (!choice?.supports_reasoning) return [];
  return choice.reasoning_effort_options.length
    ? choice.reasoning_effort_options
    : ["none", "minimal", "low", "medium", "high", "xhigh", "max", "ultra"];
}
