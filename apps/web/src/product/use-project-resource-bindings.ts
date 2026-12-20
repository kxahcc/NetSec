import { useMemo } from "react";
import { useQuery } from "@tanstack/react-query";

import type {
  ProductResourceOptionSet,
  ProductResourceSelectionMode,
} from "../types/product-v3";
import { productApi } from "./product-api";
import { useProductProjects } from "./use-product-projects";

export type ProjectResourceCategory = keyof ProductResourceOptionSet;

export type ProjectResourceBinding = {
  projectId: string;
  title: string;
  mode: ProductResourceSelectionMode;
  enabledIds: string[];
  availableIds: string[];
};

function enabledIdsFor(
  selection: { mode: ProductResourceSelectionMode; ids: string[] },
  availableIds: string[],
): string[] {
  if (selection.mode === "none") return [];
  if (selection.mode === "all_installed") return [...availableIds];
  return [...selection.ids];
}

export function useProjectResourceBindings(category: ProjectResourceCategory) {
  const projectsQuery = useProductProjects();
  const projects = projectsQuery.projects;
  const projectIds = useMemo(
    () => projects.map((project) => project.project_id).sort(),
    [projects],
  );
  const bindingsQuery = useQuery({
    queryKey: ["product-v3", "resource-bindings", category, projectIds.join("|")],
    queryFn: async (): Promise<ProjectResourceBinding[]> => {
      const rows = await Promise.all(
        projects.map(async (project) => {
          const options = await productApi.resourceOptions(project.project_id);
          const selection = options.policy[category];
          const availableIds = options.options[category] || [];
          return {
            projectId: project.project_id,
            title: project.title || project.project_id,
            mode: selection.mode,
            enabledIds: enabledIdsFor(selection, availableIds),
            availableIds,
          };
        }),
      );
      return rows;
    },
    enabled: projectIds.length > 0,
  });

  const rows = bindingsQuery.data || [];
  const projectsUsing = (resourceId: string): ProjectResourceBinding[] =>
    rows.filter((row) => row.enabledIds.includes(resourceId));

  return {
    projects,
    rows,
    projectsUsing,
    loading: projectsQuery.isLoading || bindingsQuery.isLoading,
    fetching: projectsQuery.isFetching || bindingsQuery.isFetching,
    error: (projectsQuery.error as Error | null) || (bindingsQuery.error as Error | null) || null,
    refetch: async () => {
      await projectsQuery.refetch();
      await bindingsQuery.refetch();
    },
  };
}
