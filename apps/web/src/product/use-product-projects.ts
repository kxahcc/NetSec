import { useQuery } from "@tanstack/react-query";
import { useMemo } from "react";

import type { ProductView } from "../types/product-v3";
import { productApi } from "./product-api";
import { productQueryKeys } from "./product-query-keys";

export function useProductProjects() {
  const query = useQuery({
    queryKey: productQueryKeys.projects,
    queryFn: () => productApi.listProjects() as Promise<ProductView[]>,
    staleTime: 10_000,
  });
  const projects = useMemo(() => query.data || [], [query.data]);
  return { ...query, projects };
}
