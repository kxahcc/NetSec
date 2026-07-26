import type { Dispatch, SetStateAction } from "react";
import type { QueryClient } from "@tanstack/react-query";

import { api } from "../api";
import { netsecQueryKeys } from "../product/query-keys";
import {
  buildKnowledgeOnlineAppliesTo,
  buildKnowledgeSearchRequest,
} from "./requestBuilders";
import { csv, json } from "../app-support";
import type {
  Asset,
  EngagementKnowledgeOnlineSearchResponse,
  KnowledgeCatalogEntry,
  KnowledgeCatalogMutationResponse,
  KnowledgeIndexRunRecord,
  KnowledgeIndexRunListResponse,
  KnowledgeSearchHit,
  KnowledgeSearchResponse,
  MissionKnowledgeSelectionResponse,
  KnowledgeSourceDiffResponse,
  KnowledgeSourceVersionListResponse,
  KnowledgeSourceVersionRecord,
  WebAssessmentResponse,
} from "../types";

type Localized = (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;

type KnowledgeForm = {
  query: string;
  sourceId: string;
  title: string;
  summary: string;
  tags: string;
  sourceType: string;
  status: string;
  trustLevel: string;
  body: string;
};

type KnowledgeOnlineForm = {
  query: string;
  maxResults: string;
  ttlSeconds: string;
  persistResults: boolean;
  status: string;
  tags: string;
};

type AssetForm = {
  assetType: string;
  value: string;
  riskFlag: string;
};

type KnowledgeVersionState = {
  sourceId: string;
  versions: KnowledgeSourceVersionRecord[];
  diff?: KnowledgeSourceDiffResponse | null;
};

export function useKnowledgeActions({
  L,
  queryClient,
  currentEngagementId,
  selectedMissionId,
  selectedConversationId,
  selectedKnowledgeRefs,
  knowledgeForm,
  knowledgeOnlineForm,
  selectedAssets,
  assetForm,
  webAssessment,
  setKnowledgeHits,
  setSelectedKnowledgeRefs,
  setKnowledgeCatalog,
  setKnowledgeIndexRuns,
  setLastOnlineSearch,
  setKnowledgeVersionState,
  setKnowledgeNotice,
}: {
  L: Localized;
  queryClient: QueryClient;
  currentEngagementId: string;
  selectedMissionId: string;
  selectedConversationId: string;
  selectedKnowledgeRefs: string[];
  knowledgeForm: KnowledgeForm;
  knowledgeOnlineForm: KnowledgeOnlineForm;
  selectedAssets: Asset[];
  assetForm: AssetForm;
  webAssessment: WebAssessmentResponse | null;
  setKnowledgeHits: Dispatch<SetStateAction<KnowledgeSearchHit[]>>;
  setSelectedKnowledgeRefs: Dispatch<SetStateAction<string[]>>;
  setKnowledgeCatalog: Dispatch<SetStateAction<KnowledgeCatalogEntry[]>>;
  setKnowledgeIndexRuns: Dispatch<SetStateAction<KnowledgeIndexRunRecord[]>>;
  setLastOnlineSearch: Dispatch<SetStateAction<EngagementKnowledgeOnlineSearchResponse | null>>;
  setKnowledgeVersionState: Dispatch<SetStateAction<KnowledgeVersionState>>;
  setKnowledgeNotice: Dispatch<SetStateAction<string>>;
}) {
  async function searchKnowledge(useContext = false) {
    const payload = (await api.knowledgeSearch(
      buildKnowledgeSearchRequest({
        knowledgeForm,
        useContext,
        selectedAssets,
        assetForm,
        webAssessment,
      }),
    )) as KnowledgeSearchResponse;
    setKnowledgeHits(payload.hits || []);
    setKnowledgeNotice(
      L("generated.knowledgeSearchReturnedHitS", { value1: payload.hits?.length || 0 }),
    );
  }

  async function refreshKnowledgeCatalog() {
    const [payload, indexRuns] = await Promise.all([
      api.knowledgeCatalog() as Promise<{ entries: KnowledgeCatalogEntry[] }>,
      api.knowledgeIndexRuns() as Promise<KnowledgeIndexRunListResponse>,
    ]);
    setKnowledgeCatalog(payload.entries || []);
    setKnowledgeIndexRuns(indexRuns.index_runs || []);
    queryClient.setQueryData(netsecQueryKeys.global.knowledgeCatalog, payload);
    queryClient.setQueryData(netsecQueryKeys.global.knowledgeIndexRuns, indexRuns);
    setKnowledgeNotice(
      L("generated.knowledgeCatalogRefreshedSourceSIndexRunS", { value1: payload.entries?.length || 0, value2: indexRuns.index_runs?.length || 0 }),
    );
  }

  async function toggleKnowledgeForMission(sourceId: string) {
    if (!selectedMissionId) {
      throw new Error(L("generated.createOrSelectAMissionFirst"));
    }
    const normalized = sourceId.trim().toLowerCase();
    const next = selectedKnowledgeRefs.includes(normalized)
      ? selectedKnowledgeRefs.filter((item) => item !== normalized)
      : [...selectedKnowledgeRefs, normalized];
    const payload = (await api.updateMissionKnowledgeSelection(selectedMissionId, {
      knowledge_refs: next,
      conversation_id: selectedConversationId,
      actor_id: "operator",
      reason: "Operator updated Mission Knowledge context from the Web console.",
    })) as MissionKnowledgeSelectionResponse;
    setSelectedKnowledgeRefs(payload.knowledge_refs || []);
    queryClient.setQueryData(netsecQueryKeys.mission.knowledgeSelection(selectedMissionId, selectedConversationId), payload);
    await queryClient.invalidateQueries({ queryKey: netsecQueryKeys.mission.root(selectedMissionId) });
    setKnowledgeNotice(
      payload.knowledge_refs.includes(normalized)
        ? L("generated.addedToTheCurrentMissionContext", { value1: normalized })
        : L("generated.removedFromTheCurrentMissionContext", { value1: normalized }),
    );
  }

  async function importKnowledgeSource() {
    const payload = (await api.importKnowledgeSource({
      actor_id: "operator",
      source_id: knowledgeForm.sourceId,
      title: knowledgeForm.title,
      summary: knowledgeForm.summary,
      body: knowledgeForm.body,
      source_type: knowledgeForm.sourceType,
      status: knowledgeForm.status,
      trust_level: knowledgeForm.trustLevel,
      tags: csv(knowledgeForm.tags),
      applies_to: {
        technologies: ["generic-web"],
        services: ["http", "https"],
        vulnerability_families: ["exposure"],
        asset_types: ["subdomain", "url"],
        stages: ["web_asset", "scope_confirmation", "reporting"],
      },
      metadata: {
        imported_from: "operator_console",
      },
      replace_existing: true,
    })) as KnowledgeCatalogMutationResponse;
    await refreshKnowledgeCatalog();
    setKnowledgeNotice(
      L("generated.importedUpdated", { value1: payload.entry.source.source_id }),
    );
  }

  async function updateKnowledgeStatus(sourceId: string, status: string) {
    await api.updateKnowledgeSourceStatus(sourceId, {
      actor_id: "operator",
      status,
      reason: "Operator updated Knowledge lifecycle status from Web UI.",
    });
    await refreshKnowledgeCatalog();
  }

  async function reindexKnowledge() {
    const payload = (await api.reindexKnowledge({
      actor_id: "operator",
      reason: "Operator requested Knowledge reindex from Web UI.",
    })) as { source_count?: number; chunk_count?: number; index_snapshot_path?: string };
    const [catalogPayload, indexPayload] = await Promise.all([
      api.knowledgeCatalog() as Promise<{ entries: KnowledgeCatalogEntry[] }>,
      api.knowledgeIndexRuns() as Promise<KnowledgeIndexRunListResponse>,
    ]);
    const indexRuns = indexPayload.index_runs || [];
    setKnowledgeCatalog(catalogPayload.entries || []);
    setKnowledgeIndexRuns(indexRuns);
    queryClient.setQueryData(netsecQueryKeys.global.knowledgeCatalog, catalogPayload);
    queryClient.setQueryData(netsecQueryKeys.global.knowledgeIndexRuns, indexPayload);
    setKnowledgeNotice(
      indexRuns.length
        ? L("generated.knowledgeIndexRebuiltSourceSChunkS", { value1: payload.source_count || 0, value2: payload.chunk_count || 0 })
        : L("generated.knowledgeSnapshotRefreshedSourceSChunkSSqlVectorIndexingIsNot", { value1: payload.source_count || 0, value2: payload.chunk_count || 0 }),
    );
  }

  async function runOnlineKnowledgeSearch() {
    if (!currentEngagementId) throw new Error("Create or select an engagement first.");
    const contextQuery = buildKnowledgeSearchRequest({
      knowledgeForm,
      useContext: true,
      selectedAssets,
      assetForm,
      webAssessment,
    });
    const payload = (await api.fetchNetworkContext(currentEngagementId, {
      actor_id: "operator",
      query: knowledgeOnlineForm.query,
      max_results: Number(knowledgeOnlineForm.maxResults) || 5,
      ttl_seconds: Number(knowledgeOnlineForm.ttlSeconds) || 604800,
      persist_results: knowledgeOnlineForm.persistResults,
      status: knowledgeOnlineForm.status,
      tags: csv(knowledgeOnlineForm.tags),
      applies_to: buildKnowledgeOnlineAppliesTo(contextQuery),
      reason: "Operator requested direct HTTP webpage retrieval from Web UI.",
    })) as EngagementKnowledgeOnlineSearchResponse;
    setLastOnlineSearch(payload);
    await refreshKnowledgeCatalog();
    setKnowledgeNotice(
      L("generated.webpageRetrievalReturnedResultSImported", { value1: payload.search.results.length, value2: payload.imported_entries.length }),
    );
  }

  async function loadKnowledgeVersions(sourceId: string) {
    const payload = (await api.knowledgeSourceVersions(sourceId)) as KnowledgeSourceVersionListResponse;
    setKnowledgeVersionState({ sourceId, versions: payload.versions || [], diff: null });
    setKnowledgeNotice(
      L("generated.loadedVersionSFor", { value1: sourceId, value2: payload.versions?.length || 0 }),
    );
  }

  async function diffKnowledgeAgainstCurrent(sourceId: string, versionId: string) {
    const payload = (await api.diffKnowledgeSourceVersions(sourceId, {
      left_version_id: versionId,
      right_version_id: "current",
      context_lines: 3,
    })) as KnowledgeSourceDiffResponse;
    setKnowledgeVersionState((current) => ({
      sourceId,
      versions: current.sourceId === sourceId ? current.versions : [],
      diff: payload,
    }));
    setKnowledgeNotice(
      payload.changed
        ? L("generated.diffLoadedFor", { value1: sourceId })
        : L("generated.noDiffBetweenSelectedVersionAndCurrent"),
    );
  }

  async function rollbackKnowledgeSource(sourceId: string, versionId: string) {
    const payload = (await api.rollbackKnowledgeSource(sourceId, {
      actor_id: "operator",
      version_id: versionId,
      reason: "Operator rolled back Knowledge source after Web UI review.",
      status: "active",
    })) as KnowledgeCatalogMutationResponse;
    await refreshKnowledgeCatalog();
    await loadKnowledgeVersions(sourceId);
    setKnowledgeNotice(
      L("generated.rolledBackFrom", { value1: payload.entry.source.source_id, value2: versionId }),
    );
  }

  return {
    searchKnowledge,
    toggleKnowledgeForMission,
    refreshKnowledgeCatalog,
    importKnowledgeSource,
    updateKnowledgeStatus,
    reindexKnowledge,
    runOnlineKnowledgeSearch,
    loadKnowledgeVersions,
    diffKnowledgeAgainstCurrent,
    rollbackKnowledgeSource,
  };
}
