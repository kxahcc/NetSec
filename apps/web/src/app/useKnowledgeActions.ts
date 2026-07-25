import type { Dispatch, SetStateAction } from "react";

import { api } from "../api";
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

type Localized = (zh: string, en: string) => string;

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
      L(
        `知识库检索返回 ${payload.hits?.length || 0} 条命中。`,
        `Knowledge search returned ${payload.hits?.length || 0} hit(s).`,
      ),
    );
  }

  async function refreshKnowledgeCatalog() {
    const [payload, indexRuns] = await Promise.all([
      api.knowledgeCatalog() as Promise<{ entries: KnowledgeCatalogEntry[] }>,
      api.knowledgeIndexRuns() as Promise<KnowledgeIndexRunListResponse>,
    ]);
    setKnowledgeCatalog(payload.entries || []);
    setKnowledgeIndexRuns(indexRuns.index_runs || []);
    setKnowledgeNotice(
      L(
        `知识目录已刷新：${payload.entries?.length || 0} 个来源，${indexRuns.index_runs?.length || 0} 次索引运行。`,
        `Knowledge catalog refreshed: ${payload.entries?.length || 0} source(s), ${indexRuns.index_runs?.length || 0} index run(s).`,
      ),
    );
  }

  async function toggleKnowledgeForMission(sourceId: string) {
    if (!selectedMissionId) {
      throw new Error(L("请先创建或选择一个任务。", "Create or select a Mission first."));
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
    setKnowledgeNotice(
      payload.knowledge_refs.includes(normalized)
        ? L(`已将 ${normalized} 加入当前任务上下文。`, `Added ${normalized} to the current Mission context.`)
        : L(`已从当前任务移除 ${normalized}。`, `Removed ${normalized} from the current Mission context.`),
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
      L(
        `已导入或更新知识来源：${payload.entry.source.source_id}。`,
        `Imported/updated ${payload.entry.source.source_id}.`,
      ),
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
    setKnowledgeNotice(
      indexRuns.length
        ? L(
            `知识索引已重建：${payload.source_count || 0} 个来源，${payload.chunk_count || 0} 个片段。`,
            `Knowledge index rebuilt: ${payload.source_count || 0} source(s), ${payload.chunk_count || 0} chunk(s).`,
          )
        : L(
            `知识目录快照已刷新：${payload.source_count || 0} 个来源，${payload.chunk_count || 0} 个片段。当前未连接 SQL/向量索引，文件检索仍可使用。`,
            `Knowledge snapshot refreshed: ${payload.source_count || 0} source(s), ${payload.chunk_count || 0} chunk(s). SQL/vector indexing is not connected; file retrieval remains available.`,
          ),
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
      L(
        `网页获取返回 ${payload.search.results.length} 条结果，已导入 ${payload.imported_entries.length} 条。`,
        `Webpage retrieval returned ${payload.search.results.length} result(s); imported ${payload.imported_entries.length}.`,
      ),
    );
  }

  async function loadKnowledgeVersions(sourceId: string) {
    const payload = (await api.knowledgeSourceVersions(sourceId)) as KnowledgeSourceVersionListResponse;
    setKnowledgeVersionState({ sourceId, versions: payload.versions || [], diff: null });
    setKnowledgeNotice(
      L(
        `已加载 ${sourceId} 的 ${payload.versions?.length || 0} 个版本。`,
        `Loaded ${payload.versions?.length || 0} version(s) for ${sourceId}.`,
      ),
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
        ? L(`已加载 ${sourceId} 的版本差异。`, `Diff loaded for ${sourceId}.`)
        : L("所选版本与当前版本没有差异。", "No diff between selected version and current."),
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
      L(
        `已将 ${payload.entry.source.source_id} 回滚到 ${versionId}。`,
        `Rolled back ${payload.entry.source.source_id} from ${versionId}.`,
      ),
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
