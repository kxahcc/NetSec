type Translate = (key: string, params?: Record<string, string | number | boolean>) => string;

function translatedOr(t: Translate, key: string, fallback: string, params?: Record<string, string | number | boolean>): string {
  const label = t(key, params);
  return label === key ? fallback : label;
}

export function knowledgeValueLabel(value: string | null | undefined, t: Translate): string {
  const normalized = String(value || "").trim().toLowerCase();
  if (!normalized) return t("knowledge.value.unknown", { value: "-" });
  const key = `knowledge.value.${normalized}`;
  return translatedOr(t, key, t("knowledge.value.unknown", { value: normalized }));
}

export function knowledgeNodeTypeLabel(value: string | null | undefined, t: Translate): string {
  const normalized = String(value || "").trim().toLowerCase().replace(/[\s-]+/g, "_");
  if (!normalized) return t("knowledge.graph.nodeType.unknown");
  const key = `knowledge.graph.nodeType.${normalized}`;
  return translatedOr(t, key, t("knowledge.graph.nodeType.unknown"));
}

export function knowledgeRelationLabel(value: string | null | undefined, t: Translate): string {
  const normalized = String(value || "").trim().toLowerCase().replace(/[\s-]+/g, "_");
  if (!normalized) return t("knowledge.graph.relation.unknown", { relation: "-" });
  const key = `knowledge.graph.relation.${normalized}`;
  return translatedOr(t, key, t("knowledge.graph.relation.unknown", { relation: normalized }));
}

export function knowledgeReplicationLaneLabel(lane: string | null | undefined, t: Translate): string {
  const normalized = String(lane || "").trim().toLowerCase();
  const key = `knowledge.documents.replicationLane.${normalized}`;
  return translatedOr(t, key, t("knowledge.documents.replicationLane.unknown", { lane: normalized || "-" }));
}

export function knowledgeReplicationStatusLabel(status: string | null | undefined, t: Translate): string {
  const normalized = String(status || "unknown").trim().toLowerCase();
  const key = `knowledge.documents.replicationStatus.${normalized}`;
  return translatedOr(t, key, t("knowledge.documents.replicationStatus.unknown", { status: normalized }));
}

export function knowledgeNoteLabel(note: string | null | undefined, t: Translate): string {
  const raw = String(note || "").trim();
  if (!raw) return "";
  const separator = raw.indexOf(":");
  const code = separator >= 0 ? raw.slice(0, separator) : raw;
  const detail = separator >= 0 ? raw.slice(separator + 1) : "";
  const key = `knowledge.note.${code}`;
  return translatedOr(t, key, t("knowledge.note.unknown", { code }), { detail });
}

export function knowledgeValidationLabel(code: string | null | undefined, t: Translate): string {
  const raw = String(code || "").trim();
  if (!raw) return "";
  const separator = raw.indexOf(":");
  const base = separator >= 0 ? raw.slice(0, separator) : raw;
  const detail = separator >= 0 ? raw.slice(separator + 1) : "";
  const key = `knowledge.graphCandidates.validation.${base}`;
  return translatedOr(t, key, t("knowledge.graphCandidates.validation.unknown", { code: raw }), { detail });
}

export function knowledgeMetadataValue(value: unknown, t: Translate): string {
  if (value === null || value === undefined || value === "") return "-";
  if (typeof value === "boolean") return value ? t("common.yes") : t("common.no");
  if (typeof value === "string") {
    const normalized = value.trim().toLowerCase();
    const key = `knowledge.value.${normalized}`;
    const label = t(key);
    if (label !== key) return label;
  }
  return String(value);
}

export function knowledgeRankingReasonLabel(reason: string, t: Translate): string {
  const raw = String(reason || "").trim();
  const separator = raw.indexOf(":");
  if (separator < 0) return knowledgeValueLabel(raw, t);
  const channel = raw.slice(0, separator);
  const detail = raw.slice(separator + 1);
  if (channel === "query") return `${t("knowledge.retrieval.queryMatch")} ${detail}`;
  if (channel === "bm25") return `BM25 ${detail}`;
  if (channel === "semantic_tfidf") return `${t("knowledge.value.semantic_tfidf")} ${detail}`;
  if (channel === "semantic_embedding") return `${t("knowledge.value.embedding")} ${detail}`;
  return `${knowledgeValueLabel(channel, t)} ${detail}`;
}
