const state = {
  engagementId: "",
  assets: [],
  selectedAssetIds: [],
  selectedSkillRefs: [],
  skillDraftNotice: "",
};

const $ = (id) => document.getElementById(id);

function pretty(value) {
  return JSON.stringify(value, null, 2);
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(body.detail || `HTTP ${response.status}`);
  }
  return body;
}

function setOutput(id, value) {
  $(id).textContent = typeof value === "string" ? value : pretty(value);
}

function compact(value, maxLength = 96) {
  const text = String(value);
  return text.length > maxLength ? `${text.slice(0, maxLength - 3)}...` : text;
}

function summarizeMetadata(metadata = {}) {
  const entries = Object.entries(metadata).filter(([, value]) => {
    if (value === null || value === undefined || value === "") {
      return false;
    }
    if (Array.isArray(value)) {
      return value.length > 0;
    }
    return true;
  });
  if (!entries.length) {
    return "-";
  }
  return entries
    .slice(0, 6)
    .map(([key, value]) => {
      const rendered = Array.isArray(value)
        ? value.join(", ")
        : typeof value === "object"
          ? JSON.stringify(value)
          : value;
      return `${key}: ${compact(rendered)}`;
    })
    .join("; ");
}

function optionalInput(id) {
  const value = $(id).value.trim();
  return value || null;
}

function commaList(value) {
  return String(value || "")
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}

function setSelectedAssetIds(assetIds) {
  state.selectedAssetIds = Array.from(new Set(assetIds.filter(Boolean)));
  updateSelectedAssetCount();
}

function selectedAssetIds() {
  return [...state.selectedAssetIds];
}

function updateSelectedAssetCount() {
  const element = $("selectedAssetCount");
  if (element) {
    element.textContent = `${state.selectedAssetIds.length} selected`;
  }
}

function currentModelOverrides() {
  return {
    provider: optionalInput("modelProvider"),
    model: optionalInput("modelName"),
    base_url: optionalInput("modelBaseUrl"),
    api_path: optionalInput("modelApiPath"),
    auth_env: optionalInput("modelAuthEnv"),
  };
}

async function currentSkillRecommendationContext() {
  const selectedAssets = state.assets.filter((asset) => state.selectedAssetIds.includes(asset.asset_id));
  const context = {
    technologies: ["generic-web"],
    services: ["http", "https"],
    vulnerability_families: ["exposure"],
    asset_type: selectedAssets[0]?.asset_type || $("assetType").value || "subdomain",
    risk_mode: $("riskMode").value,
    max_results: 5,
  };
  if (!state.engagementId) {
    return context;
  }
  try {
    const assessment = await api(`/engagements/${state.engagementId}/web-assessment`);
    if (!assessment.assessment_present) {
      return context;
    }
    const surface = assessment.web_surface || {};
    const observedServices = (surface.service_observations || []).map((item) => item.service).filter(Boolean);
    const findingFamilies = (assessment.candidate_findings || []).map((finding) => finding.category).filter(Boolean);
    context.technologies = (surface.technologies || []).length ? surface.technologies : context.technologies;
    context.services = [...new Set([...(surface.services || []), ...observedServices])].filter(Boolean);
    if (!context.services.length) {
      context.services = ["http", "https"];
    }
    context.vulnerability_families = findingFamilies.length ? [...new Set(findingFamilies)] : context.vulnerability_families;
  } catch {
    return context;
  }
  return context;
}

async function currentKnowledgeSearchRequest({ useContext = false } = {}) {
  const selectedAssets = state.assets.filter((asset) => state.selectedAssetIds.includes(asset.asset_id));
  const selectedAssetType = selectedAssets[0]?.asset_type || $("assetType").value || "subdomain";
  const manualQuery = optionalInput("knowledgeQuery");
  const request = {
    query: manualQuery || "web asset intelligence",
    technologies: ["generic-web"],
    services: ["http", "https"],
    vulnerability_families: ["exposure"],
    asset_types: [selectedAssetType],
    stages: ["web_asset", "scope_confirmation", "reporting"],
    tags: ["web"],
    source_types: ["builtin", "upstream", "tool_doc", "imported_file", "web"],
    include_untrusted: true,
    include_expired: false,
    max_results: 6,
  };
  if (!state.engagementId || !useContext) {
    return request;
  }
  try {
    const assessment = await api(`/engagements/${state.engagementId}/web-assessment`);
    if (!assessment.assessment_present) {
      return request;
    }
    const surface = assessment.web_surface || {};
    const observedServices = (surface.service_observations || []).map((item) => item.service).filter(Boolean);
    const findingFamilies = (assessment.candidate_findings || []).map((finding) => finding.category).filter(Boolean);
    const queryTerms = [
      ...(surface.technologies || []),
      ...(surface.services || []),
      ...observedServices,
      ...findingFamilies,
    ].filter(Boolean);
    request.query = manualQuery || queryTerms.join(" ") || request.query;
    request.technologies = (surface.technologies || []).length ? surface.technologies : request.technologies;
    request.services = [...new Set([...(surface.services || []), ...observedServices])].filter(Boolean);
    if (!request.services.length) {
      request.services = ["http", "https"];
    }
    request.vulnerability_families = findingFamilies.length ? [...new Set(findingFamilies)] : request.vulnerability_families;
    return request;
  } catch {
    return request;
  }
}

async function refreshHealth() {
  try {
    const health = await api("/health");
    $("apiStatus").textContent = `${health.status} on ${health.host}:${health.port}`;
  } catch (error) {
    $("apiStatus").textContent = `API error: ${error.message}`;
  }
}

function applyModelProviderStatus(status) {
  $("modelStatus").textContent = `${status.provider}/${status.model} · ${status.configured ? "key ready" : "key missing"}`;
  $("modelStatus").className = status.configured ? "status-pill" : "status-pill muted";
  $("modelProvider").value = status.provider || "";
  $("modelName").value = status.model || "";
  $("modelBaseUrl").value = status.base_url || "";
  $("modelApiPath").value = status.api_path || "";
  $("modelAuthEnv").value = status.auth_env || "";
  $("modelConfigPath").textContent = `Config: ${status.config_path || "-"} · Secret: ${status.secret_path || "-"} · Source: ${status.source}`;
}

async function refreshModelProvider() {
  try {
    const payload = await api("/model-provider");
    applyModelProviderStatus(payload.model_provider);
  } catch (error) {
    $("modelStatus").textContent = `Model error: ${error.message}`;
  }
}

async function refreshAssets() {
  if (!state.engagementId) {
    $("assetsTable").innerHTML = "<p class=\"empty\">Create an engagement first.</p>";
    state.assets = [];
    setSelectedAssetIds([]);
    return;
  }
  const payload = await api(`/engagements/${state.engagementId}/assets`);
  state.assets = payload.assets || [];
  const visibleAssetIds = new Set(state.assets.map((asset) => asset.asset_id));
  setSelectedAssetIds(state.selectedAssetIds.filter((assetId) => visibleAssetIds.has(assetId)));
  const rows = payload.assets
    .map((asset) => {
      const selected = state.selectedAssetIds.includes(asset.asset_id) ? "checked" : "";
      return `
        <tr>
          <td><input type="checkbox" name="assetPick" value="${escapeHtml(asset.asset_id)}" ${selected} /></td>
          <td>${escapeHtml(asset.asset_type)}</td>
          <td>${escapeHtml(asset.value)}</td>
          <td><span class="tag ${escapeHtml(asset.status)}">${escapeHtml(asset.status)}</span></td>
          <td>${escapeHtml(asset.ownership_confidence)}</td>
          <td>${escapeHtml((asset.risk_flags || []).join(", ") || "-")}</td>
        </tr>
      `;
    })
    .join("");
  $("assetsTable").innerHTML = `
    <table>
      <thead>
        <tr>
          <th></th>
          <th>Type</th>
          <th>Value</th>
          <th>Status</th>
          <th>Ownership</th>
          <th>Risk flags</th>
        </tr>
      </thead>
      <tbody>${rows || "<tr><td colspan=\"6\">No assets yet.</td></tr>"}</tbody>
    </table>
  `;
  document.querySelectorAll("input[name='assetPick']").forEach((input) => {
    input.addEventListener("change", (event) => {
      const assetId = event.target.value;
      if (event.target.checked) {
        setSelectedAssetIds([...state.selectedAssetIds, assetId]);
      } else {
        setSelectedAssetIds(state.selectedAssetIds.filter((item) => item !== assetId));
      }
    });
  });
  updateSelectedAssetCount();
}

async function refreshEvents() {
  if (!state.engagementId) {
    $("eventList").innerHTML = "";
    return;
  }
  const payload = await api(`/engagements/${state.engagementId}/events`);
  $("eventList").innerHTML = payload.events
    .map(
      (event) =>
        `<li><strong>${escapeHtml(event.event_type)}</strong> <span>${escapeHtml(event.actor)}</span><br /><code>${escapeHtml(event.event_id)}</code></li>`,
    )
    .join("");
}

async function refreshEvidence() {
  if (!state.engagementId) {
    $("evidenceTable").innerHTML = "<p class=\"empty\">Create an engagement first.</p>";
    return;
  }
  const payload = await api(`/engagements/${state.engagementId}/evidence`);
  const rows = payload.evidence_refs
    .map((ref) => {
      const binding = ref.target_binding || {};
      const target = binding.url || binding.domain || binding.ip || binding.service || binding.run_id || "-";
      return `
        <tr>
          <td>${escapeHtml(ref.evidence_id)}</td>
          <td>${escapeHtml(ref.stage)}</td>
          <td>${escapeHtml(ref.evidence_type)}</td>
          <td>${escapeHtml(target)}</td>
          <td><code>${escapeHtml(ref.artifact_uri)}</code></td>
          <td>${escapeHtml(ref.artifact_hash || "-")}</td>
          <td>${escapeHtml(ref.confidence)}</td>
        </tr>
      `;
    })
    .join("");
  $("evidenceTable").innerHTML = `
    <table>
      <thead>
        <tr>
          <th>Evidence ID</th>
          <th>Stage</th>
          <th>Type</th>
          <th>Target</th>
          <th>Artifact</th>
          <th>Hash</th>
          <th>Confidence</th>
        </tr>
      </thead>
      <tbody>${rows || "<tr><td colspan=\"7\">No evidence refs yet.</td></tr>"}</tbody>
    </table>
  `;
}

async function refreshKnowledge({ useContext = true } = {}) {
  try {
    const request = await currentKnowledgeSearchRequest({ useContext });
    const payload = await api("/knowledge:search", {
      method: "POST",
      body: JSON.stringify(request),
    });
    const hits = payload.hits || [];
    const rows = hits
      .map((hit) => {
        const source = hit.source || {};
        const chunk = hit.chunk || {};
        const citation = hit.citation || {};
        const reasons = (hit.reasons || []).join(", ");
        const trust = [source.trust_level, citation.ttl_state].filter(Boolean).join(" / ");
        const policy = citation.usage_policy || "-";
        return `
          <tr>
            <td>${escapeHtml(source.title || source.source_id || "-")}<br /><small>${escapeHtml(source.source_id || "-")}</small></td>
            <td>${escapeHtml(chunk.title || "-")}<br /><small>${escapeHtml(compact(chunk.text || "-", 150))}</small></td>
            <td>${escapeHtml(hit.score)}</td>
            <td>${escapeHtml(trust || "-")}</td>
            <td>${escapeHtml(reasons || "-")}<br /><small>${escapeHtml(policy)}</small></td>
            <td><code>${escapeHtml(citation.uri || source.path || "-")}</code></td>
          </tr>
        `;
      })
      .join("");
    $("knowledgeResults").innerHTML = `
      <div class="graph-summary">Query: ${escapeHtml(payload.query?.query || request.query)} / ${escapeHtml(hits.length)} hit(s)</div>
      <table>
        <thead>
          <tr>
            <th>Source</th>
            <th>Chunk</th>
            <th>Score</th>
            <th>Trust / TTL</th>
            <th>Reasons / policy</th>
            <th>Citation</th>
          </tr>
        </thead>
        <tbody>${rows || "<tr><td colspan=\"6\">No knowledge hit yet.</td></tr>"}</tbody>
      </table>
    `;
  } catch (error) {
    $("knowledgeResults").innerHTML = `<p class="empty">${escapeHtml(error.message)}</p>`;
  }
}

function knowledgeSourcePayload() {
  return {
    actor_id: "operator",
    source_id: optionalInput("knowledgeSourceId"),
    title: optionalInput("knowledgeTitle"),
    summary: optionalInput("knowledgeSummary") || "",
    body: optionalInput("knowledgeBody"),
    source_type: $("knowledgeSourceType").value,
    status: $("knowledgeStatus").value,
    trust_level: $("knowledgeTrustLevel").value,
    tags: commaList($("knowledgeTags").value),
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
  };
}

async function refreshKnowledgeCatalog() {
  try {
    const payload = await api("/knowledge/catalog?include_non_production=true&include_expired=true");
    const entries = payload.entries || [];
    const rows = entries
      .map((entry) => {
        const source = entry.source || {};
        const status = source.status || "-";
        const actionButtons = ["active", "disabled", "deprecated", "rejected"]
          .filter((item) => item !== status)
          .map(
            (targetStatus) =>
              `<button data-knowledge-source="${escapeHtml(source.source_id)}" data-knowledge-status="${escapeHtml(targetStatus)}">${escapeHtml(targetStatus)}</button>`,
          )
          .join(" ");
        return `
          <tr>
            <td>${escapeHtml(source.title || source.source_id || "-")}<br /><small>${escapeHtml(source.source_id || "-")}</small></td>
            <td><span class="tag ${escapeHtml(status)}">${escapeHtml(status)}</span><br /><small>${escapeHtml(source.trust_level || "-")}</small></td>
            <td>${escapeHtml(source.source_type || "-")}<br /><small>${escapeHtml((source.tags || []).join(", ") || "-")}</small></td>
            <td>${escapeHtml(entry.chunk_count || 0)}<br /><small>${entry.managed ? "runtime" : "builtin/upstream"}</small></td>
            <td><code>${escapeHtml(entry.markdown_path || source.path || "-")}</code></td>
            <td>${actionButtons || "-"}</td>
          </tr>
        `;
      })
      .join("");
    $("knowledgeCatalog").innerHTML = `
      <table>
        <thead>
          <tr>
            <th>Source</th>
            <th>Status / trust</th>
            <th>Type / tags</th>
            <th>Chunks</th>
            <th>Path</th>
            <th>Actions</th>
          </tr>
        </thead>
        <tbody>${rows || "<tr><td colspan=\"6\">No knowledge source yet.</td></tr>"}</tbody>
      </table>
    `;
    document.querySelectorAll("button[data-knowledge-source]").forEach((button) => {
      button.addEventListener("click", () =>
        updateKnowledgeSourceStatus(button.dataset.knowledgeSource, button.dataset.knowledgeStatus),
      );
    });
  } catch (error) {
    $("knowledgeCatalog").innerHTML = `<p class="empty">${escapeHtml(error.message)}</p>`;
  }
}

async function importKnowledgeSource() {
  try {
    const payload = await api("/knowledge/sources:upsert", {
      method: "POST",
      body: JSON.stringify(knowledgeSourcePayload()),
    });
    const source = payload.entry?.source || {};
    setOutput(
      "knowledgeCatalogNotice",
      `Imported/updated ${source.source_id || "knowledge source"} (${source.status || "unknown"}).`,
    );
    await refreshKnowledgeCatalog();
    await refreshKnowledge({ useContext: true });
  } catch (error) {
    setOutput("knowledgeCatalogNotice", error.message);
  }
}

async function updateKnowledgeSourceStatus(sourceId, status) {
  if (!sourceId || !status) {
    setOutput("knowledgeCatalogNotice", "Choose a knowledge source and status first.");
    return;
  }
  try {
    await api(`/knowledge/sources/${encodeURIComponent(sourceId)}:status`, {
      method: "POST",
      body: JSON.stringify({
        actor_id: "operator",
        status,
        reason: "Operator Console catalog lifecycle update.",
      }),
    });
    setOutput("knowledgeCatalogNotice", `Updated ${sourceId} status to ${status}.`);
    await refreshKnowledgeCatalog();
    await refreshKnowledge({ useContext: true });
  } catch (error) {
    setOutput("knowledgeCatalogNotice", error.message);
  }
}

async function reindexKnowledgeCatalog() {
  try {
    const payload = await api("/knowledge:reindex", {
      method: "POST",
      body: JSON.stringify({
        actor_id: "operator",
        reason: "Operator Console rebuild.",
      }),
    });
    setOutput("knowledgeCatalogNotice", payload);
    await refreshKnowledgeCatalog();
  } catch (error) {
    setOutput("knowledgeCatalogNotice", error.message);
  }
}

async function refreshReport() {
  if (!state.engagementId) {
    $("reportMeta").innerHTML = "";
    setOutput("reportPreview", "Create an engagement first.");
    return;
  }
  const engagementId = encodeURIComponent(state.engagementId);
  const payload = await api(`/engagements/${engagementId}/report`);
  $("reportMeta").innerHTML = `
    <span>Report ID: <code>${escapeHtml(payload.report_id)}</code></span>
    <span>Source SHA-256: <code>${escapeHtml(payload.source_sha256)}</code></span>
    <span>Markdown SHA-256: <code>${escapeHtml(payload.markdown_sha256)}</code></span>
  `;
  setOutput("reportPreview", payload.markdown);
}

function downloadReport() {
  if (!state.engagementId) {
    $("reportMeta").innerHTML = "";
    setOutput("reportPreview", "Create an engagement first.");
    return;
  }
  window.location.href = `/engagements/${encodeURIComponent(state.engagementId)}/report.md`;
}

async function refreshFlowState() {
  if (!state.engagementId) {
    $("flowStateTable").innerHTML = "<p class=\"empty\">Create an engagement first.</p>";
    return;
  }
  const payload = await api(`/engagements/${state.engagementId}/flow-state`);
  const metrics = payload.metrics || {};
  const metricSummary = [
    `${metrics.asset_count || 0} assets`,
    `${metrics.approved_asset_count || 0} approved`,
    `${metrics.handoff_ready_asset_count || 0} handoff-ready`,
    `${metrics.candidate_finding_count || 0} candidates`,
    `${metrics.host_run_count || 0} host runs`,
    metrics.model_provider_configured ? "model key ready" : "model key missing",
  ].join(" / ");
  const stepRows = (payload.steps || [])
    .map(
      (step) => `
        <tr>
          <td><span class="tag ${escapeHtml(step.status)}">${escapeHtml(step.status)}</span></td>
          <td>${escapeHtml(step.title)}</td>
          <td>${escapeHtml(step.detail)}</td>
          <td>${escapeHtml(step.action_label || "-")}</td>
        </tr>
      `,
    )
    .join("");
  const actions = (payload.recommended_actions || [])
    .map((action) => `<li>${escapeHtml(action)}</li>`)
    .join("");
  const blockers = (payload.blockers || []).map((blocker) => `<li>${escapeHtml(blocker)}</li>`).join("");
  $("flowStateTable").innerHTML = `
    <div class="graph-summary">
      Phase: ${escapeHtml(payload.current_phase)} / ${escapeHtml(metricSummary)}
    </div>
    <table>
      <thead>
        <tr>
          <th>Status</th>
          <th>Step</th>
          <th>Detail</th>
          <th>Next UI action</th>
        </tr>
      </thead>
      <tbody>${stepRows}</tbody>
    </table>
    <div class="flow-guidance">
      <div>
        <h3>Recommended next actions</h3>
        <ol>${actions || "<li>No action required yet.</li>"}</ol>
      </div>
      <div>
        <h3>Blockers</h3>
        <ol>${blockers || "<li>No blocking condition detected.</li>"}</ol>
      </div>
    </div>
  `;
}

async function refreshWebAssessment() {
  if (!state.engagementId) {
    $("webAssessmentTable").innerHTML = "<p class=\"empty\">Create an engagement first.</p>";
    return;
  }
  const payload = await api(`/engagements/${state.engagementId}/web-assessment`);
  if (!payload.assessment_present) {
    $("webAssessmentTable").innerHTML =
      "<p class=\"empty\">Run a Web surface probe after approving assets to populate security candidates.</p>";
    return;
  }
  const surface = payload.web_surface || {};
  const findings = payload.candidate_findings || [];
  const surfaceRows = [
    ["Assessed assets", (payload.asset_ids || []).join(", ") || "-"],
    ["URLs", (surface.urls || []).join(", ") || "-"],
    ["Technologies", (surface.technologies || []).join(", ") || "-"],
    ["Services", (surface.services || []).join(", ") || "-"],
    ["API endpoints", (surface.api_endpoints || []).join(", ") || "-"],
    ["Admin/Login", [...(surface.admin_interfaces || []), ...(surface.login_interfaces || [])].join(", ") || "-"],
    ["Exposure signals", (surface.exposure_signals || []).join(", ") || "-"],
    ["WAF/CDN", [surface.waf, surface.cdn].filter(Boolean).join(" / ") || "-"],
  ]
    .map(
      ([label, value]) => `
        <tr>
          <td>${escapeHtml(label)}</td>
          <td>${escapeHtml(compact(value, 180))}</td>
        </tr>
      `,
    )
    .join("");
  const findingRows = findings
    .map((finding) => {
      const evidenceIds = (finding.evidence_refs || []).map((ref) => ref.evidence_id);
      return `
        <tr>
          <td>${escapeHtml(finding.title)}</td>
          <td>${escapeHtml(finding.category)}</td>
          <td>${escapeHtml(finding.severity_signal)}</td>
          <td>${escapeHtml(finding.stage_cap)}</td>
          <td>${escapeHtml(evidenceIds.join(", ") || "-")}</td>
        </tr>
      `;
    })
    .join("");
  $("webAssessmentTable").innerHTML = `
    <div class="graph-summary">
      ${escapeHtml(payload.asset_ids.length)} assessed assets / ${escapeHtml(findings.length)} security candidates / ${escapeHtml(payload.evidence_refs.length)} evidence refs
    </div>
    <table>
      <thead>
        <tr>
          <th>Surface</th>
          <th>Observed signal</th>
        </tr>
      </thead>
      <tbody>${surfaceRows}</tbody>
    </table>
    <table class="spaced-table">
      <thead>
        <tr>
          <th>Candidate</th>
          <th>Category</th>
          <th>Severity signal</th>
          <th>Stage cap</th>
          <th>Evidence</th>
        </tr>
      </thead>
      <tbody>${findingRows || "<tr><td colspan=\"5\">No Web security candidates yet.</td></tr>"}</tbody>
    </table>
  `;
}

async function refreshAssetGraph() {
  if (!state.engagementId) {
    $("assetGraphTable").innerHTML = "<p class=\"empty\">Create an engagement first.</p>";
    return;
  }
  const payload = await api(`/engagements/${state.engagementId}/asset-graph`);
  const labelById = Object.fromEntries(payload.nodes.map((node) => [node.node_id, node.label]));
  const nodeRows = payload.nodes
    .map(
      (node) => `
        <tr>
          <td>${escapeHtml(node.node_type)}</td>
          <td>${escapeHtml(node.label)}</td>
          <td>${node.status ? `<span class="tag ${escapeHtml(node.status)}">${escapeHtml(node.status)}</span>` : "-"}</td>
          <td>${escapeHtml(summarizeMetadata(node.metadata))}</td>
        </tr>
      `,
    )
    .join("");
  const edgeRows = payload.edges
    .map((edge) => {
      const evidenceIds = edge.evidence_ids || [];
      return `
        <tr>
          <td>${escapeHtml(edge.relation_type)}</td>
          <td>${escapeHtml(labelById[edge.source_id] || edge.source_id)}</td>
          <td>${escapeHtml(labelById[edge.target_id] || edge.target_id)}</td>
          <td>${escapeHtml(edge.confidence)}</td>
          <td>${escapeHtml(evidenceIds.join(", ") || "-")}</td>
        </tr>
      `;
    })
    .join("");
  $("assetGraphTable").innerHTML = `
    <div class="graph-summary">${escapeHtml(payload.nodes.length)} nodes / ${escapeHtml(payload.edges.length)} edges</div>
    <table>
      <thead>
        <tr>
          <th>Node type</th>
          <th>Label</th>
          <th>Status</th>
          <th>Signals</th>
        </tr>
      </thead>
      <tbody>${nodeRows || "<tr><td colspan=\"4\">No graph nodes yet.</td></tr>"}</tbody>
    </table>
    <table class="spaced-table">
      <thead>
        <tr>
          <th>Relation</th>
          <th>From</th>
          <th>To</th>
          <th>Confidence</th>
          <th>Evidence</th>
        </tr>
      </thead>
      <tbody>${edgeRows || "<tr><td colspan=\"5\">No relation edges yet.</td></tr>"}</tbody>
    </table>
  `;
}

async function refreshHostRuns() {
  if (!state.engagementId) {
    $("hostRunsTable").innerHTML = "<p class=\"empty\">Create an engagement first.</p>";
    return;
  }
  const payload = await api(`/engagements/${state.engagementId}/host-runs`);
  const rows = payload.host_runs
    .map((run) => {
      const command = (run.invocation_command || []).join(" ");
      const skillRefs = run.handoff?.skill_refs || [];
      const canStart = run.status === "prepared";
      const startButton = canStart
        ? `<button data-run-start="${escapeHtml(run.run_id)}" class="primary">Start</button>`
        : "-";
      return `
        <tr>
          <td>${escapeHtml(run.run_id)}</td>
          <td><span class="tag ${escapeHtml(run.status)}">${escapeHtml(run.status)}</span></td>
          <td>${escapeHtml(run.handoff?.target?.host || run.handoff?.target?.ip || run.handoff?.target?.url || "-")}</td>
          <td>${escapeHtml(skillRefs.join(", ") || "-")}</td>
          <td>${escapeHtml(run.process_id || "-")}</td>
          <td>${escapeHtml(run.log_artifact_uri || "-")}</td>
          <td><code>${escapeHtml(command)}</code></td>
          <td>${startButton}</td>
        </tr>
      `;
    })
    .join("");
  $("hostRunsTable").innerHTML = `
    <table>
      <thead>
        <tr>
          <th>Run ID</th>
          <th>Status</th>
          <th>Target</th>
          <th>Skills</th>
          <th>PID</th>
          <th>Log</th>
          <th>Invocation</th>
          <th>Action</th>
        </tr>
      </thead>
      <tbody>${rows || "<tr><td colspan=\"8\">No Host runs prepared yet.</td></tr>"}</tbody>
    </table>
  `;
  document.querySelectorAll("button[data-run-start]").forEach((button) => {
    button.addEventListener("click", () => startHostRun(button.dataset.runStart));
  });
}

function renderSkillRecommendations(recommendations) {
  if (!recommendations.length) {
    $("skillList").innerHTML = "<p class=\"empty\">No approved skill matched the current context.</p>";
    return;
  }
  $("skillList").innerHTML = recommendations
    .map((item) => {
      const skill = item.skill;
      const checked = state.selectedSkillRefs.includes(skill.name) ? "checked" : "";
      return `
        <label class="skill-card">
          <input type="checkbox" name="skillPick" value="${escapeHtml(skill.name)}" ${checked} />
          <span>
            <h3>${escapeHtml(skill.title || skill.name)}</h3>
            <p>${escapeHtml(skill.summary)}</p>
            <p>${escapeHtml((item.reasons || []).join(", "))}</p>
          </span>
          <span class="score">${escapeHtml(item.score)}</span>
        </label>
      `;
    })
    .join("");
  document.querySelectorAll("input[name='skillPick']").forEach((input) => {
    input.addEventListener("change", () => {
      state.selectedSkillRefs = Array.from(document.querySelectorAll("input[name='skillPick']:checked")).map(
        (item) => item.value,
      );
    });
  });
}

function renderSkillDrafts(drafts) {
  const notice = state.skillDraftNotice ? `<pre class="output">${escapeHtml(state.skillDraftNotice)}</pre>` : "";
  if (!drafts.length) {
    $("skillDraftList").innerHTML = `${notice}<p class=\"empty\">No distilled Skill draft yet.</p>`;
    return;
  }
  $("skillDraftList").innerHTML = notice + drafts
    .map(
      (draft) => {
        const checks = (draft.checks || [])
          .map((check) => {
            const status = check.passed ? "OK" : "FAIL";
            return `${status} ${check.check_id} (${check.severity}): ${check.detail}`;
          })
          .join("\n");
        const readyLabel = draft.ready_for_review ? "ready for review" : "blocked";
        return `
        <div class="skill-card">
          <span>
            <h3>${escapeHtml(draft.title || draft.name)}</h3>
            <p>${escapeHtml(draft.summary)}</p>
            <p>Status: ${escapeHtml(draft.status)} / Review: ${escapeHtml(readyLabel)} / Risk: ${escapeHtml(draft.risk)}</p>
            <p>Tags: ${escapeHtml((draft.tags || []).join(", ") || "-")}</p>
            <p>Duplicate candidates: ${escapeHtml((draft.duplicate_candidates || []).join(", ") || "-")}</p>
            <p>Redacted targets: ${escapeHtml((draft.redacted_targets || []).join(", ") || "-")}</p>
            <p><code>${escapeHtml(draft.path || "-")}</code></p>
            <pre class="output">${escapeHtml(checks || "No distillation checks were persisted.")}</pre>
          </span>
          <button data-skill-approve="${escapeHtml(draft.name)}" class="primary" ${draft.ready_for_review ? "" : "disabled"}>Approve</button>
        </div>
      `;
      },
    )
    .join("");
  document.querySelectorAll("button[data-skill-approve]").forEach((button) => {
    button.addEventListener("click", () => approveSkillDraft(button.dataset.skillApprove));
  });
}

async function refreshSkillDrafts() {
  try {
    const payload = await api("/skills/drafts");
    renderSkillDrafts(payload.drafts || []);
  } catch (error) {
    $("skillDraftList").innerHTML = `<p class="empty">${escapeHtml(error.message)}</p>`;
  }
}

async function refreshAll() {
  await refreshAssets();
  await refreshWebAssessment();
  await refreshAssetGraph();
  await refreshHostRuns();
  await refreshEvidence();
  await refreshKnowledge();
  await refreshKnowledgeCatalog();
  await refreshSkillDrafts();
  await refreshFlowState();
  await refreshReport();
  await refreshEvents();
}

$("refreshModelProvider").addEventListener("click", refreshModelProvider);
$("refreshReport").addEventListener("click", refreshReport);
$("downloadReport").addEventListener("click", downloadReport);
$("searchKnowledge").addEventListener("click", async () => {
  await refreshKnowledge({ useContext: false });
});
$("searchKnowledgeContext").addEventListener("click", async () => {
  await refreshKnowledge({ useContext: true });
});
$("importKnowledgeSource").addEventListener("click", importKnowledgeSource);
$("refreshKnowledgeCatalog").addEventListener("click", refreshKnowledgeCatalog);
$("reindexKnowledgeCatalog").addEventListener("click", reindexKnowledgeCatalog);

$("saveModelProvider").addEventListener("click", async () => {
  try {
    const payload = await api("/model-provider", {
      method: "PUT",
      body: JSON.stringify({
        ...currentModelOverrides(),
        api_key: optionalInput("modelApiKey"),
        clear_api_key: false,
        actor_id: "operator",
      }),
    });
    $("modelApiKey").value = "";
    applyModelProviderStatus(payload.model_provider);
  } catch (error) {
    $("modelConfigPath").textContent = error.message;
  }
});

$("clearModelKey").addEventListener("click", async () => {
  try {
    const payload = await api("/model-provider", {
      method: "PUT",
      body: JSON.stringify({
        ...currentModelOverrides(),
        api_key: null,
        clear_api_key: true,
        actor_id: "operator",
      }),
    });
    $("modelApiKey").value = "";
    applyModelProviderStatus(payload.model_provider);
  } catch (error) {
    $("modelConfigPath").textContent = error.message;
  }
});

$("createEngagement").addEventListener("click", async () => {
  try {
    const payload = await api("/engagements", {
      method: "POST",
      body: JSON.stringify({
        root_domains: [$("rootDomain").value],
        risk_mode: $("riskMode").value,
      }),
    });
    state.engagementId = payload.engagement_id;
    state.assets = [];
    setSelectedAssetIds([]);
    state.selectedSkillRefs = [];
    $("activeEngagement").textContent = payload.engagement_id;
    setOutput("scopePreview", payload.scope_snapshot);
    setOutput("handoffPreview", "Approve an asset, run Web surface assessment, then preview a handoff.");
    setOutput("webSurfaceOutput", "Approve an asset, then run a Web surface probe.");
    renderSkillRecommendations([]);
    renderSkillDrafts([]);
    await refreshAll();
  } catch (error) {
    setOutput("scopePreview", error.message);
  }
});

$("ingestAsset").addEventListener("click", async () => {
  if (!state.engagementId) {
    setOutput("scopePreview", "Create an engagement first.");
    return;
  }
  const riskFlag = $("riskFlag").value;
  try {
    const payload = await api(`/engagements/${state.engagementId}/assets:ingest`, {
      method: "POST",
      body: JSON.stringify({
        discoveries: [
          {
            asset_type: $("assetType").value,
            value: $("assetValue").value,
            source_id: `manual-${Date.now()}`,
            source_type: "operator_manual",
            risk_flags: riskFlag ? [riskFlag] : [],
          },
        ],
      }),
    });
    setSelectedAssetIds([...state.selectedAssetIds, payload.assets[0].asset_id]);
    setOutput("handoffPreview", payload.boundary_assessments);
    await refreshAll();
  } catch (error) {
    setOutput("handoffPreview", error.message);
  }
});

$("runPassiveDiscovery").addEventListener("click", async () => {
  if (!state.engagementId) {
    setOutput("scopePreview", "Create an engagement first.");
    return;
  }
  try {
    const payload = await api(`/engagements/${state.engagementId}/passive-discovery:run`, {
      method: "POST",
      body: JSON.stringify({
        profile: {
          dry_run: true,
          include_scope_seeds: true,
        },
        ingest_candidates: true,
        actor_id: "operator",
      }),
    });
    const ingestedAssets = payload.ingestion?.assets || [];
    if (ingestedAssets.length > 0) {
      setSelectedAssetIds(ingestedAssets.map((asset) => asset.asset_id));
    }
    setOutput("handoffPreview", {
      discoveries: payload.run.discoveries,
      planned_commands: payload.run.planned_commands,
      warnings: payload.run.warnings,
      ingestion: payload.ingestion,
    });
    await refreshAll();
  } catch (error) {
    setOutput("handoffPreview", error.message);
  }
});

$("recommendSkills").addEventListener("click", async () => {
  try {
    const context = await currentSkillRecommendationContext();
    const payload = await api("/skills:recommend", {
      method: "POST",
      body: JSON.stringify({
        context,
      }),
    });
    renderSkillRecommendations(payload.recommendations || []);
  } catch (error) {
    $("skillList").innerHTML = `<p class="empty">${escapeHtml(error.message)}</p>`;
  }
});

$("generateSkillDraft").addEventListener("click", async () => {
  if (!state.engagementId) {
    $("skillDraftList").innerHTML = "<p class=\"empty\">Create an engagement first.</p>";
    return;
  }
  try {
    const payload = await api(`/engagements/${state.engagementId}/skills:draft`, {
      method: "POST",
      body: JSON.stringify({
        actor_id: "operator",
        success_level: "l3_candidate",
        include_host_runs: true,
      }),
    });
    const checks = (payload.result.checks || [])
      .map((check) => `${check.passed ? "OK" : "FAIL"} ${check.check_id}: ${check.detail}`)
      .join("\n");
    state.skillDraftNotice = `${checks || "No checks returned."}\n${
      payload.draft_path ? `Draft saved: ${payload.draft_path}` : "Draft was not saved because one or more blocker checks failed."
    }`;
    await refreshSkillDrafts();
    await refreshEvents();
  } catch (error) {
    $("skillDraftList").innerHTML = `<p class="empty">${escapeHtml(error.message)}</p>`;
  }
});

$("refreshSkillDrafts").addEventListener("click", refreshSkillDrafts);

async function approveSkillDraft(skillName) {
  if (!state.engagementId || !skillName) {
    $("skillDraftList").innerHTML = "<p class=\"empty\">Create an engagement and choose a draft first.</p>";
    return;
  }
  try {
    await api(`/engagements/${state.engagementId}/skills/drafts/${encodeURIComponent(skillName)}:approve`, {
      method: "POST",
      body: JSON.stringify({
        actor_id: "operator",
        notes: "Approved from Operator Console alpha review.",
      }),
    });
    state.skillDraftNotice = `Approved Skill draft: ${skillName}`;
    await refreshSkillDrafts();
    await refreshEvents();
  } catch (error) {
    $("skillDraftList").innerHTML = `<p class="empty">${escapeHtml(error.message)}</p>`;
  }
}

$("selectVisibleAssets").addEventListener("click", async () => {
  setSelectedAssetIds(state.assets.map((asset) => asset.asset_id));
  await refreshAssets();
});

$("clearAssetSelection").addEventListener("click", async () => {
  setSelectedAssetIds([]);
  await refreshAssets();
});

$("approveSelected").addEventListener("click", async () => {
  const assetIds = selectedAssetIds();
  if (!state.engagementId || assetIds.length === 0) {
    setOutput("handoffPreview", "Select one or more assets first.");
    return;
  }
  try {
    const payload = await api(`/engagements/${state.engagementId}/assets:approve`, {
      method: "POST",
      body: JSON.stringify({
        asset_ids: assetIds,
        actor_id: "operator",
        reason: "operator approved scope in batch",
      }),
    });
    setOutput("handoffPreview", payload);
    await refreshAll();
  } catch (error) {
    setOutput("handoffPreview", error.message);
  }
});

$("rejectSelected").addEventListener("click", async () => {
  const assetIds = selectedAssetIds();
  if (!state.engagementId || assetIds.length === 0) {
    setOutput("handoffPreview", "Select one or more assets first.");
    return;
  }
  try {
    const payload = await api(`/engagements/${state.engagementId}/assets:reject`, {
      method: "POST",
      body: JSON.stringify({
        asset_ids: assetIds,
        actor_id: "operator",
        reason: "operator rejected out-of-scope assets in batch",
      }),
    });
    setOutput("handoffPreview", payload);
    setSelectedAssetIds([]);
    await refreshAll();
  } catch (error) {
    setOutput("handoffPreview", error.message);
  }
});

$("probeWebSurface").addEventListener("click", async () => {
  const assetIds = selectedAssetIds();
  if (!state.engagementId || assetIds.length === 0) {
    setOutput("webSurfaceOutput", "Select and approve one or more assets first.");
    return;
  }
  try {
    const payload = await api(`/engagements/${state.engagementId}/web-surface:probe`, {
      method: "POST",
      body: JSON.stringify({
        asset_ids: assetIds,
        actor_id: "operator",
        profile: {
          dry_run: $("webSurfaceDryRun").checked,
          include_httpx: true,
          include_tlsx: true,
          include_wafw00f: true,
          include_cdncheck: true,
          include_katana: $("webSurfaceKatana").checked,
          include_nuclei_safe: $("webSurfaceNucleiSafe").checked,
          include_naabu: $("webSurfaceNaabu").checked,
          include_nmap: $("webSurfaceNmap").checked,
        },
      }),
    });
    setOutput("webSurfaceOutput", {
      web_surface: payload.web_surface,
      relations: payload.relations,
      planned_commands: payload.run.planned_commands,
      command_results: payload.run.command_results,
      candidate_findings: payload.run.candidate_findings,
      evidence_refs: payload.run.evidence_refs,
      warnings: payload.run.warnings,
      dry_run: payload.run.dry_run,
    });
    await refreshAll();
  } catch (error) {
    setOutput("webSurfaceOutput", error.message);
    await refreshAll();
  }
});

$("previewHandoff").addEventListener("click", async () => {
  const assetIds = selectedAssetIds();
  if (!state.engagementId || assetIds.length === 0) {
    setOutput("handoffPreview", "Select and approve one or more assets first.");
    return;
  }
  try {
    const payload = await api(`/engagements/${state.engagementId}/handoffs:preview`, {
      method: "POST",
      body: JSON.stringify({
        asset_ids: assetIds,
        actor_id: "operator",
        reason: "operator selected target for Host Pentest preview",
        skill_refs: state.selectedSkillRefs,
        max_steps: 3,
        model_overrides: currentModelOverrides(),
      }),
    });
    setOutput("handoffPreview", {
      handoffs: payload.handoffs,
      invocations: payload.invocations,
    });
    await refreshEvents();
  } catch (error) {
    setOutput("handoffPreview", error.message);
  }
});

$("prepareHostRun").addEventListener("click", async () => {
  const assetIds = selectedAssetIds();
  if (!state.engagementId || assetIds.length === 0) {
    setOutput("handoffPreview", "Select and approve one or more assets first.");
    return;
  }
  try {
    const payload = await api(`/engagements/${state.engagementId}/host-runs:prepare`, {
      method: "POST",
      body: JSON.stringify({
        asset_ids: assetIds,
        actor_id: "operator",
        reason: "operator prepared isolated Host Pentest run",
        skill_refs: state.selectedSkillRefs,
        max_steps: 3,
        model_overrides: currentModelOverrides(),
      }),
    });
    setOutput("handoffPreview", {
      host_runs: payload.host_runs,
      invocations: payload.invocations,
    });
    await refreshAll();
  } catch (error) {
    setOutput("handoffPreview", error.message);
  }
});

async function startHostRun(runId) {
  if (!state.engagementId || !runId) {
    setOutput("handoffPreview", "Prepare a Host run first.");
    return;
  }
  try {
    const payload = await api(`/engagements/${state.engagementId}/host-runs/${encodeURIComponent(runId)}:start`, {
      method: "POST",
      body: JSON.stringify({
        actor_id: "operator",
      }),
    });
    setOutput("handoffPreview", {
      host_run: payload.host_run,
      message: "Host Agent start requested. Follow logs from the listed runtime path.",
    });
    await refreshAll();
  } catch (error) {
    setOutput("handoffPreview", error.message);
    await refreshAll();
  }
}

refreshHealth();
refreshModelProvider();
renderSkillRecommendations([]);
renderSkillDrafts([]);
setOutput("knowledgeCatalogNotice", "Import or refresh runtime knowledge sources to manage the catalog.");
setOutput("webSurfaceOutput", "Create an engagement, approve an asset, then run a Web surface probe before Host handoff.");
refreshAll();
