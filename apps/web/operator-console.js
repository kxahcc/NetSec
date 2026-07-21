const state = {
  engagementId: "",
  selectedAssetId: "",
  selectedSkillRefs: [],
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

async function refreshHealth() {
  try {
    const health = await api("/health");
    $("apiStatus").textContent = `${health.status} on ${health.host}:${health.port}`;
  } catch (error) {
    $("apiStatus").textContent = `API error: ${error.message}`;
  }
}

async function refreshAssets() {
  if (!state.engagementId) {
    $("assetsTable").innerHTML = "<p class=\"empty\">Create an engagement first.</p>";
    return;
  }
  const payload = await api(`/engagements/${state.engagementId}/assets`);
  const rows = payload.assets
    .map((asset) => {
      const selected = state.selectedAssetId === asset.asset_id ? "checked" : "";
      return `
        <tr>
          <td><input type="radio" name="assetPick" value="${escapeHtml(asset.asset_id)}" ${selected} /></td>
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
      state.selectedAssetId = event.target.value;
    });
  });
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
      return `
        <tr>
          <td>${escapeHtml(run.run_id)}</td>
          <td><span class="tag ${escapeHtml(run.status)}">${escapeHtml(run.status)}</span></td>
          <td>${escapeHtml(run.handoff?.target?.host || run.handoff?.target?.ip || run.handoff?.target?.url || "-")}</td>
          <td>${escapeHtml(skillRefs.join(", ") || "-")}</td>
          <td><code>${escapeHtml(command)}</code></td>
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
          <th>Invocation</th>
        </tr>
      </thead>
      <tbody>${rows || "<tr><td colspan=\"5\">No Host runs prepared yet.</td></tr>"}</tbody>
    </table>
  `;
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

async function refreshAll() {
  await refreshAssets();
  await refreshHostRuns();
  await refreshEvents();
}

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
    state.selectedAssetId = "";
    state.selectedSkillRefs = [];
    $("activeEngagement").textContent = payload.engagement_id;
    setOutput("scopePreview", payload.scope_snapshot);
    setOutput("handoffPreview", "Approve an asset and preview a handoff.");
    renderSkillRecommendations([]);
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
    state.selectedAssetId = payload.assets[0].asset_id;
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
      state.selectedAssetId = ingestedAssets[0].asset_id;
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
    const payload = await api("/skills:recommend", {
      method: "POST",
      body: JSON.stringify({
        context: {
          technologies: ["generic-web"],
          services: ["http", "https"],
          vulnerability_families: ["exposure"],
          asset_type: $("assetType").value || "subdomain",
          risk_mode: $("riskMode").value,
          max_results: 5,
        },
      }),
    });
    renderSkillRecommendations(payload.recommendations || []);
  } catch (error) {
    $("skillList").innerHTML = `<p class="empty">${escapeHtml(error.message)}</p>`;
  }
});

$("approveSelected").addEventListener("click", async () => {
  if (!state.engagementId || !state.selectedAssetId) {
    setOutput("handoffPreview", "Select an asset first.");
    return;
  }
  try {
    const payload = await api(`/engagements/${state.engagementId}/assets:approve`, {
      method: "POST",
      body: JSON.stringify({
        asset_ids: [state.selectedAssetId],
        actor_id: "operator",
        reason: "operator approved scope",
      }),
    });
    setOutput("handoffPreview", payload);
    await refreshAll();
  } catch (error) {
    setOutput("handoffPreview", error.message);
  }
});

$("previewHandoff").addEventListener("click", async () => {
  if (!state.engagementId || !state.selectedAssetId) {
    setOutput("handoffPreview", "Select and approve an asset first.");
    return;
  }
  try {
    const payload = await api(`/engagements/${state.engagementId}/handoffs:preview`, {
      method: "POST",
      body: JSON.stringify({
        asset_ids: [state.selectedAssetId],
        actor_id: "operator",
        reason: "operator selected target for Host Pentest preview",
        skill_refs: state.selectedSkillRefs,
        max_steps: 3,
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
  if (!state.engagementId || !state.selectedAssetId) {
    setOutput("handoffPreview", "Select and approve an asset first.");
    return;
  }
  try {
    const payload = await api(`/engagements/${state.engagementId}/host-runs:prepare`, {
      method: "POST",
      body: JSON.stringify({
        asset_ids: [state.selectedAssetId],
        actor_id: "operator",
        reason: "operator prepared isolated Host Pentest run",
        skill_refs: state.selectedSkillRefs,
        max_steps: 3,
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

refreshHealth();
renderSkillRecommendations([]);
refreshAll();
