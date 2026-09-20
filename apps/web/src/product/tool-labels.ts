/**
 * Tool id → what the operator reads.
 *
 * Three screens had grown their own map (the conversation stream, the asset page's validation
 * column, the mapping depth panel), so the same tool could be named two ways -- and a tool that
 * only one map knew about stayed an internal id on every other screen.  One map, one fallback.
 */

type Localizer = (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;

const TOOL_NAME_KEYS: Record<string, string> = {
  curl_http_probe: "conv.toolName.curl_http_probe",
  httpx: "conv.toolName.httpx_probe",
  httpx_probe: "conv.toolName.httpx_probe",
  ffuf_content_discovery: "conv.toolName.ffuf_content_discovery",
  whatweb_fingerprint: "conv.toolName.whatweb_fingerprint",
  nuclei: "conv.toolName.nuclei_safe",
  nuclei_safe: "conv.toolName.nuclei_safe",
  katana: "conv.toolName.katana",
  wafw00f: "conv.toolName.wafw00f",
  cdncheck: "conv.toolName.cdncheck",
  nmap: "generated.toolLabelNmap",
  naabu: "generated.toolLabelNmap",
  dirsearch: "generated.toolLabelDirsearch",
  dalfox: "generated.toolLabelDalfox",
  sqlmap: "conv.toolName.sqlmap",
  tlsx: "conv.toolName.tlsx",
  knowledge_search: "conv.toolName.knowledge_search",
  knowledge_get_document_metadata: "conv.toolName.knowledge_get_document_metadata",
  skill_search: "conv.toolName.skill_search",
  resource_read: "conv.toolName.resource_read",
  interaction_start: "conv.toolName.interaction_start",
  kali_bash_exec: "conv.toolName.kali_bash_exec",
  browser_verify: "conv.toolName.browser_verify",
  cve_lookup: "conv.toolName.cve_lookup",
  skill_load: "generated.toolLabelSkillLoad",
  evidence_judge: "generated.toolLabelEvidenceJudge",
  // The rest of the union the conversation module used to keep a second copy of.  Two maps
  // meant one tool could be named two ways -- the deep-test trace printed the id
  // title-cased ("Ffuf Content Discovery") because that copy had no entry for it while this
  // one did.  Merging them is the fix; the check below keeps a second map from growing back.
  tool_search: "tool.label.tool_search",
  agent_finish: "tool.label.agent_finish",
  agent_view_graph: "tool.label.agent_view_graph",
  local_file_write_artifact: "tool.label.local_file_write_artifact",
  local_file_read: "tool.label.local_file_read",
  skill_chain: "tool.label.skill_chain",
  payload_generate: "tool.label.payload_generate",
  http_replay_workflow: "tool.label.http_replay_workflow",
  poc_sandbox_run: "tool.label.poc_sandbox_run",
  poc_contract_create: "tool.label.poc_contract_create",
  poc_contract_verify: "tool.label.poc_contract_verify",
  poc_contract_list: "tool.label.poc_contract_list",
  canary_create: "tool.label.canary_create",
  canary_observe: "tool.label.canary_observe",
  canary_list: "tool.label.canary_list",
  sqlmap_safe_probe: "tool.label.sqlmap_safe_probe",
  ffuf: "tool.label.ffuf",
  whatweb: "tool.label.whatweb",
  nikto: "tool.label.nikto",
  wpscan: "tool.label.wpscan",
  gobuster: "tool.label.gobuster",
  arjun: "tool.label.arjun",
  jwt_tool: "tool.label.jwt_tool",
  dnsx: "tool.label.dnsx",
  ssh_audit: "tool.label.ssh_audit",
  hydra: "tool.label.hydra",
  ncat_listen: "tool.label.ncat_listen",
  ncat_reverse: "tool.label.ncat_reverse",
  socat_forward: "tool.label.socat_forward",
  tcp_send_raw: "tool.label.tcp_send_raw",
};

/** The tool's own name, or the id made readable; never a snake_case id on screen. */
export function toolLabel(toolId: string | null | undefined, L: Localizer): string {
  const key = String(toolId || "").trim().toLowerCase();
  if (!key) return "";
  const localeKey = TOOL_NAME_KEYS[key];
  if (localeKey) {
    const translated = L(localeKey);
    if (translated && translated !== localeKey) return translated;
  }
  // An id nobody has named yet still has to be readable: "capability_probe" -> "capability probe".
  return key.replace(/[_-]+/g, " ").trim();
}

export function toolLabelList(toolIds: readonly string[] | null | undefined, L: Localizer): string {
  return (toolIds || [])
    .map((toolId) => toolLabel(toolId, L))
    .filter(Boolean)
    .join("、");
}

/**
 * Prose written by the model often names a tool by its id ("可再用 browser_verify 做浏览器侧确认").
 * That is the writer's vocabulary, not the reader's, so the known ids inside a sentence are
 * replaced with their names. Unknown ids are left alone rather than guessed at.
 */
export function replaceToolIds(text: unknown, L: Localizer): string {
  const raw = String(text ?? "");
  if (!raw) return raw;
  let result = raw;
  for (const id of Object.keys(TOOL_NAME_KEYS)) {
    if (!result.includes(id)) continue;
    result = result.split(id).join(toolLabel(id, L));
  }
  return result;
}
