/**
 * What each connector-validation check means, in the reader's language.
 *
 * The probe and the config validator publish a check id, a status and (when the check has one) a
 * detail -- the command, the endpoint, the tool name, a count.  They used to publish an English
 * summary and remediation as well, which the console showed nowhere and could not have shown
 * without printing English under a Chinese heading.  The id is the code now and this is the one
 * place that turns it into words; `tests/guard/test_the_mcp_checks_are_named.py` compares the
 * table against the ids the producers can emit.
 */

const MCP_CHECK_KEYS: Record<string, string> = {
  "read_only_probe": "mcp.check.readOnlyProbe",
  "read_only_scope": "mcp.check.readOnlyScope",
  "discovered_schema_validation": "mcp.check.schemaValidation",
  "stdio_launch": "mcp.check.stdioLaunch",
  "stdio_process": "mcp.check.stdioProcess",
  "stdio_probe": "mcp.check.stdioProbe",
  "stdio_pipe": "mcp.check.stdioPipe",
  "stdio_timeout": "mcp.check.stdioTimeout",
  "http_transport": "mcp.check.httpTransport",
  "http_probe": "mcp.check.httpProbe",
  "http_status": "mcp.check.httpStatus",
  "http_empty_response": "mcp.check.httpEmptyResponse",
  "jsonrpc_error": "mcp.check.jsonrpcError",
  "jsonrpc_result_shape": "mcp.check.jsonrpcResultShape",
  "json_response_shape": "mcp.check.jsonResponseShape",
  "tool_catalog_persistence": "mcp.check.catalogPersistence",
  "server_approval": "mcp.check.serverApproval",
  "credential_configuration": "mcp.check.credentialConfiguration",
  "connector_link": "mcp.check.connectorLink",
  "tools_list_shape": "mcp.check.toolsListShape",
  "external_mcp_explicit_channel": "mcp.check.externalMcpChannel",
  "external_mcp_catalog_gate": "mcp.check.externalMcpCatalogGate",
  "external_mcp_risk_mode": "mcp.check.externalMcpRiskMode",
  "external_mcp_human_gate": "mcp.check.externalMcpHumanGate",
  "external_mcp_dry_run": "mcp.check.externalMcpDryRun",
  "external_mcp_argument_contract": "mcp.check.externalMcpArguments",
  "external_mcp_call_exception": "mcp.check.externalMcpCallException",
  "external_mcp_resources_list": "mcp.check.externalMcpResourcesList",
  "external_mcp_resource_read": "mcp.check.externalMcpResourceRead",
};

const MCP_CHECK_STATUS_KEYS: Record<string, string> = {
  "stdio_command:ok": "mcp.check.stdioCommand",
  "stdio_command:blocked": "mcp.check.stdioCommandMissing",
  "http_url:ok": "mcp.check.httpUrl",
  "http_url:blocked": "mcp.check.httpUrlMissing",
  "tool_name:ok": "mcp.check.toolNameValid",
  "tool_name:blocked": "mcp.check.toolNameInvalid",
  "input_schema_object:ok": "mcp.check.schemaObjectOk",
  "input_schema_object:blocked": "mcp.check.schemaObjectInvalid",
  "server_approval:blocked": "mcp.check.serverNotApproved",
  "external_mcp_tools_call:ok": "mcp.check.externalMcpCall",
  "external_mcp_tools_call:warn": "mcp.check.externalMcpCallError",
};

export interface MCPCheckView {
  check_id: string;
  status: string;
  detail?: string;
}

/** The words for one check, or "" when the console has none for that id. */
export function mcpCheckLabel(
  check: MCPCheckView,
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  const key =
    MCP_CHECK_STATUS_KEYS[`${check.check_id}:${check.status}`] || MCP_CHECK_KEYS[check.check_id];
  if (!key) return check.detail || "";
  return check.detail ? L(key, { value1: check.detail }) : L(key);
}
