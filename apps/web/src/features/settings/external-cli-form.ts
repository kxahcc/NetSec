import type {
  ExternalCliArgument,
  ExternalCliArgumentMode,
  ExternalCliArgumentType,
  ExternalCliInvocationMode,
  ExternalCliResultProjection,
  ExternalCliTool,
} from "../../types";


export const ARG_TYPES: ExternalCliArgumentType[] = ["string", "integer", "number", "boolean", "array", "object"];
export const ARG_MODES: ExternalCliArgumentMode[] = ["value", "repeat", "switch", "json", "positional"];
export const INVOCATION_MODES: ExternalCliInvocationMode[] = ["typed", "argv"];
export const SCOPE_TYPES = ["network", "workspace", "resource", "none"] as const;
export const EFFECT_TYPES = ["read_only", "mutating", "external_side_effect"] as const;
export const RISK_LEVELS = ["low", "medium", "high", "critical"] as const;


export type ArgumentFormValue = {
  name: string;
  flag: string;
  type: ExternalCliArgumentType;
  mode: ExternalCliArgumentMode;
  required: boolean;
  description: string;
  enum_text: string;
  items_type: ExternalCliArgumentType;
  minimum: number | null;
  maximum: number | null;
};

export type ToolFormValues = {
  capability_id: string;
  pack_id: string;
  title: string;
  description: string;
  invocation_mode: ExternalCliInvocationMode;
  command_text: string;
  domains: string[];
  effect_class: ExternalCliTool["effect_class"];
  scope_type: ExternalCliTool["scope_type"];
  target_argument: string;
  risk: ExternalCliTool["risk"];
  timeout_seconds: number;
  output_mode: ExternalCliTool["output_mode"];
  working_directory: string;
  result_projection_enabled: boolean;
  result_projection: ExternalCliResultProjection;
  enabled: boolean;
  read_only_confirmed: boolean;
  arguments: ArgumentFormValue[];
};


function parseEnumValue(value: string, type: ExternalCliArgumentType): string | number | boolean {
  const trimmed = value.trim();
  if (type === "integer") return Number.parseInt(trimmed, 10);
  if (type === "number") return Number(trimmed);
  if (type === "boolean") return trimmed.toLowerCase() === "true";
  return trimmed;
}


function argumentToForm(argument: ExternalCliArgument): ArgumentFormValue {
  return {
    name: argument.name,
    flag: argument.flag,
    type: argument.type,
    mode: argument.mode,
    required: argument.required,
    description: argument.description || "",
    enum_text: (argument.enum || []).map(String).join(", "),
    items_type: argument.items_type || "string",
    minimum: argument.minimum ?? null,
    maximum: argument.maximum ?? null,
  };
}


export function defaultProjection(): ExternalCliResultProjection {
  return {
    root_path: "",
    assets: {
      items_path: "assets",
      asset_type: "",
      asset_type_path: "asset_type",
      value_path: "value",
      attributes_path: "attributes",
      confidence_path: "confidence",
    },
    coverage: {
      items_path: "coverage",
      surface: "",
      surface_path: "surface",
      subject_path: "subject",
      state: "",
      state_path: "state",
      summary_path: "summary",
      details_path: "details",
    },
    signals: {
      items_path: "signals",
      signal_type: "",
      signal_type_path: "signal_type",
      summary_path: "summary",
      details_path: "details",
      confidence_path: "confidence",
    },
    relations: {
      items_path: "relations",
      relation_type: "",
      relation_type_path: "relation_type",
      source_type: "",
      source_type_path: "source_type",
      source_value_path: "source_value",
      target_type: "",
      target_type_path: "target_type",
      target_value_path: "target_value",
      attributes_path: "attributes",
      confidence_path: "confidence",
    },
  };
}


export function toolToForm(tool: ExternalCliTool): ToolFormValues {
  return {
    capability_id: tool.capability_id,
    pack_id: tool.pack_id,
    title: tool.title,
    description: tool.description,
    invocation_mode: tool.invocation_mode || "typed",
    command_text: tool.command.join("\n"),
    domains: tool.domains || ["external"],
    effect_class: tool.effect_class,
    scope_type: tool.scope_type,
    target_argument: tool.target_argument,
    risk: tool.risk,
    timeout_seconds: tool.timeout_seconds,
    output_mode: tool.output_mode,
    working_directory: tool.working_directory || "",
    result_projection_enabled: Boolean(tool.result_projection),
    result_projection: tool.result_projection || defaultProjection(),
    enabled: tool.enabled,
    read_only_confirmed: false,
    arguments: (tool.arguments || []).map(argumentToForm),
  };
}


export function blankToolForm(): ToolFormValues {
  return {
    capability_id: "external.",
    pack_id: "external-cli",
    title: "",
    description: "",
    invocation_mode: "typed",
    command_text: "",
    domains: ["external"],
    effect_class: "read_only",
    scope_type: "network",
    target_argument: "target",
    risk: "medium",
    timeout_seconds: 120,
    output_mode: "text",
    working_directory: "",
    result_projection_enabled: false,
    result_projection: defaultProjection(),
    enabled: true,
    read_only_confirmed: true,
    arguments: [{
      name: "target",
      flag: "--target",
      type: "string",
      mode: "value",
      required: true,
      description: "Authorized target value.",
      enum_text: "",
      items_type: "string",
      minimum: null,
      maximum: null,
    }],
  };
}


export function formToTool(values: ToolFormValues): ExternalCliTool {
  const command = values.command_text.split(/\r?\n/).map((item) => item.trim()).filter(Boolean);
  const invocationMode = values.invocation_mode || "typed";
  const argvMode = invocationMode === "argv";
  const argumentsList: ExternalCliArgument[] = argvMode ? [] : (values.arguments || []).map((item) => ({
    name: (item.name || "").trim(),
    flag: (item.flag || "").trim(),
    type: item.type || "string",
    mode: item.mode || "value",
    required: Boolean(item.required),
    description: item.description || "",
    enum: (item.enum_text || "")
      .split(",")
      .map((entry) => entry.trim())
      .filter(Boolean)
      .map((entry) => parseEnumValue(entry, item.type || "string")),
    items_type: item.items_type || "string",
    minimum: item.minimum ?? null,
    maximum: item.maximum ?? null,
  }));
  return {
    capability_id: values.capability_id.trim(),
    pack_id: values.pack_id.trim(),
    title: values.title || "",
    description: values.description.trim(),
    invocation_mode: invocationMode,
    read_only_reviewed: argvMode ? Boolean(values.read_only_confirmed) : false,
    command,
    arguments: argumentsList,
    domains: values.domains || ["external"],
    effect_class: argvMode ? "read_only" : values.effect_class,
    scope_type: argvMode ? "none" : values.scope_type,
    requires_scope: argvMode ? false : values.scope_type !== "none",
    target_argument: argvMode || values.scope_type === "none" ? "" : values.target_argument.trim(),
    risk: values.risk,
    timeout_seconds: Number(values.timeout_seconds || 120),
    output_mode: values.output_mode,
    working_directory: (values.working_directory || "").trim(),
    result_projection: values.result_projection_enabled
      ? values.result_projection || defaultProjection()
      : null,
    enabled: Boolean(values.enabled),
  };
}


function portablePart(value: string, fallback: string): string {
  const cleaned = String(value || "")
    .toLowerCase()
    .replace(/[^a-z0-9_.:-]+/g, "_")
    .replace(/^_+|_+$/g, "");
  return cleaned || fallback;
}


export function draftToolFromExecutable(
  executable: string,
  profileId: string,
  description?: string,
): ExternalCliTool {
  const executablePart = portablePart(executable, "tool");
  const profilePart = portablePart(profileId, "environment");
  return {
    capability_id: `external.${profilePart}.${executablePart}`.slice(0, 160),
    pack_id: `external-${profilePart}`.slice(0, 160),
    title: executable,
    description: description
      || `Read-only CLI ${executable} provided by execution environment ${profileId}. Review its arguments, risk and output mode before saving.`,
    invocation_mode: "argv",
    read_only_reviewed: false,
    command: [executable],
    arguments: [],
    domains: ["external"],
    effect_class: "read_only",
    scope_type: "none",
    requires_scope: false,
    target_argument: "",
    risk: "medium",
    timeout_seconds: 120,
    output_mode: "text",
    working_directory: "",
    result_projection: null,
    enabled: true,
  };
}
