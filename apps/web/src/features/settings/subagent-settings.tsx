import { useState } from "react";

import { useI18n } from "../../i18n";
import { Alert, Button, Card, Input, InputNumber, Space, Switch, Table, Tag, Typography } from "antd";
import type { TableColumnsType } from "antd";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { api } from "../../api";
import type {
  AgentRuntimeConfigDocument,
  AgentRuntimeConfigResponse,
  EffectiveSubagentProfile,
  SubagentProfileListResponse,
} from "../../types";

const { Text, Paragraph } = Typography;

function ProfileToolsInput({
  profile,
  onSaved,
}: {
  profile: EffectiveSubagentProfile;
  onSaved: () => void;
}) {
  const { L } = useI18n();
  const [value, setValue] = useState(profile.required_tools.join(", "));
  const saveTools = useMutation({
    mutationFn: (tools: string[]) =>
      api.updateSubagentProfile(profile.profile_id, {
        required_tools: tools,
        actor_id: "operator",
      }),
    onSuccess: onSaved,
  });
  return (
    <Space size={4} wrap>
      <Input
        size="small"
        value={value}
        style={{ width: 220 }}
        onChange={(event) => setValue(event.target.value)}
        onBlur={() => {
          const tools = value
            .split(",")
            .map((item) => item.trim())
            .filter(Boolean);
          if (tools.join(", ") !== profile.required_tools.join(", ")) {
            saveTools.mutate(tools);
          }
        }}
      />
      {saveTools.isPending ? <Text type="secondary">{L("ui.saving")}</Text> : null}
    </Space>
  );
}

export function SubagentSettings() {
  const { L } = useI18n();
  const queryClient = useQueryClient();
  const profilesQuery = useQuery({
    queryKey: ["netsec", "subagent-profiles"],
    queryFn: () => api.subagentProfiles() as Promise<SubagentProfileListResponse>,
    refetchOnWindowFocus: true,
    staleTime: 10_000,
  });
  const runtimeQuery = useQuery({
    queryKey: ["netsec", "agent-runtime-config"],
    queryFn: () => api.agentRuntimeConfig() as Promise<AgentRuntimeConfigResponse>,
    refetchOnWindowFocus: true,
    staleTime: 10_000,
  });
  const [runtimeDraft, setRuntimeDraft] = useState<AgentRuntimeConfigDocument | null>(null);

  const refresh = () => {
    queryClient.invalidateQueries({ queryKey: ["netsec", "subagent-profiles"] });
    queryClient.invalidateQueries({ queryKey: ["netsec", "agent-runtime-config"] });
  };

  const toggleEnabled = useMutation({
    mutationFn: (profile: EffectiveSubagentProfile) =>
      api.updateSubagentProfile(profile.profile_id, {
        enabled: !profile.enabled,
        actor_id: "operator",
      }),
    onSuccess: refresh,
  });

  const resetProfile = useMutation({
    mutationFn: (profileId: string) => api.resetSubagentProfile(profileId),
    onSuccess: refresh,
  });

  const saveRuntime = useMutation({
    mutationFn: (document: AgentRuntimeConfigDocument) =>
      api.updateAgentRuntimeConfig({
        max_tasks_per_engagement: document.max_tasks_per_engagement,
        max_parallel_tasks_per_engagement: document.max_parallel_tasks_per_engagement,
        max_turns_per_task: document.max_turns_per_task,
        max_total_turns_per_task: document.max_total_turns_per_task,
        actor_id: "operator",
      }),
    onSuccess: () => {
      refresh();
      setRuntimeDraft(null);
    },
  });

  const profiles = profilesQuery.data?.profiles || [];
  const runtime = runtimeDraft || runtimeQuery.data?.config || null;
  const columns: TableColumnsType<EffectiveSubagentProfile> = [
    {
      title: "Profile",
      key: "profile",
      width: 260,
      render: (_, profile) => (
        <Space orientation="vertical" size={0}>
          <Text strong>{profile.name}</Text>
          <Text type="secondary" code>{profile.profile_id}</Text>
          <Text type="secondary" style={{ fontSize: 12 }}>
            {profile.agent_role} · {profile.worker_kind}
          </Text>
        </Space>
      ),
    },
    {
      title: L("ui.toolset"),
      key: "tools",
      width: 320,
      render: (_, profile) => <ProfileToolsInput profile={profile} onSaved={refresh} />,
    },
    {
      title: L("ui.toolTurnLimit"),
      key: "max_tool_calls",
      width: 150,
      render: (_, profile) => (
        <InputNumber
          min={1}
          max={32}
          size="small"
          value={profile.max_tool_calls}
          onChange={(value) => {
            if (value) {
              api
                .updateSubagentProfile(profile.profile_id, {
                  max_tool_calls: value,
                  actor_id: "operator",
                })
                .then(refresh)
                .catch(() => undefined);
            }
          }}
        />
      ),
    },    {
      title: L("ui.budgetContract"),
      key: "budget_contract",
      width: 260,
      render: (_, profile) => {
        const budget = profile.budget || {};
        const parts: string[] = [];
        if (budget.max_turns) parts.push(L("ui.budgetPerRunTurns", { count: budget.max_turns }));
        if (budget.max_total_turns) parts.push(L("ui.budgetTotalTurns", { count: budget.max_total_turns }));
        if (budget.max_tokens) parts.push(`Token ${budget.max_tokens}`);
        if (budget.max_wall_clock_seconds) parts.push(L("ui.budgetWallClock", { value: budget.max_wall_clock_seconds }));
        if (budget.max_tool_wall_clock_seconds) parts.push(L("ui.budgetToolWallClock", { value: budget.max_tool_wall_clock_seconds }));
        if (budget.ttl_seconds) parts.push(`TTL ${budget.ttl_seconds}s`);
        const schemaKeys = Object.keys(profile.result_schema || {});
        return (
          <Space orientation="vertical" size={2}>
            {parts.length ? (
              <Text type="secondary" style={{ fontSize: 12 }}>
                {parts.join(" · ")}
              </Text>
            ) : (
              <Text type="secondary" style={{ fontSize: 12 }}>
                {L("ui.inheritRoleDefault")}
              </Text>
            )}
            {schemaKeys.length ? (
              <Tag style={{ fontSize: 11 }}>{L("ui.contractSchema", { keys: schemaKeys.join(", ") })}</Tag>
            ) : (
              <Tag style={{ fontSize: 11 }}>{L("ui.noContract")}</Tag>
            )}
          </Space>
        );
      },
    },

    {
      title: L("ui.enabled"),
      key: "enabled",
      width: 90,
      render: (_, profile) => (
        <Switch
          checked={profile.enabled}
          loading={toggleEnabled.isPending}
          onChange={() => toggleEnabled.mutate(profile)}
        />
      ),
    },
    {
      title: L("ui.status"),
      key: "overridden",
      width: 130,
      render: (_, profile) => (
        <Space size={4} wrap>
          <Tag color={profile.enabled ? "green" : "default"}>{profile.enabled ? L("ui.enabled") : L("ui.disabled")}</Tag>
          {profile.overridden.length ? <Tag color="orange">{L("ui.customized")}</Tag> : <Tag>{L("ui.default")}</Tag>}
        </Space>
      ),
    },
    {
      title: L("ui.actions"),
      key: "actions",
      width: 100,
      render: (_, profile) => (
        <Button
          size="small"
          disabled={!profile.overridden.length}
          loading={resetProfile.isPending}
          onClick={() => resetProfile.mutate(profile.profile_id)}
        >
          {L("ui.reset")}
        </Button>
      ),
    },
  ];

  return (
    <Space orientation="vertical" style={{ width: "100%" }} size={16}>
      <Alert
        type="info"
        showIcon
        message={L("ui.subagentProfileCard")}
        description={
          profilesQuery.data
            ? L("ui.profileSummary", { count: profiles.length, enabled: profilesQuery.data.enabled_count, disabled: profilesQuery.data.disabled_count, path: profilesQuery.data.config_path })
            : L("ui.loading")
        }
      />

      <Table<EffectiveSubagentProfile>
        rowKey="profile_id"
        size="small"
        loading={profilesQuery.isPending}
        dataSource={profiles}
        columns={columns}
        pagination={false}
      />

      <Card title={L("ui.agentRuntimeTitle")} size="small">
        {runtime ? (
          <Space orientation="vertical" style={{ width: "100%" }} size={12}>
            <Space wrap>
              <span>
                {L("ui.tasksPerClaim")}:{" "}
                <InputNumber
                  min={1}
                  max={64}
                  value={runtime.max_tasks_per_engagement}
                  onChange={(value) =>
                    setRuntimeDraft((current) =>
                      current
                        ? { ...current, max_tasks_per_engagement: value ?? current.max_tasks_per_engagement }
                        : runtime,
                    )
                  }
                />
              </span>
              <span>
                {L("ui.parallelSubagents")}:{" "}
                <InputNumber
                  min={1}
                  max={16}
                  value={runtime.max_parallel_tasks_per_engagement}
                  onChange={(value) =>
                    setRuntimeDraft((current) =>
                      current
                        ? {
                            ...current,
                            max_parallel_tasks_per_engagement:
                              value ?? current.max_parallel_tasks_per_engagement,
                          }
                        : runtime,
                    )
                  }
                />
              </span>
              <span>
                {L("ui.perRunTurns")}:{" "}
                <InputNumber
                  min={1}
                  max={64}
                  value={runtime.max_turns_per_task}
                  onChange={(value) =>
                    setRuntimeDraft((current) =>
                      current
                        ? { ...current, max_turns_per_task: value ?? current.max_turns_per_task }
                        : runtime,
                    )
                  }
                />
              </span>
              <span>
                {L("ui.totalRunTurns")}:{" "}
                <InputNumber
                  min={1}
                  max={500}
                  value={runtime.max_total_turns_per_task}
                  onChange={(value) =>
                    setRuntimeDraft((current) =>
                      current
                        ? {
                            ...current,
                            max_total_turns_per_task:
                              value ?? current.max_total_turns_per_task,
                          }
                        : runtime,
                    )
                  }
                />
              </span>
              <Button
                type="primary"
                size="small"
                loading={saveRuntime.isPending}
                disabled={!runtimeDraft}
                onClick={() => runtimeDraft && saveRuntime.mutate(runtimeDraft)}
              >
                {L("ui.saveNow")}
              </Button>
              {runtimeDraft ? (
                <Button size="small" onClick={() => setRuntimeDraft(null)}>
                  {L("ui.cancel")}
                </Button>
              ) : null}
            </Space>
            <Text type="secondary">
              {L("ui.runtimeNote")}
            </Text>
          </Space>
        ) : (
          <Text type="secondary">{L("ui.loading")}</Text>
        )}
      </Card>
    </Space>
  );
}


