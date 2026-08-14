import { useState } from "react";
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
      {saveTools.isPending ? <Text type="secondary">保存中…</Text> : null}
    </Space>
  );
}

export function SubagentSettings() {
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
      title: "工具集",
      key: "tools",
      width: 320,
      render: (_, profile) => <ProfileToolsInput profile={profile} onSaved={refresh} />,
    },
    {
      title: "工具轮次上限",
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
      title: "预算 / 完成契约",
      key: "budget_contract",
      width: 260,
      render: (_, profile) => {
        const budget = profile.budget || {};
        const parts: string[] = [];
        if (budget.max_turns) parts.push(`单次轮次 ${budget.max_turns}`);
        if (budget.max_total_turns) parts.push(`总轮次 ${budget.max_total_turns}`);
        if (budget.max_tokens) parts.push(`Token ${budget.max_tokens}`);
        if (budget.max_wall_clock_seconds) parts.push(`墙钟 ${budget.max_wall_clock_seconds}s`);
        if (budget.max_tool_wall_clock_seconds) parts.push(`工具 ${budget.max_tool_wall_clock_seconds}s`);
        if (budget.ttl_seconds) parts.push(`TTL ${budget.ttl_seconds}s`);
        const schemaKeys = Object.keys(profile.result_schema || {});
        return (
          <Space direction="vertical" size={2}>
            {parts.length ? (
              <Text type="secondary" style={{ fontSize: 12 }}>
                {parts.join(" · ")}
              </Text>
            ) : (
              <Text type="secondary" style={{ fontSize: 12 }}>
                继承角色默认
              </Text>
            )}
            {schemaKeys.length ? (
              <Tag style={{ fontSize: 11 }}>完成契约: {schemaKeys.join(", ")}</Tag>
            ) : (
              <Tag style={{ fontSize: 11 }}>无额外完成契约</Tag>
            )}
          </Space>
        );
      },
    },

    {
      title: "启用",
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
      title: "状态",
      key: "overridden",
      width: 130,
      render: (_, profile) => (
        <Space size={4} wrap>
          <Tag color={profile.enabled ? "green" : "default"}>{profile.enabled ? "启用" : "停用"}</Tag>
          {profile.overridden.length ? <Tag color="orange">已自定义</Tag> : <Tag>默认</Tag>}
        </Space>
      ),
    },
    {
      title: "操作",
      key: "actions",
      width: 100,
      render: (_, profile) => (
        <Button
          size="small"
          disabled={!profile.overridden.length}
          loading={resetProfile.isPending}
          onClick={() => resetProfile.mutate(profile.profile_id)}
        >
          重置
        </Button>
      ),
    },
  ];

  return (
    <Space direction="vertical" style={{ width: "100%" }} size={16}>
      <Alert
        type="info"
        showIcon
        message="子 Agent 专家 Profile"
        description={
          profilesQuery.data
            ? `共 ${profiles.length} 个（启用 ${profilesQuery.data.enabled_count} / 停用 ${profilesQuery.data.disabled_count}）。模型通过 agent_spawn(profile=...) 只能调用已启用的 Profile；停用后系统会拒绝生成该专家。配置持久化于 ${profilesQuery.data.config_path}。`
            : "加载中…"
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

      <Card title="Agent 运行时并发与轮次上限" size="small">
        {runtime ? (
          <Space direction="vertical" style={{ width: "100%" }} size={12}>
            <Space wrap>
              <span>
                每任务领取上限：{" "}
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
                并行子 Agent 数：{" "}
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
                单段轮次：{" "}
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
                任务总轮次：{" "}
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
                保存（即时生效）
              </Button>
              {runtimeDraft ? (
                <Button size="small" onClick={() => setRuntimeDraft(null)}>
                  取消
                </Button>
              ) : null}
            </Space>
            <Text type="secondary">
              并发与轮次上限对嵌入式 Agent Worker 即时生效（无需重启）；外部 systemd worker 仍使用各自的
              --agent-worker-* 参数。
            </Text>
          </Space>
        ) : (
          <Text type="secondary">加载中…</Text>
        )}
      </Card>
    </Space>
  );
}
