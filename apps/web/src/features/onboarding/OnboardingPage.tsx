import {
  ApiOutlined,
  CheckCircleOutlined,
  CloudServerOutlined,
  ExperimentOutlined,
  RocketOutlined,
  SafetyCertificateOutlined,
} from "@ant-design/icons";
import {
  Alert,
  App as AntApp,
  Button,
  Card,
  Select,
  Space,
  Spin,
  Steps,
  Tag,
  Typography,
} from "antd";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";

import { api } from "../../api";
import { WorkspaceOverview } from "../../components/product-workspace";
import {
  formatRuntimeV3Cost,
  runtimeV3EnvironmentKindLabel,
  runtimeV3EnvironmentProfileLabel,
} from "../../components/runtime-v3-format";
import { Badge } from "../../components/ui";
import { useI18n } from "../../i18n";
import { useActionFeedback } from "../../product/feedback";
import { formatCount } from "../../product/number-format";
import { formatTimestamp } from "../../product/time-format";
import { userFacingErrorMessage } from "../../product/error-message";
import { WORKSPACE_META, type WorkspaceId } from "../../product/workspaces";
import type {
  OperatorEnvironmentProfile,
  OperatorEnvironmentProfilesResponse,
  OperatorEnvironmentReadinessResponse,
} from "../../types/operator-tools";
import type { RuntimeOnboardingView } from "../../types/system";
import { ModelProviderSettings } from "../settings/model-settings-sections";
import { useSettingsController } from "../settings/use-settings-controller";

const { Paragraph, Text } = Typography;
const ONBOARDING_QUERY_KEY = ["runtime-v3", "onboarding"] as const;

function remoteAccessLabel(L: (key: string) => string, value: string): string {
  const key = `onboarding.environment.remote.${value}`;
  const label = L(key);
  return label === key ? L("onboarding.environment.remote.other") : label;
}

function readinessLabel(L: (key: string) => string, status: string): string {
  const key = `onboarding.readiness.${status}`;
  const label = L(key);
  return label === key ? status : label;
}

export function OnboardingPage() {
  const { L, t } = useI18n();
  const { message } = AntApp.useApp();
  const feedback = useActionFeedback();
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const [selectedProfile, setSelectedProfile] = useState("");
  const onboardingQuery = useQuery({
    queryKey: ONBOARDING_QUERY_KEY,
    queryFn: () => api.runtimeOnboarding() as Promise<RuntimeOnboardingView>,
    refetchInterval: 15_000,
  });
  const profilesQuery = useQuery({
    queryKey: ["runtime-v3", "onboarding", "environment-profiles"],
    queryFn: () => (
      api.operatorEnvironmentProfiles() as Promise<OperatorEnvironmentProfilesResponse>
    ),
    staleTime: 60_000,
  });
  const profiles = useMemo(
    () => profilesQuery.data?.profiles || [],
    [profilesQuery.data?.profiles],
  );
  useEffect(() => {
    if (selectedProfile && profiles.some((item) => item.profile_id === selectedProfile)) {
      return;
    }
    const preferred = onboardingQuery.data?.recommended_environment_profile || "";
    const next = profiles.find((item) => item.profile_id === preferred)
      || profiles[0]
      || null;
    setSelectedProfile(next?.profile_id || "");
  }, [onboardingQuery.data?.recommended_environment_profile, profiles, selectedProfile]);
  const readinessKey = [
    "runtime-v3",
    "onboarding",
    "environment-readiness",
    selectedProfile,
  ] as const;
  const readinessQuery = useQuery({
    queryKey: readinessKey,
    queryFn: () => (
      api.operatorEnvironmentReadiness(selectedProfile, false) as Promise<OperatorEnvironmentReadinessResponse>
    ),
    enabled: Boolean(selectedProfile),
    staleTime: 30_000,
  });
  const probeMutation = useMutation({
    mutationFn: () => (
      api.operatorEnvironmentReadiness(selectedProfile, true) as Promise<OperatorEnvironmentReadinessResponse>
    ),
    onSuccess: (payload) => {
      queryClient.setQueryData(readinessKey, payload);
      message.success(L("onboarding.environment.probeComplete"));
    },
    onError: (error) => {
      message.error(userFacingErrorMessage(error, L));
    },
  });
  const completeMutation = useMutation({
    mutationFn: (skipped: boolean) => (
      api.completeRuntimeOnboarding(skipped) as Promise<RuntimeOnboardingView>
    ),
    onSuccess: (payload) => {
      queryClient.setQueryData(ONBOARDING_QUERY_KEY, payload);
      if (payload.project_count > 0) {
        navigate("/agent");
      } else if (payload.skipped) {
        navigate("/agent");
      } else {
        navigate("/projects?new=1");
      }
    },
    onError: (error) => {
      message.error(userFacingErrorMessage(error, L));
    },
  });
  const runAction = (action: () => Promise<unknown> | unknown, label?: string) => {
    void (async () => {
      const release = feedback.loading();
      try {
        await action();
        await Promise.all([
          queryClient.invalidateQueries({ queryKey: ONBOARDING_QUERY_KEY }),
          queryClient.invalidateQueries({
            queryKey: ["runtime-v3", "onboarding", "environment-profiles"],
          }),
          queryClient.invalidateQueries({
            queryKey: ["runtime-v3", "onboarding", "environment-readiness"],
          }),
        ]);
      } catch (error) {
        feedback.error(userFacingErrorMessage(
          error,
          L,
          label || L("generated.actionFailed"),
        ));
      } finally {
        release();
      }
    })();
  };
  const settings = useSettingsController({
    runAction,
    onOpenWorkspace: (workspace: WorkspaceId) => navigate(WORKSPACE_META[workspace]?.path || "/"),
  });
  if (onboardingQuery.isLoading) {
    return (
      <section className="panel span-12 onboarding-loading">
        <Spin size="large" />
        <Text type="secondary">{L("onboarding.loading")}</Text>
      </section>
    );
  }
  const status = onboardingQuery.data;
  if (onboardingQuery.isError || !status) {
    return (
      <section className="panel span-12">
        <Alert
          type="error"
          showIcon
          title={L("onboarding.loadFailed")}
          description={userFacingErrorMessage(onboardingQuery.error, L)}
          action={(
            <Button onClick={() => void onboardingQuery.refetch()}>
              {L("r3.common.retry")}
            </Button>
          )}
        />
      </section>
    );
  }
  const selectedEnvironment = profiles.find(
    (item) => item.profile_id === selectedProfile,
  ) || null;
  const readiness = probeMutation.data || readinessQuery.data || null;
  const modelReady = Boolean(
    settings.modelProvider?.configured || status.model_configured,
  );
  const environmentReady = profiles.length > 0;
  const projectReady = status.project_count > 0;
  const canComplete = modelReady && environmentReady;

  return (
    <div className="span-12 r3-page onboarding-page">
      <WorkspaceOverview
        eyebrow={L("onboarding.eyebrow")}
        title={L("onboarding.title")}
        description={L("onboarding.description")}
        metrics={[
          {
            label: L("onboarding.metricModel"),
            value: modelReady ? L("onboarding.ready") : L("onboarding.pending"),
          },
          {
            label: L("onboarding.metricEnvironment"),
            value: profiles.length ? `${profiles.length}` : L("onboarding.pending"),
          },
          {
            label: L("onboarding.metricProject"),
            value: projectReady ? `${status.project_count}` : L("onboarding.nextStep"),
          },
        ]}
        actions={(
          <Space wrap>
            <Button
              loading={completeMutation.isPending && completeMutation.variables === true}
              onClick={() => completeMutation.mutate(true)}
            >
              {L("onboarding.skip")}
            </Button>
            <Button
              type="primary"
              icon={<CheckCircleOutlined />}
              disabled={!canComplete}
              loading={completeMutation.isPending && completeMutation.variables === false}
              onClick={() => completeMutation.mutate(false)}
            >
              {projectReady
                ? L("onboarding.finishEnter")
                : L("onboarding.finishCreateProject")}
            </Button>
          </Space>
        )}
      />

      {!status.marker_valid ? (
        <Alert
          type="warning"
          showIcon
          title={L("onboarding.markerCorrupt")}
          description={L("onboarding.markerCorruptHint")}
        />
      ) : null}
      {status.completed ? (
        <Alert
          type={status.skipped ? "warning" : "success"}
          showIcon
          title={L(status.skipped ? "onboarding.wasSkipped" : "onboarding.wasCompleted")}
          description={L("onboarding.reopenHint")}
        />
      ) : null}
      {!modelReady ? (
        <Alert
          type="info"
          showIcon
          title={L("onboarding.modelNeedsSetup")}
          description={L("onboarding.modelNeedsSetupHint")}
        />
      ) : null}

      <div className="onboarding-layout">
        <aside className="onboarding-rail">
          <Card className="onboarding-rail-card">
            <p className="eyebrow">{L("onboarding.railEyebrow")}</p>
            <h2>{L("onboarding.railTitle")}</h2>
            <div className="onboarding-rail-steps">
              {[
                {
                  key: "model",
                  icon: <ApiOutlined />,
                  title: L("onboarding.stepModel"),
                  hint: L("onboarding.stepModelHint"),
                  ready: modelReady,
                },
                {
                  key: "environment",
                  icon: <CloudServerOutlined />,
                  title: L("onboarding.stepEnvironment"),
                  hint: L("onboarding.stepEnvironmentHint"),
                  ready: environmentReady,
                },
                {
                  key: "boundary",
                  icon: <SafetyCertificateOutlined />,
                  title: L("onboarding.stepBoundary"),
                  hint: L("onboarding.stepBoundaryHint"),
                  ready: true,
                },
                {
                  key: "project",
                  icon: <RocketOutlined />,
                  title: L("onboarding.stepProject"),
                  hint: L("onboarding.stepProjectHint"),
                  ready: projectReady,
                },
              ].map((step, index) => (
                <div
                  className={`onboarding-rail-step${step.ready ? " is-ready" : ""}`}
                  key={step.key}
                >
                  <span className="onboarding-rail-index">{step.ready ? "✓" : index + 1}</span>
                  <span className="onboarding-rail-icon">{step.icon}</span>
                  <span className="onboarding-rail-copy">
                    <strong>{step.title}</strong>
                    <Text type="secondary">{step.hint}</Text>
                  </span>
                </div>
              ))}
            </div>
          </Card>
        </aside>

        <main className="onboarding-main">
          <section className="panel onboarding-section" id="onboarding-model">
            <div className="onboarding-section-head">
              <div>
                <p className="eyebrow">{L("onboarding.modelEyebrow")}</p>
                <h2>{L("onboarding.modelTitle")}</h2>
                <Paragraph type="secondary">{L("onboarding.modelDescription")}</Paragraph>
              </div>
              <Badge tone={modelReady ? "ok" : "warn"}>
                {modelReady ? L("onboarding.ready") : L("onboarding.pending")}
              </Badge>
            </div>
            <ModelProviderSettings {...settings} />
          </section>

          <OnboardingEnvironmentSection
            profiles={profiles}
            loadingProfiles={profilesQuery.isLoading}
            profilesError={profilesQuery.isError ? profilesQuery.error : null}
            environmentReady={environmentReady}
            environmentError={status.environment_error}
            selectedProfile={selectedProfile}
            onSelectProfile={setSelectedProfile}
            selectedEnvironment={selectedEnvironment}
            probePending={probeMutation.isPending}
            onProbe={() => probeMutation.mutate()}
            readinessLoading={readinessQuery.isLoading}
            readiness={readiness}
            onOpenSettings={() => navigate("/settings?section=settings-tools")}
          />

          <section className="panel onboarding-section" id="onboarding-boundary">
            <div className="onboarding-section-head">
              <div>
                <p className="eyebrow">{L("onboarding.boundaryEyebrow")}</p>
                <h2>{L("onboarding.boundaryTitle")}</h2>
                <Paragraph type="secondary">{L("onboarding.boundaryDescription")}</Paragraph>
              </div>
              <Badge tone={status.auth_enabled ? "ok" : "warn"}>
                {L("onboarding.boundaryTitle")}
              </Badge>
            </div>
            <div className="onboarding-boundary-grid">
              <article className="onboarding-boundary-card">
                <SafetyCertificateOutlined />
                <strong>{L("onboarding.boundary.adminTitle")}</strong>
                <Text type="secondary">
                  {L(status.auth_enabled
                    ? "onboarding.boundary.adminReady"
                    : "onboarding.boundary.adminDisabled")}
                </Text>
              </article>
              <article className="onboarding-boundary-card">
                <RocketOutlined />
                <strong>{L("onboarding.boundary.scopeTitle")}</strong>
                <Text type="secondary">{L("onboarding.boundary.scopeDetail")}</Text>
              </article>
              <article className="onboarding-boundary-card">
                <CloudServerOutlined />
                <strong>{L("onboarding.boundary.budgetTitle")}</strong>
                <Text type="secondary">
                  {L("onboarding.boundary.budgetDetail", {
                    uncached: settings.modelProvider?.global_uncached_token_budget
                      ? formatCount(settings.modelProvider.global_uncached_token_budget)
                      : L("onboarding.boundary.unlimited"),
                    cost: settings.modelProvider?.global_cost_budget_usd
                      ? formatRuntimeV3Cost(settings.modelProvider.global_cost_budget_usd)
                      : L("onboarding.boundary.unlimited"),
                    tools: settings.modelProvider?.global_tool_call_budget
                      ? formatCount(settings.modelProvider.global_tool_call_budget)
                      : L("onboarding.boundary.unlimited"),
                  })}
                </Text>
              </article>
            </div>
          </section>

          <section className="panel onboarding-section onboarding-finish" id="onboarding-finish">
            <div className="onboarding-section-head">
              <div>
                <p className="eyebrow">{L("onboarding.finishEyebrow")}</p>
                <h2>{L("onboarding.finishTitle")}</h2>
                <Paragraph type="secondary">
                  {projectReady
                    ? L("onboarding.finishExistingProject")
                    : L("onboarding.finishFirstProject")}
                </Paragraph>
              </div>
              <Badge tone={canComplete ? "ok" : "warn"}>
                {canComplete ? L("onboarding.ready") : L("onboarding.pending")}
              </Badge>
            </div>
            {!canComplete ? (
              <Alert
                type="warning"
                showIcon
                title={L("onboarding.finishBlocked")}
                description={L("onboarding.finishBlockedHint")}
              />
            ) : null}
            <div className="onboarding-finish-actions">
              <Button
                loading={completeMutation.isPending && completeMutation.variables === true}
                onClick={() => completeMutation.mutate(true)}
              >
                {L("onboarding.skipHint")}
              </Button>
              <Button
                type="primary"
                size="large"
                icon={<CheckCircleOutlined />}
                disabled={!canComplete}
                loading={completeMutation.isPending && completeMutation.variables === false}
                onClick={() => completeMutation.mutate(false)}
              >
                {projectReady
                  ? L("onboarding.finishEnter")
                  : L("onboarding.finishCreateProject")}
              </Button>
            </div>
          </section>
        </main>
      </div>
    </div>
  );
}

function EnvironmentProfileSummary({
  profile,
}: {
  profile: OperatorEnvironmentProfile;
}) {
  const { L } = useI18n();
  return (
    <div className="onboarding-environment-profile">
      <Space wrap size={[6, 6]}>
        <Tag color="blue">{runtimeV3EnvironmentKindLabel(L, profile.kind)}</Tag>
        <Tag>{remoteAccessLabel(L, profile.remote_access)}</Tag>
        {profile.supports_shell ? <Tag>{L("onboarding.environment.shell")}</Tag> : null}
        {profile.supports_browser ? <Tag>{L("onboarding.environment.browser")}</Tag> : null}
        {profile.supports_binary_execution ? <Tag>{L("onboarding.environment.binary")}</Tag> : null}
        {profile.supports_persistent_workspace ? <Tag>{L("onboarding.environment.persistent")}</Tag> : null}
      </Space>
      <Paragraph type="secondary">
        {profile.description || L("onboarding.environment.profileFallback")}
      </Paragraph>
      {profile.available_providers.length ? (
        <Text type="secondary">
          {L("onboarding.environment.providers", {
            values: profile.available_providers.join(" · "),
          })}
        </Text>
      ) : null}
    </div>
  );
}

function OnboardingEnvironmentSection({
  profiles,
  loadingProfiles,
  profilesError,
  environmentReady,
  environmentError,
  selectedProfile,
  onSelectProfile,
  selectedEnvironment,
  probePending,
  onProbe,
  readinessLoading,
  readiness,
  onOpenSettings,
}: {
  profiles: OperatorEnvironmentProfile[];
  loadingProfiles: boolean;
  profilesError: Error | null;
  environmentReady: boolean;
  environmentError: string;
  selectedProfile: string;
  onSelectProfile: (value: string) => void;
  selectedEnvironment: OperatorEnvironmentProfile | null;
  probePending: boolean;
  onProbe: () => void;
  readinessLoading: boolean;
  readiness: OperatorEnvironmentReadinessResponse | null;
  onOpenSettings: () => void;
}) {
  const { L } = useI18n();
  return (
          <section className="panel onboarding-section" id="onboarding-environment">
            <div className="onboarding-section-head">
              <div>
                <p className="eyebrow">{L("onboarding.environmentEyebrow")}</p>
                <h2>{L("onboarding.environmentTitle")}</h2>
                <Paragraph type="secondary">{L("onboarding.environmentDescription")}</Paragraph>
              </div>
              <Badge tone={environmentReady ? "ok" : "danger"}>
                {environmentReady ? L("onboarding.ready") : L("onboarding.blocked")}
              </Badge>
            </div>
            {profilesError ? (
              <Alert
                type="warning"
                showIcon
                title={L("onboarding.environment.loadFailed")}
                description={userFacingErrorMessage(profilesError, L)}
              />
            ) : null}
            {environmentError ? (
              <Alert
                type="warning"
                showIcon
                title={L("onboarding.environment.statusUnavailable")}
                description={environmentError}
              />
            ) : null}
            <div className="onboarding-environment-grid">
              <div className="onboarding-environment-picker">
                <label className="task-config-field">
                  <span>{L("onboarding.environment.selectLabel")}</span>
                  <Select
                    loading={loadingProfiles}
                    value={selectedProfile || undefined}
                    placeholder={L("onboarding.environment.selectPlaceholder")}
                    options={profiles.map((profile) => ({
                      value: profile.profile_id,
                      label: `${runtimeV3EnvironmentProfileLabel(L, profile.profile_id)} · ${runtimeV3EnvironmentKindLabel(L, profile.kind)}`,
                    }))}
                    onChange={onSelectProfile}
                  />
                </label>
                {selectedEnvironment ? (
                  <EnvironmentProfileSummary profile={selectedEnvironment} />
                ) : (
                  <Alert
                    type="error"
                    showIcon
                    title={L("onboarding.environment.none")}
                    description={L("onboarding.environment.noneHint")}
                  />
                )}
                <Space wrap>
                  <Button
                    type="primary"
                    icon={<ExperimentOutlined />}
                    disabled={!selectedProfile}
                    loading={probePending}
                    onClick={onProbe}
                  >
                    {L("onboarding.environment.probe")}
                  </Button>
                  <Button
                    onClick={onOpenSettings}
                  >
                    {L("onboarding.environment.openSettings")}
                  </Button>
                </Space>
              </div>
              <div className="onboarding-readiness-panel">
                {readinessLoading ? (
                  <Spin aria-label={L("onboarding.environment.checking")} />
                ) : readiness ? (
                  <>
                    <Alert
                      type={readiness.status === "ready"
                        ? "success"
                        : readiness.status === "blocked"
                          ? "error"
                          : "warning"}
                      showIcon
                      title={readinessLabel(L, readiness.status)}
                      description={readiness.probe
                        ? L("onboarding.environment.lastProbe", {
                            time: formatTimestamp(readiness.checked_at),
                          })
                        : L("onboarding.environment.preflightOnly")}
                    />
                    <div className="onboarding-readiness-checks">
                      {readiness.checks.map((check) => (
                        <div className="onboarding-readiness-row" key={`${check.category}:${check.check_id}:${check.provider}`}>
                          <span>
                            <strong>{check.provider}</strong>
                            <Text type="secondary"> · {L(`onboarding.readiness.category.${check.category}`)}</Text>
                          </span>
                          <Tag color={check.status === "available"
                            ? "success"
                            : check.status === "unavailable"
                              ? "error"
                              : "warning"}
                          >
                            {readinessLabel(L, check.status)}
                          </Tag>
                          {check.repair_hint ? (
                            <Text type="secondary">{check.repair_hint}</Text>
                          ) : null}
                        </div>
                      ))}
                    </div>
                    {readiness.capability_issues.length ? (
                      <Alert
                        type="warning"
                        showIcon
                        title={L("onboarding.environment.capabilityIssues", {
                          count: readiness.capability_issues.length,
                        })}
                        description={readiness.capability_issues
                          .slice(0, 6)
                          .map((issue) => `${issue.capability_id}: ${issue.reason || issue.status}`)
                          .join(" · ")}
                      />
                    ) : null}
                  </>
                ) : (
                  <Text type="secondary">{L("onboarding.environment.noReport")}</Text>
                )}
              </div>
            </div>
          </section>
  );
}
