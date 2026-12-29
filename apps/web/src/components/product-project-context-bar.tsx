import { AppstoreOutlined, SettingOutlined } from "@ant-design/icons";
import { Button, Select, Space, Tag, Typography } from "antd";

import { useI18n } from "../i18n";
import {
  runtimeV3StatusLabel,
  runtimeV3StatusTone,
  runtimeV3ToneColor,
} from "./runtime-v3-format";
import type { ProductView } from "../types/product-v3";

const { Text } = Typography;

const FOCUS_LABEL_KEYS: Record<string, string> = {
  attack_surface: "assessment.perspective.attackSurface",
  cloud: "assessment.perspective.cloud",
  supply_chain: "assessment.perspective.supplyChain",
  host_ad: "assessment.perspective.hostAd",
  source_code: "assessment.perspective.sourceCode",
};

export function ProductProjectContextBar({
  projects,
  currentProjectId,
  onSelectProject,
  onOpenProjects,
  loading = false,
}: {
  projects: ProductView[];
  currentProjectId: string;
  onSelectProject: (projectId: string) => void;
  onOpenProjects: () => void;
  loading?: boolean;
}) {
  const { L } = useI18n();
  const selected = projects.find((item) => item.project_id === currentProjectId) || null;
  const resolvingProject = loading && !selected;
  const roots = selected?.config_snapshot.scope_snapshot.allowed_roots || [];
  const visibleRoots = roots.slice(0, 3);
  const riskMode = selected?.config_snapshot.scope_snapshot.risk_mode || "";
  const focusLabels = (selected?.config_snapshot.assessment_focus || [])
    .map((item) => FOCUS_LABEL_KEYS[item] ? L(FOCUS_LABEL_KEYS[item]) : "")
    .filter(Boolean)
    .slice(0, 3);
  return (
    <section
      className="panel span-12 r3-project-context-bar"
      aria-label={L("r3.context.currentProject")}
      aria-busy={resolvingProject || undefined}
    >
      <div className="r3-project-context-main">
        <Space size={10} align="start">
          <span className="r3-context-icon" aria-hidden><AppstoreOutlined /></span>
          <div className="r3-project-context-copy">
            <Text type="secondary" className="r3-context-label">{L("r3.context.currentProject")}</Text>
            <strong>
              {selected
                ? selected.title
                : resolvingProject
                  ? L("r3.state.loadingTitle")
                  : L("r3.context.noProjectTitle")}
            </strong>
            {selected ? (
              <div className="r3-project-context-meta">
                <Tag color="blue">{L("r3.context.version", { version: selected.config_snapshot.version })}</Tag>
                {riskMode ? <Tag>{L("g54p.project.risk")} · {L(`r3.risk.${riskMode}`)}</Tag> : null}
                {focusLabels.map((label) => <Tag key={label}>{label}</Tag>)}
                <span>{L("r3.context.scopeRoots")}</span>
                {visibleRoots.map((root) => <Tag key={root}>{root}</Tag>)}
                {roots.length > visibleRoots.length ? (
                  <Tag>{L("r3.context.moreRoots", { count: roots.length - visibleRoots.length })}</Tag>
                ) : null}
                <span>{L("r3.context.counts", { runs: selected.run_count, sessions: selected.work_session_count })}</span>
                {selected.last_run_status ? (
                  <Tag color={runtimeV3ToneColor(runtimeV3StatusTone(selected.last_run_status))}>
                    {runtimeV3StatusLabel(L, selected.last_run_status)}
                  </Tag>
                ) : null}
              </div>
            ) : (
              <Text type="secondary">
                {resolvingProject
                  ? L("r3.common.loading")
                  : L("r3.context.noProjectHint")}
              </Text>
            )}
          </div>
        </Space>
      </div>
      <div className="r3-project-context-actions">
        <Select
          aria-label={L("r3.context.selectPlaceholder")}
          loading={loading}
          value={selected?.project_id || undefined}
          placeholder={L("r3.context.selectPlaceholder")}
          showSearch
          optionFilterProp="label"
          popupMatchSelectWidth={false}
          className="r3-project-context-select"
          options={projects.map((project) => ({
            value: project.project_id,
            label: `${project.title || project.project_id} · ${project.config_snapshot.scope_snapshot.allowed_roots[0] || project.project_id}`,
          }))}
          onChange={(value) => {
            if (value && value !== currentProjectId) onSelectProject(String(value));
          }}
        />
        <Button icon={<SettingOutlined />} onClick={onOpenProjects}>
          {L("r3.common.openProjects")}
        </Button>
      </div>
    </section>
  );
}
