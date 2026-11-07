import { Button, Card, Col, Row, Statistic, Tag, Tooltip } from "antd";

import { Badge } from "../../components/ui";
import { useI18n } from "../../i18n";
import { modelRouteLabel } from "../../product/model-route";
import type { AgentRuntimeSessionCockpitResponse } from "../../types";

export function ContextConnectorsCard({ cockpit, modelConfigured, onOpenWorkspace }: {
  cockpit: AgentRuntimeSessionCockpitResponse | null;
  modelConfigured: boolean;
  onOpenWorkspace: (workspace: string) => void;
}) {
  const { t } = useI18n();
  const knowledgeCount = cockpit?.context_connectors?.active_knowledge_source_count || 0;
  const targetLoadedSkillCount =
    cockpit?.target_session?.loaded_skill_count ||
    cockpit?.target_session?.loaded_skills?.length ||
    0;
  const skillCount = Math.max(
    cockpit?.context_connectors?.approved_skill_count || 0,
    targetLoadedSkillCount,
  );
  const referenceCount = cockpit?.context_connectors?.retrieved_knowledge_ref_count || 0;
  const loadedSkillCount = Math.max(
    cockpit?.context_connectors?.loaded_skill_ref_count || 0,
    targetLoadedSkillCount,
  );
  const sections = new Set(cockpit?.context_connectors?.context_sections || []);
  const modelRoute = modelConfigured
    ? modelRouteLabel(cockpit?.context_connectors?.model_route) || cockpit?.context_connectors?.model_route || "-"
    : t("generated.notConfigured");
  const sectionItems = [
    { key: "current_task", label: t("cockpit.context.currentTask") },
    { key: "tool_observations", label: t("cockpit.context.toolObservation") },
    { key: "human_gate", label: t("cockpit.context.humanGate") },
    { key: "evidence", label: t("cockpit.context.evidence") },
    { key: "knowledge", label: t("cockpit.context.knowledge") },
    { key: "skills", label: t("cockpit.context.skills") },
    { key: "report", label: t("cockpit.context.report") },
    { key: "checkpoint", label: t("cockpit.context.checkpoint") },
  ];

  return (
    <section className="inspector-card context-status-card">
      <div className="inspector-head">
        <div>
          <p className="eyebrow">{t("cockpit.context.eyebrow")}</p>
          <h3>{t("cockpit.context.title")}</h3>
        </div>
        <Badge tone="ok">{t("cockpit.context.autoLinked")}</Badge>
      </div>
      <div className="context-route-line">
        <span>{t("cockpit.context.modelRoute")}</span>
        <strong>{modelRoute}</strong>
      </div>
      <Row className="context-metric-grid" gutter={[8, 8]}>
        <Col span={12}>
          <Button block type="text" className="context-metric-cell interactive" onClick={() => onOpenWorkspace("knowledge")}>
            <Statistic value={knowledgeCount} title={t("cockpit.context.knowledge")} />
          </Button>
        </Col>
        <Col span={12}>
          <Button block type="text" className="context-metric-cell interactive" onClick={() => onOpenWorkspace("skills")}>
            <Statistic value={skillCount} title={t("cockpit.context.skills")} />
          </Button>
        </Col>
        <Col span={12}>
          <Card size="small" className="context-metric-cell">
            <Statistic value={referenceCount} title={t("cockpit.context.references")} />
          </Card>
        </Col>
        <Col span={12}>
          <Card size="small" className="context-metric-cell">
            <Statistic value={loadedSkillCount} title={t("cockpit.context.loadedSkills")} />
          </Card>
        </Col>
      </Row>
      <div className="context-section-tags" aria-label={t("cockpit.context.title")}>
        {sectionItems.map((item) => {
          const active = sections.has(item.key);
          return (
            <Tooltip key={item.key} title={item.label}>
              <Tag color={active ? "blue" : "default"}>{item.label}</Tag>
            </Tooltip>
          );
        })}
      </div>
    </section>
  );
}
