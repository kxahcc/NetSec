import {
  DeploymentUnitOutlined,
  FileTextOutlined,
  RobotOutlined,
  SafetyCertificateOutlined,
} from "@ant-design/icons";

import { useI18n } from "../../i18n";

export function AgentChatWelcome({ projectTitle = "" }: { projectTitle?: string }) {
  const { L } = useI18n();
  const pillars = [
    {
      icon: <SafetyCertificateOutlined />,
      title: L("g54p.agent.pillar.scopeTitle"),
      description: L("g54p.agent.pillar.scopeDescription"),
    },
    {
      icon: <DeploymentUnitOutlined />,
      title: L("g54p.agent.pillar.runtimeTitle"),
      description: L("g54p.agent.pillar.runtimeDescription"),
    },
    {
      icon: <FileTextOutlined />,
      title: L("g54p.agent.pillar.evidenceTitle"),
      description: L("g54p.agent.pillar.evidenceDescription"),
    },
  ];
  return (
    <section className="g54p-agent-welcome" aria-label={L("g54p.agent.welcomeEyebrow")}>
      <div className="g54p-agent-welcome-hero">
        <span className="g54p-agent-emblem" aria-hidden><RobotOutlined /></span>
        <div>
          <p className="eyebrow">{L("g54p.agent.welcomeEyebrow")}</p>
          <h3>{L("g54p.agent.welcomeTitle")}</h3>
          <p className="g54p-agent-welcome-description">
            {projectTitle
              ? L("g54p.agent.welcomeScoped", { project: projectTitle })
              : L("g54p.agent.welcomeDescription")}
          </p>
        </div>
      </div>
      <div className="g54p-agent-pillars">
        {pillars.map((pillar) => (
          <article className="g54p-agent-pillar" key={pillar.title}>
            <span aria-hidden>{pillar.icon}</span>
            <div>
              <strong>{pillar.title}</strong>
              <p>{pillar.description}</p>
            </div>
          </article>
        ))}
      </div>
      <div className="g54p-agent-authorization-note">
        <SafetyCertificateOutlined aria-hidden />
        <span>{L("g54p.agent.commandNote")}</span>
      </div>
    </section>
  );
}
