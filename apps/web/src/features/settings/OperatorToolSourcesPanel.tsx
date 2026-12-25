import { Tabs } from "antd";

import { useI18n } from "../../i18n";
import { OperatorEnvironmentProfilesPanel } from "./OperatorEnvironmentProfilesPanel";
import { OperatorExternalCliToolsPanel } from "./OperatorExternalCliToolsPanel";


export function OperatorToolSourcesPanel() {
  const { L } = useI18n();
  return (
    <section className="settings-domain-section operator-tool-sources">
      <div className="operator-tool-sources-head">
        <div>
          <h3>{L("operatorTools.title")}</h3>
          <p className="muted">{L("operatorTools.description")}</p>
        </div>
      </div>
      <Tabs
        items={[
          {
            key: "environments",
            label: L("operatorTools.tabs.environments"),
            children: <OperatorEnvironmentProfilesPanel />,
          },
          {
            key: "cli",
            label: L("operatorTools.tabs.cli"),
            children: <OperatorExternalCliToolsPanel />,
          },
        ]}
      />
    </section>
  );
}
